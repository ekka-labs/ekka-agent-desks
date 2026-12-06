//! `ekka-desk-host gateway-access [--json]`: the gateway follows Govern's access for this server, with no install.
//!
//! The Enclave reads its gateway's access as the enrolled node (Govern's `GET /desk-gateways/{id}/access`: the
//! gateway, a revision, and the people who may use the desks). It opens a one-time member-reconcile authorization
//! for that gateway and revision, and hands this command, on stdin only, the authorization on the first line
//! (`ekds_...`), then Govern's answer verbatim.
//!
//! The people applied are Govern's pass's alone: redeeming the authorization answers `ekka_people` and
//! `ekka_access_revision`. A pass that names no people (any other authorization), names another revision than the
//! one on stdin, or names other people than stdin does is refused with nothing changed at the gateway: the two lists
//! are never merged. Otherwise this command makes the `desks` workspace's members exactly the Enclave, the adapter
//! and the pass's people (`bootstrap::reconcile_members`: no provider profile is read or changed), reads them back,
//! and only then records the revision and answers `acknowledge: <revision>` with the `members` it read back. The
//! Enclave confirms that revision, with those members, to Govern (`POST .../access/ack`) only on that answer: a
//! refusal, a failure part way, or a read back that differs answers no revision, so Govern keeps the change pending
//! and the next read applies it again.
//!
//! The host keeps no daemon. The Enclave applies access on every start. On each poll it applies access again
//! when Govern's revision differs from the `gateway_access_revision` in host status. This reconciles access
//! after a restart. A revision older than the recorded one is refused before the authorization is sent: a stale read can
//! never give back access that a later revision took away. The same revision again is applied again, which changes
//! nothing when the gateway already agrees.

use std::ffi::OsString;
use std::io::Read;
use std::process::ExitCode;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::apply::Owners;
use crate::bootstrap::{self, GatewayAdmin, Member, Pass, SetupPass, Stop};
use crate::error::{failed, refused, usage, Result};
use crate::fsx::{self, Owner};
use crate::gateway_setup::{self, Authorization, Context, GovernExchange, State};
use crate::net::FormPost;
use crate::platform::os::{self, Layout};

pub const RECORD: &str = "access.json";
pub const RECORD_SCHEMA: &str = "ekka-desk-host.gateway-access/v1";
pub const RESULT_SCHEMA: &str = "ekka-desk-host.gateway-access-result/v1";
/// Govern's revisions are positive 32-bit integers.
pub(crate) const MAX_REVISION: u64 = 2_147_483_647;
/// The authorization line and Govern's answer for at most `bootstrap::MAX_PEOPLE` people.
const MAX_STDIN: u64 = 256 * 1024;

/// One person in Govern's answer. Only an ordinary member (`user`) is ever taken: this command never makes anyone
/// more than that.
#[derive(Debug, Deserialize)]
struct FeedPerson {
    subject: String,
    role: String,
}

/// Govern's access answer, as the enrolled node reads it.
#[derive(Debug, Deserialize)]
struct Feed {
    gateway_id: String,
    revision: u64,
    people: Vec<FeedPerson>,
}

/// What this command reads on stdin, checked.
#[derive(Debug)]
pub struct Input {
    pub authorization: Authorization,
    pub gateway_id: String,
    pub revision: u64,
    /// `person/{user}`, as Govern listed them.
    pub people: Vec<String>,
}

/// The input, from stdin only, never a terminal, never an environment variable: the authorization on the first line,
/// then Govern's access answer. Nothing of a line that is refused is repeated: it might be a secret.
pub fn read_input(
    env: impl Iterator<Item = (OsString, OsString)>,
    stdin: &mut dyn Read,
    terminal: bool,
) -> Result<Input> {
    let found: Vec<String> = env
        .filter(|(_, v)| v.as_encoded_bytes().windows(5).any(|w| w == b"ekds_"))
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    if !found.is_empty() {
        return Err(refused(format!(
            "the environment variable {} holds what looks like a setup authorization; it is read from stdin only. \
             Nothing was sent",
            found.join(", ")
        )));
    }
    if terminal {
        return Err(refused("the authorization and Govern's access come on stdin from the Enclave, never a terminal"));
    }
    let mut raw = Zeroizing::new(Vec::new());
    stdin.take(MAX_STDIN + 1).read_to_end(&mut raw).map_err(|e| failed(format!("reading stdin: {e}")))?;
    let text = Zeroizing::new(std::str::from_utf8(&raw).map(str::to_owned).unwrap_or_default());
    let not_one = || refused("stdin does not start with one setup authorization; nothing was sent");
    if raw.len() as u64 > MAX_STDIN {
        return Err(refused("stdin is larger than an access answer can be; nothing was sent"));
    }
    let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
    let first = first.strip_suffix('\r').unwrap_or(first);
    if !gateway_setup::is_authorization(first) {
        return Err(not_one());
    }
    let feed: Feed =
        serde_json::from_str(rest).map_err(|_| refused("the access after the first line is not Govern's answer"))?;
    if feed.revision == 0 || feed.revision > MAX_REVISION {
        return Err(refused("Govern's access names no valid revision; nothing was sent"));
    }
    if feed.people.len() > bootstrap::MAX_PEOPLE {
        return Err(refused(format!(
            "Govern's access names more than {} people; nothing was sent",
            bootstrap::MAX_PEOPLE
        )));
    }
    if let Some(n) = feed.people.iter().position(|p| !bootstrap::is_person_subject(&p.subject) || p.role != "user") {
        return Err(refused(format!(
            "person {} of Govern's access is not an ordinary member's subject (person/ and a lowercase UUID, role \
             user); nothing was sent",
            n + 1
        )));
    }
    Ok(Input {
        authorization: Authorization::checked(first),
        gateway_id: feed.gateway_id,
        revision: feed.revision,
        people: feed.people.into_iter().map(|p| p.subject).collect(),
    })
}

/// The revision and people the gateway last read back exactly, for this gateway and installation. No secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub schema: String,
    pub gateway_id: String,
    pub installation_id: String,
    pub revision: u64,
    pub people: Vec<String>,
    pub applied_at_unix: u64,
    /// Set by `gateway-setup` before it changes members, cleared by the next exact apply: while set, the gateway may
    /// not hold this revision's people, so `status` shows no revision and the Enclave applies Govern's access again.
    /// The revision itself is kept, so a stale read is still refused.
    #[serde(default)]
    pub needs_apply: bool,
}

/// Marks the access record as needing an apply, before `gateway-setup` changes members. Only a missing record is
/// left alone; one that cannot be read stops setup, as it stops an access apply.
pub(crate) fn mark_needs_apply(l: &Layout, owners: Owners) -> Result<()> {
    let Some(mut r) = applied(l, owners)? else { return Ok(()) };
    if r.needs_apply {
        return Ok(());
    }
    r.needs_apply = true;
    let mut bytes = serde_json::to_vec_pretty(&r).map_err(|e| failed(e.to_string()))?;
    bytes.push(b'\n');
    fsx::write_at(&gateway_setup::gateway_dir(l, owners)?, RECORD, &bytes, 0o600, owners.dev).map(|_| ())
}

/// What `gateway-access` prints: no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    pub schema: &'static str,
    pub ok: bool,
    pub state: State,
    pub gateway_id: String,
    pub revision: u64,
    /// The revision the Enclave may confirm to Govern: only when the gateway read back exactly these members and
    /// the record says so. `None` on anything else.
    pub acknowledge: Option<u64>,
    /// The workspace's members as the gateway listed them on reading back, each `subject` and `role`: the Enclave
    /// confirms these to Govern with `acknowledge`. Empty when the gateway was not read back.
    pub members: Vec<Member>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub changed: Vec<String>,
    pub problems: Vec<String>,
    /// The authorization was sent to Govern: another run needs a fresh one.
    pub authorization_used: bool,
}

impl Answer {
    pub fn exit_code(&self) -> u8 {
        match self.state {
            State::Done => 0,
            State::Failed | State::NotReady => 1,
            State::Refused => 3,
            State::Waiting => 4,
        }
    }
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Makes the gateway's members Govern's access of `input.revision`, reads them back, and keeps the record; answers
/// the revision to acknowledge only once all three are done. `applied` is the record of the last apply.
/// The pass already obtained, given once to the reconcile.
struct Obtained(Option<Pass>);

impl SetupPass for Obtained {
    fn obtain(&mut self, _: &str) -> std::result::Result<Pass, Stop> {
        self.0.take().ok_or(Stop::Expired)
    }
}

pub fn follow(
    ctx: &Context,
    input: Input,
    applied: Result<Option<Record>>,
    govern: &mut dyn FormPost,
    gateway: &mut dyn GatewayAdmin,
    keep: &mut dyn FnMut(&Record) -> Result<()>,
    now: &dyn Fn() -> SystemTime,
) -> Answer {
    let mut out = Answer {
        schema: RESULT_SCHEMA,
        ok: false,
        state: State::Refused,
        gateway_id: ctx.gateway_id.clone(),
        revision: input.revision,
        acknowledge: None,
        members: Vec::new(),
        reason: None,
        changed: Vec::new(),
        problems: Vec::new(),
        authorization_used: false,
    };
    let unused = "the authorization was not used";
    let applied = match applied {
        Ok(record) => record,
        Err(e) => {
            out.state = State::Failed;
            out.reason = Some(format!("could not read access.json: {}. Nothing was sent.", e.reason));
            return out;
        }
    };
    if input.gateway_id != ctx.gateway_id {
        out.reason = Some(format!("Govern's access is for another gateway than this server's; {unused}"));
        return out;
    }
    let ours = applied.filter(|r| r.gateway_id == ctx.gateway_id && r.installation_id == ctx.binding.installation_id);
    if let Some(r) = ours.filter(|r| r.revision > input.revision) {
        out.reason = Some(format!(
            "Govern's access revision {} is older than revision {} this gateway already holds: read the access \
             again; {unused}",
            input.revision, r.revision
        ));
        return out;
    }
    let want = match ctx.want.clone().with_people(input.people) {
        Ok(w) => w,
        Err(Stop::Failed(why) | Stop::Pending(why) | Stop::Refused(why)) => {
            out.reason = Some(format!("{why}; {unused}"));
            return out;
        }
        Err(Stop::Expired) => {
            out.reason = Some(unused.into());
            return out;
        }
    };
    if let Err(why) = gateway.available() {
        out.state = State::Waiting;
        out.reason = Some(format!("{why}; {unused}"));
        return out;
    }
    let mut exchange = GovernExchange::new(govern, ctx.token_endpoint.clone(), input.authorization, now);
    let obtained = exchange.obtain(&ctx.gateway_id);
    out.authorization_used = exchange.sent;
    let result = obtained.and_then(|pass| {
        // Govern's pass says who the members are; stdin must say the same, or nothing is changed.
        let nothing = "nothing was changed at the gateway; read the access again";
        let grant = exchange.granted.take().ok_or_else(|| {
            Stop::Refused(format!(
                "Govern's pass names no access to apply: this is not a member-reconcile authorization; {nothing}"
            ))
        })?;
        if grant.revision != input.revision {
            return Err(Stop::Refused(format!(
                "Govern's pass is for access revision {}, not revision {} on stdin; {nothing}",
                grant.revision, input.revision
            )));
        }
        let mut granted = grant.people.clone();
        granted.sort();
        granted.dedup();
        if granted != want.people {
            return Err(Stop::Refused(format!(
                "the people on stdin are not the people Govern's pass names for revision {}; {nothing}",
                grant.revision
            )));
        }
        let want = ctx.want.clone().with_people(grant.people)?;
        let r = bootstrap::reconcile_members(&mut Obtained(Some(pass)), gateway, &ctx.gateway_id, &want, now)?;
        Ok((r, want))
    });
    let want = match result {
        Ok((r, want)) => {
            out.members = r.members;
            out.changed = r.changed;
            out.problems = r.problems;
            if !r.ready {
                out.state = State::NotReady;
                return out;
            }
            want
        }
        Err(stop) => {
            let (state, why) = match stop {
                Stop::Expired => (State::Waiting, "the setup pass ended part way; read the access again".to_string()),
                Stop::Pending(why) => (State::Waiting, why),
                Stop::Refused(why) => (State::Refused, why),
                Stop::Failed(why) => (State::Failed, format!("applying the access: {why}")),
            };
            out.state = state;
            out.problems.push(why.clone());
            out.reason = Some(why);
            return out;
        }
    };
    let record = Record {
        schema: RECORD_SCHEMA.into(),
        gateway_id: ctx.gateway_id.clone(),
        installation_id: ctx.binding.installation_id.clone(),
        revision: out.revision,
        people: want.people.clone(),
        applied_at_unix: secs(now()),
        needs_apply: false,
    };
    if let Err(e) = keep(&record) {
        out.state = State::Failed;
        out.reason = Some(format!("the gateway holds the access, and its record was not saved: {}", e.reason));
        return out;
    }
    out.state = State::Done;
    out.ok = true;
    out.acknowledge = Some(out.revision);
    out
}

/// Reads the access record. Only a missing file means there is no record.
pub fn applied(l: &Layout, owners: Owners) -> Result<Option<Record>> {
    let d = gateway_setup::gateway_dir(l, owners)?;
    let Some(bytes) = fsx::read_at(&d, RECORD, 256 * 1024)? else { return Ok(None) };
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| failed("invalid access record"))?;
    if record.schema != RECORD_SCHEMA {
        return Err(failed("unknown access record schema"));
    }
    Ok(Some(record))
}

/// Keeps the record, the developer's, 0600, atomically; and the people in the setup record, so `status` names the
/// members the gateway holds now.
fn keep(l: &Layout, owners: Owners, r: &Record) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(r).map_err(|e| failed(e.to_string()))?;
    bytes.push(b'\n');
    let d = gateway_setup::gateway_dir(l, owners)?;
    fsx::write_at(&d, RECORD, &bytes, 0o600, owners.dev)?;
    if let Some(mut setup) = gateway_setup::last_record(l, owners)
        .filter(|s| s.gateway_id == r.gateway_id && s.installation_id == r.installation_id)
    {
        setup.people.clone_from(&r.people);
        gateway_setup::keep_record(l, owners, &setup)?;
    }
    Ok(())
}

/// `gateway-access` takes only `--json`. An argument is never echoed back: it may be an authorization.
fn parse_args(args: &[String]) -> Result<bool> {
    match args {
        [] => Ok(false),
        [j] if j == "--json" => Ok(true),
        _ if args.iter().any(|a| a.contains("ekds_")) => Err(refused(
            "the setup authorization is read from stdin only, never from the command line; nothing was sent",
        )),
        _ => Err(usage("gateway-access takes only --json; the authorization and Govern's access come on stdin")),
    }
}

/// The command: as the Enclave's user (the developer on a Mac), never root. One apply at a time.
pub fn command(args: &[String]) -> Result<ExitCode> {
    let json = parse_args(args)?;
    let uid = rustix::process::getuid().as_raw();
    if uid == 0 || rustix::process::geteuid().as_raw() == 0 {
        return Err(usage("run gateway-access as the Enclave's user, not as root"));
    }
    let user = os::user_by_uid(uid)?;
    let l = Layout::system(uid, user.home.clone());
    let dev = Owner { uid, gid: user.gid };
    let owners = Owners { root: Owner { uid: 0, gid: 0 }, dev, gateway: dev };
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let ctx = Context::load_access(&l, owners)?;
    let input = read_input(std::env::vars_os(), &mut std::io::stdin().lock(), terminal)?;
    // One apply at a time: a second waits, then reads the record the first wrote.
    let lock = gateway_setup::lock_gateway(&l, owners)?;
    let ca = std::fs::read(l.tls_dir().join(os::CA_CERT)).unwrap_or_default();
    let addr = std::net::SocketAddr::from((crate::tls::GATEWAY_IP, os::GATEWAY_PORT));
    let mut gateway: Box<dyn GatewayAdmin> =
        match crate::gateway_grpc::GatewayGrpc::new(&format!("https://{addr}"), &ca, crate::tls::GATEWAY_DNS) {
            Ok(g) => Box::new(g),
            Err(e) => Box::new(gateway_setup::Unavailable(format!("the gateway's admin client: {}", e.reason))),
        };
    let last = applied(&l, owners);
    let answer = follow(
        &ctx,
        input,
        last,
        &mut crate::net::Https,
        gateway.as_mut(),
        &mut |r| keep(&l, owners, r),
        &SystemTime::now,
    );
    drop(lock);
    if json {
        println!("{}", serde_json::to_string_pretty(&answer).map_err(|e| failed(e.to_string()))?);
    } else {
        for c in &answer.changed {
            println!("   changed: {c}");
        }
        for p in &answer.problems {
            println!("   problem: {p}");
        }
        if let Some(r) = &answer.reason {
            println!("   {r}");
        }
        match answer.acknowledge {
            Some(rev) => println!("the gateway holds Govern's access revision {rev}"),
            None => println!("the gateway does not hold Govern's access revision {}", answer.revision),
        }
    }
    Ok(ExitCode::from(answer.exit_code()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::tests::{owners, Rig};
    use crate::bootstrap::tests::FakeGateway;
    use crate::bootstrap::Member;
    use crate::gateway_setup::tests::{installed, FakeGovern};

    const AUTH: &str = "ekds_Q2xhdWRlIGRvZXMgbm90IGtub3cgdGhpcyBvbmUuIEd";
    const A: &str = "person/0d0e0f10-1112-4314-8516-171819202122";
    const B: &str = "person/7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7";

    /// Govern's access answer for this server's gateway, with the authorization before it, as the Enclave pipes it.
    fn stdin(ctx: &Context, revision: u64, people: &[&str]) -> String {
        let people: Vec<_> =
            people.iter().map(|p| serde_json::json!({"subject": p, "role": "user", "expires_at": null})).collect();
        let feed = serde_json::json!({"gateway_id": ctx.gateway_id, "revision": revision, "people": people});
        format!("{AUTH}\n{feed}\n")
    }

    /// Govern redeeming member-reconcile authorizations, in turn: each pass names a revision and its people.
    fn grants(each: &[(u64, &[&str])]) -> FakeGovern {
        let answers = each
            .iter()
            .map(|(revision, people)| {
                let body = serde_json::json!({
                    "access_token": "the-reconcile-pass-NEVER-SHOWN",
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "token_type": "Bearer",
                    "expires_in": 120,
                    "scope": "workspace:read workspace:write",
                    "ekka_people": people,
                    "ekka_access_revision": revision,
                });
                (200, body.to_string())
            })
            .collect();
        FakeGovern { answers, forms: Vec::new(), urls: Vec::new() }
    }

    fn input(ctx: &Context, revision: u64, people: &[&str]) -> Input {
        read_input(std::iter::empty(), &mut stdin(ctx, revision, people).as_bytes(), false).unwrap()
    }

    /// The gateway as setup left it: the workspace, the Enclave and the adapter.
    fn set_up(ctx: &Context) -> FakeGateway {
        FakeGateway {
            workspaces: vec![ctx.want.workspace.clone()],
            members: ctx.want.members.clone(),
            ..Default::default()
        }
    }

    fn people(gw: &FakeGateway) -> Vec<&str> {
        let mut p: Vec<&str> =
            gw.members.iter().filter(|m| m.subject.starts_with("person/")).map(|m| m.subject.as_str()).collect();
        p.sort();
        p
    }

    /// One apply, as the command makes it: the record read from disk first, kept on disk after.
    fn apply(r: &Rig, ctx: &Context, gw: &mut FakeGateway, govern: &mut FakeGovern, i: Input) -> Answer {
        let last = applied(&r.layout, owners());
        follow(ctx, i, last, govern, gw, &mut |rec| keep(&r.layout, owners(), rec), &SystemTime::now)
    }

    /// Setup marks the record before it changes any member: status shows no revision, so the Enclave applies again,
    /// whether or not setup finished; the revision is kept, so a stale read is still refused; the next exact apply
    /// clears the mark.
    #[test]
    fn a_setup_leaves_the_revision_refusing_stale_reads_and_asks_for_an_apply() {
        let (r, ctx) = installed();
        let mut gw = set_up(&ctx);
        let revision = |r: &Rig| crate::status::status_with(&r.layout, &r.pins, None, owners()).gateway_access_revision;
        assert_eq!(apply(&r, &ctx, &mut gw, &mut grants(&[(3, &[B])]), input(&ctx, 3, &[B])).acknowledge, Some(3));
        assert_eq!(revision(&r), Some(3));
        // Setup begins (and may stop part way, after adding someone): marked before anything changes.
        mark_needs_apply(&r.layout, owners()).unwrap();
        gw.members.push(Member { subject: A.into(), role: "user".into() });
        assert_eq!(revision(&r), None, "the Enclave sees no revision and applies again");
        let mut govern = grants(&[(3, &[B])]);
        let stale = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 2, &[A, B]));
        assert_eq!((stale.state, stale.acknowledge, govern.forms.len()), (State::Refused, None, 0), "{stale:?}");
        let again = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 3, &[B]));
        assert_eq!(again.acknowledge, Some(3), "{again:?}");
        assert_eq!(people(&gw), [B], "what setup added outside the access is gone again");
        assert_eq!(revision(&r), Some(3));
        assert!(!applied(&r.layout, owners()).unwrap().unwrap().needs_apply);
        // No record yet: nothing to mark, nothing made.
        let (r2, _) = installed();
        mark_needs_apply(&r2.layout, owners()).unwrap();
        assert!(applied(&r2.layout, owners()).unwrap().is_none());
    }

    #[test]
    fn access_works_with_a_malformed_organization_profile() {
        let (r, _) = installed();
        let l = &r.layout;
        crate::profiles::tests::plant(&l.top, &l.org_profiles(), &[("broken.yaml", "[")]);
        assert!(Context::load(l, owners()).is_err());
        let ctx = Context::load_access(l, owners()).unwrap();
        let mut gw = set_up(&ctx);
        let a = apply(&r, &ctx, &mut gw, &mut grants(&[(1, &[A])]), input(&ctx, 1, &[A]));
        assert_eq!(a.acknowledge, Some(1));
        assert_eq!(people(&gw), [A]);
    }

    #[test]
    fn unusable_access_records_stop_apply_before_anything_is_sent() {
        let (r, ctx) = installed();
        let path = r.layout.gateway_setup_dir().join(RECORD);
        let mut gw = set_up(&ctx);
        let mut govern = FakeGovern::passes(1);
        let wrong = Record {
            schema: "other".into(),
            gateway_id: ctx.gateway_id.clone(),
            installation_id: ctx.binding.installation_id.clone(),
            revision: 2,
            people: vec![],
            applied_at_unix: 1,
            needs_apply: false,
        };
        for contents in [Some(b"{".to_vec()), Some(serde_json::to_vec(&wrong).unwrap()), None] {
            if let Some(bytes) = contents {
                std::fs::write(&path, bytes).unwrap();
            } else {
                std::fs::create_dir(&path).unwrap();
            }
            assert_eq!(crate::status::status_with(&r.layout, &r.pins, None, owners()).gateway_access_revision, None);
            let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 1, &[A]));
            assert_eq!((a.state, a.acknowledge, a.authorization_used), (State::Failed, None, false));
            assert!(a.reason.unwrap().contains(RECORD));
            assert!(govern.forms.is_empty());
            assert!(people(&gw).is_empty());
            if path.is_file() {
                std::fs::remove_file(&path).unwrap();
            }
        }
    }

    /// A grant, a second grant and a revocation each take effect from Govern's access alone, with no install; after a
    /// restart the record says which revision the gateway holds, the same revision again changes nothing, and an
    /// older one never gives back a revoked person's access.
    #[test]
    fn grant_revoke_and_restart_follow_govern_with_no_install() {
        let (r, ctx) = installed();
        let mut gw = set_up(&ctx);
        let mut govern = grants(&[(1, &[A]), (2, &[A, B]), (3, &[B]), (3, &[B])]);
        // Setup finished before any access change, with nobody granted yet.
        let setup = gateway_setup::SetupRecord {
            schema: gateway_setup::RECORD_SCHEMA.into(),
            gateway_id: ctx.gateway_id.clone(),
            installation_id: ctx.binding.installation_id.clone(),
            desired_sha256: ctx.want.digest(),
            ready: true,
            people: Vec::new(),
            organization_profiles: Vec::new(),
            changed: Vec::new(),
            problems: Vec::new(),
            finished_at_unix: 1,
        };
        gateway_setup::keep_record(&r.layout, owners(), &setup).unwrap();
        let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 1, &[A]));
        assert_eq!((a.ok, a.state, a.acknowledge), (true, State::Done, Some(1)), "{a:?}");
        assert_eq!(people(&gw), [A]);
        let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 2, &[A, B]));
        assert_eq!(a.acknowledge, Some(2), "{a:?}");
        assert_eq!(people(&gw), [A, B]);
        let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 3, &[B]));
        assert_eq!(a.acknowledge, Some(3), "{a:?}");
        assert_eq!(people(&gw), [B], "A's access is gone");
        assert!(a.changed.iter().any(|c| c.contains(A) && c.starts_with("removed")), "{a:?}");
        // This machine's own two members are never touched by an access change.
        for m in &ctx.want.members {
            assert!(gw.members.contains(m), "{m:?}");
        }
        // Restart: everything read again from disk. The record says revision 3, and so does status.
        let ctx = Context::load(&r.layout, owners()).unwrap();
        assert_eq!(applied(&r.layout, owners()).unwrap().unwrap().revision, 3);
        let s = crate::status::status_with(&r.layout, &r.pins, None, owners());
        assert_eq!(s.gateway_access_revision, Some(3));
        assert_eq!(s.gateway_people, [B], "status names the members the gateway holds now");
        let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 3, &[B]));
        assert_eq!((a.acknowledge, a.changed.len()), (Some(3), 0), "the same revision again changes nothing: {a:?}");
        // A stale read (revision 2 still names A) is refused before the authorization is sent.
        let sent = govern.forms.len();
        let a = apply(&r, &ctx, &mut gw, &mut govern, input(&ctx, 2, &[A, B]));
        assert_eq!((a.ok, a.state, a.acknowledge, a.authorization_used), (false, State::Refused, None, false), "{a:?}");
        assert!(a.reason.as_deref().unwrap().contains("older than revision 3"), "{a:?}");
        assert_eq!(govern.forms.len(), sent, "nothing was sent to Govern");
        assert_eq!(people(&gw), [B], "a revoked person never comes back from a stale read");
        assert_eq!(applied(&r.layout, owners()).unwrap().unwrap().revision, 3);
    }

    /// An apply that fails part way, reads back something else, is refused by Govern or cannot keep its record
    /// answers no revision to acknowledge, and the record keeps the revision the gateway last held exactly.
    #[test]
    fn a_failed_apply_is_never_acknowledged() {
        let (r, ctx) = installed();
        let mut gw = set_up(&ctx);
        let a = apply(&r, &ctx, &mut gw, &mut grants(&[(1, &[A])]), input(&ctx, 1, &[A]));
        assert_eq!(a.acknowledge, Some(1));
        // The gateway goes away part way.
        let mut broken = set_up(&ctx);
        broken.fail_add_after = Some(0);
        let a = apply(&r, &ctx, &mut broken, &mut grants(&[(2, &[A, B])]), input(&ctx, 2, &[A, B]));
        assert_eq!((a.ok, a.state, a.acknowledge), (false, State::Failed, None), "{a:?}");
        assert_eq!(a.exit_code(), 1);
        // The gateway says yes to a removal and does not do it: the read back differs.
        let mut stubborn = set_up(&ctx);
        stubborn.members.push(Member { subject: A.into(), role: "user".into() });
        stubborn.keep_on_remove = vec![A.into()];
        let a = apply(&r, &ctx, &mut stubborn, &mut grants(&[(2, &[B])]), input(&ctx, 2, &[B]));
        assert_eq!((a.ok, a.state, a.acknowledge), (false, State::NotReady, None), "{a:?}");
        assert!(a.problems.iter().any(|p| p.contains(A) && p.contains("still a member")), "{a:?}");
        // Govern refuses the authorization.
        let mut refusing = FakeGovern::answering(401, r#"{"code":"SETUP_AUTHORIZATION_USED"}"#);
        let a = apply(&r, &ctx, &mut set_up(&ctx), &mut refusing, input(&ctx, 2, &[B]));
        assert_eq!((a.state, a.acknowledge), (State::Refused, None), "{a:?}");
        // The gateway holds the access, and the record cannot be kept.
        let a = follow(
            &ctx,
            input(&ctx, 2, &[B]),
            Ok(None),
            &mut grants(&[(2, &[B])]),
            &mut set_up(&ctx),
            &mut |_| Err(failed("disk full")),
            &SystemTime::now,
        );
        assert_eq!((a.ok, a.state, a.acknowledge), (false, State::Failed, None), "{a:?}");
        // A gateway setup never made (no workspace): nothing applied, nothing acknowledged.
        let a = apply(&r, &ctx, &mut FakeGateway::default(), &mut grants(&[(2, &[B])]), input(&ctx, 2, &[B]));
        assert_eq!((a.state, a.acknowledge), (State::Failed, None), "{a:?}");
        assert_eq!(
            applied(&r.layout, owners()).unwrap().unwrap().revision,
            1,
            "the record still says what the gateway held"
        );
        // Access for another gateway is refused before anything is sent.
        let mut other = input(&ctx, 2, &[B]);
        other.gateway_id = format!("{}x", ctx.gateway_id);
        let mut govern = FakeGovern::passes(1);
        let a = apply(&r, &ctx, &mut set_up(&ctx), &mut govern, other);
        assert_eq!((a.state, a.acknowledge, govern.forms.len()), (State::Refused, None, 0), "{a:?}");
    }

    /// The people applied are Govern's pass's alone. A valid authorization with a doctored list on stdin, a pass for
    /// another revision, and a pass that names no people (any other authorization) each change nothing at the gateway
    /// and answer no revision; the lists are never merged. When they agree, the pass's people are applied.
    #[test]
    fn only_the_people_govern_s_pass_names_are_applied() {
        let (r, ctx) = installed();
        let untouched = |gw: &FakeGateway, ctx: &Context| {
            gw.bearers_seen.is_empty() && gw.adds == 0 && gw.members == set_up(ctx).members
        };
        for (govern, stdin, says) in [
            (grants(&[(2, &[A])]), input(&ctx, 2, &[A, B]), "not the people Govern's pass names"),
            (grants(&[(2, &[A, B])]), input(&ctx, 2, &[A]), "not the people Govern's pass names"),
            (grants(&[(2, &[B])]), input(&ctx, 2, &[A]), "not the people Govern's pass names"),
            (grants(&[(3, &[A])]), input(&ctx, 2, &[A]), "revision 3, not revision 2"),
            (FakeGovern::passes(1), input(&ctx, 2, &[A]), "not a member-reconcile authorization"),
            // A setup pass names people and no revision: it is a token answer, and never an access to apply.
            (
                FakeGovern::answering(
                    200,
                    &format!(
                        r#"{{"access_token":"a-setup-pass","token_type":"Bearer","expires_in":120,"ekka_people":["{A}"]}}"#
                    ),
                ),
                input(&ctx, 2, &[A]),
                "not a member-reconcile authorization",
            ),
        ] {
            let mut govern = govern;
            let mut gw = set_up(&ctx);
            let a = apply(&r, &ctx, &mut gw, &mut govern, stdin);
            assert_eq!((a.ok, a.state, a.acknowledge), (false, State::Refused, None), "{a:?}");
            assert!(a.reason.as_deref().unwrap().contains(says), "{a:?}");
            assert!(a.authorization_used, "{a:?}");
            assert!(untouched(&gw, &ctx), "the gateway was not called: {:?}", gw.members);
            assert!(applied(&r.layout, owners()).unwrap().is_none(), "nothing recorded");
        }
        let mut gw = set_up(&ctx);
        let a = apply(&r, &ctx, &mut gw, &mut grants(&[(2, &[B, A])]), input(&ctx, 2, &[A, B]));
        assert_eq!((a.state, a.acknowledge), (State::Done, Some(2)), "{a:?}");
        assert_eq!(people(&gw), [A, B]);
        assert_eq!(applied(&r.layout, owners()).unwrap().unwrap().people, [A, B]);
    }

    /// The answer names the members the gateway listed on reading back, beside the revision to acknowledge, so the
    /// Enclave confirms what the gateway holds rather than what it was sent; a read back that differs names them too,
    /// with no revision; nothing read back names none.
    #[test]
    fn the_answer_names_the_members_read_back() {
        let (r, ctx) = installed();
        // B is there already, so the gateway lists B before A, unlike the sorted people wanted.
        let mut gw = set_up(&ctx);
        gw.members.push(Member { subject: B.into(), role: "user".into() });
        let a = apply(&r, &ctx, &mut gw, &mut grants(&[(1, &[A, B])]), input(&ctx, 1, &[A, B]));
        assert_eq!(a.acknowledge, Some(1), "{a:?}");
        let mut listed: Vec<serde_json::Value> =
            ctx.want.members.iter().map(|m| serde_json::json!({"subject": m.subject, "role": m.role})).collect();
        listed.push(serde_json::json!({"subject": B, "role": "user"}));
        listed.push(serde_json::json!({"subject": A, "role": "user"}));
        assert_eq!(serde_json::to_value(&a).unwrap()["members"], serde_json::Value::Array(listed), "{a:?}");
        // A person read back in a second role is not the access: no revision, and both rows named.
        let mut doubled = set_up(&ctx);
        doubled.members.push(Member { subject: A.into(), role: "user".into() });
        doubled.members.push(Member { subject: A.into(), role: "admin".into() });
        let a = apply(&r, &ctx, &mut doubled, &mut grants(&[(2, &[A])]), input(&ctx, 2, &[A]));
        assert_eq!(a.acknowledge, None, "{a:?}");
        assert_eq!(a.members.iter().filter(|m| m.subject == A).count(), 2, "{a:?}");
        assert!(a.problems.iter().any(|p| p.contains(A) && p.contains("admin")), "{a:?}");
        // A removal the gateway says yes to and does not do: the read back names A still, and no revision.
        let mut stubborn = set_up(&ctx);
        stubborn.members.push(Member { subject: A.into(), role: "user".into() });
        stubborn.keep_on_remove = vec![A.into()];
        let a = apply(&r, &ctx, &mut stubborn, &mut grants(&[(2, &[B])]), input(&ctx, 2, &[B]));
        assert_eq!(a.acknowledge, None, "{a:?}");
        assert!(a.members.iter().any(|m| m.subject == A), "{a:?}");
        // Refused before anything is read (another gateway's access): no members.
        let mut other = input(&ctx, 3, &[B]);
        other.gateway_id = format!("{}x", ctx.gateway_id);
        let a = apply(&r, &ctx, &mut set_up(&ctx), &mut FakeGovern::passes(1), other);
        assert_eq!((a.state, a.members.len()), (State::Refused, 0), "{a:?}");
    }

    /// The input comes from a pipe only, never an argument, a terminal or the environment; only an ordinary member's
    /// subject is taken, and nothing of a refused line is repeated.
    #[test]
    fn the_input_is_the_authorization_then_govern_access_and_nothing_else() {
        let (_r, ctx) = installed();
        let good = stdin(&ctx, 7, &[A]);
        let i = read_input(std::iter::empty(), &mut good.as_bytes(), false).unwrap();
        assert_eq!((i.revision, i.people.as_slice(), i.gateway_id == ctx.gateway_id), (7, &[A.to_string()][..], true));
        assert!(!format!("{i:?}").contains(AUTH), "the authorization is never shown");
        assert!(read_input(std::iter::empty(), &mut good.as_bytes(), true).is_err(), "never a terminal");
        let env = [(OsString::from("LEAK"), OsString::from(AUTH))];
        let e = read_input(env.into_iter(), &mut good.as_bytes(), false).unwrap_err();
        assert!(e.reason.contains("LEAK") && !e.reason.contains(AUTH), "{e}");
        for bad in [
            good.replace("\"user\"", "\"admin\""),
            good.replace(A, "enclave/0d0e0f10-1112-4314-8516-171819202122"),
            good.replace("\"revision\":7", "\"revision\":0"),
            good.replace(AUTH, "ekds_short"),
            format!("{AUTH}\nnot json"),
        ] {
            let e = read_input(std::iter::empty(), &mut bad.as_bytes(), false).unwrap_err();
            assert!(!e.reason.contains(AUTH) && !e.reason.contains("ekds_short"), "{e}");
        }
        assert!(parse_args(&["--json".into()]).unwrap());
        let e = parse_args(&[AUTH.into()]).unwrap_err();
        assert!(!e.reason.contains(AUTH) && e.reason.contains("stdin only"), "{e}");
    }
}
