//! `ekka-desk-host gateway-setup [--json]`: the gateway's one-time setup, run as the developer, with a one-time
//! setup authorization from Govern on stdin.
//!
//! An owner or admin opens a setup transaction at Govern (`POST /govern/desk-gateways/{id}/setup`; `ekka desk
//! setup --local` does it) and gets an authorization `ekds_...`, said once. It reaches this command on stdin only:
//! never as an argument or an environment variable, where other processes on the Mac could read it, and never typed
//! at a terminal. This command checks it can use a pass before it spends the authorization: the gateway's admin
//! client (`gateway_grpc`, OpenShell's gRPC) is made and the gateway answers with verified TLS. It then redeems the authorization once at
//! `{issuer}/token` (RFC 8693, Govern's desk-pass contract section 3d) for a setup pass of at most 120 s, held in
//! memory, and brings the gateway to the desired state (`bootstrap::reconcile`): the `desks` workspace, the Enclave
//! and the adapter as ordinary members, the provider profiles, each read back. A second run changes nothing; a run
//! the pass outlived stops and resumes with a fresh authorization. Neither the authorization nor the pass is ever
//! printed, logged, written or passed to another program.
//!
//! The issuer is never taken from a file the developer can change: it is Govern's for the environment and the
//! organization, compiled in (`identity::issuer`), so the authorization is only ever sent to Govern. The gateway
//! is the one root recorded for this installation (`D/gateway-registration.json`).
//!
//! What the last setup read back is kept in `D/gateway/setup.json` (no secret in it), so `status` can say whether
//! the gateway was set up for this installation, this Enclave, this release's profiles and the organization's own,
//! and when. It names every organization profile it found at the gateway, so a later setup knows which of them to
//! remove once their files are gone, and `status` can say where each stands.

use std::ffi::OsString;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::adapter;
use crate::apply::Owners;
use crate::binding::Binding;
use crate::bootstrap::{self, Desired, GatewayAdmin, Member, Pass, ProviderProfile, SetupPass, Stop};
use crate::error::{failed, refused, usage, Result};
use crate::fsx::{self, Owner, Walk};
use crate::net::FormPost;
use crate::platform::os::{self, Layout};
use crate::profiles::{OrgRecord, OrgState};
use crate::registration;

pub const RECORD: &str = "setup.json";
pub const RECORD_SCHEMA: &str = "ekka-desk-host.gateway-setup/v1";
pub const RESULT_SCHEMA: &str = "ekka-desk-host.gateway-setup-result/v1";
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const SETUP_TOKEN_TYPE: &str = "urn:ekka:params:oauth:token-type:desk-setup-authorization";
const PREFIX: &str = "ekds_";
/// A setup pass lives at most this long (Govern's contract); a longer `expires_in` is not believed.
const PASS_SECONDS: u64 = 120;
/// The authorization line and at most `bootstrap::MAX_PEOPLE` person lines of 44 bytes each.
const MAX_STDIN: u64 = 64 * 1024;

/// The one-time setup authorization, zeroed when dropped. `Debug` never shows it.
pub struct Authorization(Zeroizing<String>);

impl Authorization {
    /// Only after `is_authorization` held: the caller has checked its shape.
    pub(crate) fn checked(s: &str) -> Self {
        Authorization(Zeroizing::new(s.to_string()))
    }
    fn secret(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authorization(<held in memory, never shown>)")
    }
}

pub(crate) fn is_authorization(s: &str) -> bool {
    s.strip_prefix(PREFIX).is_some_and(|rest| {
        rest.len() == 43 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// The server can name the registered Enclave. Arguments may contain an authorization and are never echoed.
fn parse_args(args: &[String], server: bool) -> Result<(bool, Option<&str>)> {
    match args {
        [] => Ok((false, None)),
        [j] if j == "--json" => Ok((true, None)),
        [j, flag, node] if server && j == "--json" && flag == "--enclave-id" && crate::util::is_uuid(node) => {
            Ok((true, Some(node)))
        }
        _ if args.iter().any(|a| a.contains(PREFIX)) => Err(refused(format!(
            "the setup authorization is read from stdin only, never from the command line, where every process on \
             this {} can read it; nothing was sent. Open a new one, it may have been seen",
            os::MACHINE
        ))),
        _ if server => {
            Err(usage("Use gateway-setup --json with an optional --enclave-id <id>. Send the authorization on stdin."))
        }
        _ => Err(usage("gateway-setup takes only --json; the setup authorization comes on stdin")),
    }
}

/// What `gateway-setup` reads on stdin: the one-time authorization on the first line, then the people Govern grants
/// the gateway, one `person/{user}` per line (none on a Mac, where the developer works through the adapter).
#[derive(Debug)]
pub struct Input {
    pub authorization: Authorization,
    pub people: Vec<String>,
}

/// The input, from stdin only: refused when an environment variable holds an authorization (named, never shown),
/// when stdin is a terminal (it would be on the screen), and unless the first line is exactly one authorization and
/// every other line one person's subject. A line that is not is never repeated: it might be a secret.
pub fn read_input(
    env: impl Iterator<Item = (OsString, OsString)>,
    stdin: &mut dyn Read,
    terminal: bool,
) -> Result<Input> {
    let found: Vec<String> = env
        .filter(|(_, v)| v.as_encoded_bytes().windows(PREFIX.len()).any(|w| w == PREFIX.as_bytes()))
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    if !found.is_empty() {
        return Err(refused(format!(
            "the environment variable {} holds what looks like a setup authorization; it is read from stdin only. \
             Unset it, and open a new authorization: it may have been seen. Nothing was sent",
            found.join(", ")
        )));
    }
    if terminal {
        return Err(refused(
            "the setup authorization comes on stdin from a pipe, never typed at a terminal: ekka desk setup passes \
             it",
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    stdin.take(MAX_STDIN + 1).read_to_end(&mut raw).map_err(|e| failed(format!("reading stdin: {e}")))?;
    // Checked in place, then copied once into memory that is wiped: bytes that are not UTF-8 are never copied at all.
    let text = Zeroizing::new(std::str::from_utf8(&raw).map(str::to_owned).unwrap_or_default());
    let not_one = || {
        refused(
            "stdin does not start with one setup authorization (ekds_ and 43 base64url characters); nothing was sent",
        )
    };
    if raw.len() as u64 > MAX_STDIN {
        return Err(not_one());
    }
    let mut lines: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    if lines.len() > 1 && lines.last() == Some(&"") {
        lines.pop();
    }
    let first = lines.first().copied().unwrap_or_default();
    if !is_authorization(first) {
        return Err(not_one());
    }
    let people: Vec<String> = lines[1..].iter().map(|l| l.to_string()).collect();
    if people.len() > bootstrap::MAX_PEOPLE {
        return Err(refused(format!("stdin names more than {} people; nothing was sent", bootstrap::MAX_PEOPLE)));
    }
    if let Some(n) = people.iter().position(|p| !bootstrap::is_person_subject(p)) {
        return Err(refused(format!(
            "line {} of stdin is not a person's subject (person/ and a lowercase UUID); nothing was sent",
            n + 2
        )));
    }
    Ok(Input { authorization: Authorization(Zeroizing::new(first.to_string())), people })
}

/// What setup needs to know about this installation, read and checked before the authorization is touched.
#[derive(Debug, Clone)]
pub struct Context {
    pub binding: Binding,
    pub gateway_id: String,
    /// Govern's token endpoint for this organization: computed, never read from a file.
    pub token_endpoint: String,
    pub want: Desired,
}

fn d_dir(l: &Layout, owners: Owners) -> Result<OwnedFd> {
    match fsx::walk_trusted(&l.d(), &l.top, owners.root.uid, None)? {
        Walk::Found(fd, _) => Ok(fd),
        Walk::Missing(_) => Err(refused(format!(
            "this {}'s desk host is not installed for you: run ekka-desk-host install",
            os::MACHINE
        ))),
    }
}

impl Context {
    pub fn load_access(l: &Layout, owners: Owners) -> Result<Self> {
        Self::load_for(l, owners, false, None)
    }

    pub fn load(l: &Layout, owners: Owners) -> Result<Self> {
        Self::load_for(l, owners, true, None)
    }

    fn load_for(l: &Layout, owners: Owners, include_profiles: bool, public_node: Option<&str>) -> Result<Self> {
        let binding = Binding::read(&l.binding())?.ok_or_else(|| {
            refused(format!("this {}'s desk host is not installed: run ekka-desk-host install", os::MACHINE))
        })?;
        if public_node.is_none() && binding.uid != owners.dev.uid {
            return Err(refused(format!(
                "this {}'s desk host is installed for uid {}, not you",
                os::MACHINE,
                binding.uid
            )));
        }
        let d = d_dir(l, owners)?;
        let not_registered = || {
            refused(format!(
                "the gateway is not registered for this installation: register it ({}), put \
                 Govern's answer in the identity profile, and run install again",
                os::SETUP_COMMAND
            ))
        };
        let record = fsx::read_at(&d, registration::RECORD, 64 * 1024)?.ok_or_else(not_registered)?;
        let record: registration::Record = serde_json::from_slice(&record).map_err(|_| not_registered())?;
        let issuer = crate::identity::issuer(&binding.env, &binding.org)?;
        if record.installation_id != binding.installation_id || record.issuer != issuer {
            return Err(not_registered());
        }
        crate::identity::gateway_class(&record.gateway_id)?;
        let node = if let Some(node) = public_node {
            let machine = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, owners.root.uid, None)?;
            let settings = crate::service_setup::json_at(&machine, crate::service_setup::SETTINGS)?
                .ok_or_else(|| refused("The host has not applied the Enclave settings yet."))?;
            crate::service_setup::settings_match(&settings, &binding, node, &record.gateway_id)?;
            node.to_owned()
        } else {
            let enclave =
                adapter::read_enclave_values(&adapter::enclave_env_path(l, &binding.env))?.ok_or_else(|| {
                    refused(format!(
                        "the Enclave is not enrolled yet: enroll it ({}), then run install again",
                        os::SETUP_COMMAND
                    ))
                })?;
            if enclave.tenant_id != binding.org {
                return Err(refused("the Enclave is enrolled in another organization than this host is bound to"));
            }
            enclave.node_id
        };
        // The organization's own profiles, read and checked as install read them; one that is not right refuses
        // setup before the authorization is read. Only those install listed in the ceiling record, with the same
        // hosts, are imported; the others wait for install. An access apply reads no profiles.
        let (listed, waiting) = if include_profiles {
            let org = crate::profiles::read_org(&l.top, &l.org_profiles(), owners.root.uid)?;
            let ceiling = crate::records::read_ceiling(&l.top, &l.records(), owners.root.uid)?;
            crate::records::listed(&org, ceiling.as_ref())
        } else {
            (Vec::new(), Vec::new())
        };
        let mut want =
            Desired::for_subjects(&format!("enclave/{node}"), &format!("adapter/{}", binding.installation_id), &listed)
                .map_err(|s| failed(format!("{s:?}")))?;
        if include_profiles {
            want = want.waiting(waiting).after(&found_before(l, owners, &record.gateway_id, &binding.installation_id));
        }
        Ok(Context { token_endpoint: format!("{issuer}/token"), gateway_id: record.gateway_id, binding, want })
    }
}

/// The last setup's record, whatever it came to, if there is one that can be read.
pub(crate) fn last_record(l: &Layout, owners: Owners) -> Option<SetupRecord> {
    gateway_dir(l, owners)
        .ok()
        .and_then(|d| fsx::read_at(&d, RECORD, 256 * 1024).ok().flatten())
        .and_then(|b| serde_json::from_slice::<SetupRecord>(&b).ok())
        .filter(|r| r.schema == RECORD_SCHEMA)
}

/// The organization profiles the last setup of this gateway and installation found at the gateway, by its record.
/// None when there is no such record, or it cannot be read: then nothing is removed.
fn found_before(l: &Layout, owners: Owners, gateway_id: &str, installation_id: &str) -> Vec<OrgRecord> {
    match last_record(l, owners) {
        Some(r) if r.gateway_id == gateway_id && r.installation_id == installation_id => r.organization_profiles,
        _ => Vec::new(),
    }
}

/// The organization's profiles as `status` shows them, whatever the last setup came to: each file in the folder,
/// loaded, differing at the gateway, or waiting for setup; and each one still at the gateway whose file is gone.
pub fn organization(l: &Layout, owners: Owners) -> Vec<OrgRecord> {
    let recorded = Binding::read(&l.binding())
        .ok()
        .flatten()
        .and_then(|b| last_record(l, owners).filter(|r| r.installation_id == b.installation_id))
        .map(|r| r.organization_profiles)
        .unwrap_or_default();
    match crate::profiles::read_org(&l.top, &l.org_profiles(), owners.root.uid) {
        Ok(folder) => crate::profiles::shown(&folder, &recorded),
        // The folder cannot be read (the records check says why): what the last setup found.
        Err(_) => recorded,
    }
}

/// Govern's side of setup: redeems the one authorization, once, for one pass.
pub struct GovernExchange<'a> {
    post: &'a mut dyn FormPost,
    token_endpoint: String,
    authorization: Option<Authorization>,
    now: &'a dyn Fn() -> SystemTime,
    /// The authorization was sent: whatever the answer, it may have been redeemed.
    pub sent: bool,
    /// A pass was issued, so the gateway may have been called.
    pub issued: bool,
    /// What Govern's pass says the members are, when it is a member reconcile's.
    pub granted: Option<Grant>,
}

/// A member reconcile's pass names the people and the access revision they are the members of
/// (`ekka_people`, `ekka_access_revision`). Only these people are ever applied by `gateway-access`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub people: Vec<String>,
    pub revision: u64,
}

impl<'a> GovernExchange<'a> {
    pub fn new(
        post: &'a mut dyn FormPost,
        token_endpoint: String,
        authorization: Authorization,
        now: &'a dyn Fn() -> SystemTime,
    ) -> Self {
        GovernExchange {
            post,
            token_endpoint,
            authorization: Some(authorization),
            now,
            sent: false,
            issued: false,
            granted: None,
        }
    }
}

/// A code from a refusal's body, only when it is one (capitals and underscores): nothing else of it is repeated.
fn code_of(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    v["code"]
        .as_str()
        .filter(|c| (1..=64).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
        .unwrap_or("no code")
        .to_string()
}

/// The pass and what Govern says beside it, or the one rule the answer broke. A rule is said by the field's name
/// and what is wrong with it, never by a value: the answer holds a pass.
///
/// Govern's desk-pass answers, by what they are for:
///
/// - a SETUP authorization: `ekka_people` (who its setup makes members, possibly nobody) and NO
///   `ekka_access_revision`. A setup is not an access revision, so it is never an access to apply: `None`.
/// - a MEMBER RECONCILE authorization: `ekka_people` and `ekka_access_revision` together: `Some`.
/// - any other pass: neither.
///
/// So people may come without a revision, and a revision never comes without its people. Whatever is there must be
/// well formed: each a person's subject, at most `bootstrap::MAX_PEOPLE`, a revision in Govern's range.
fn read_answer(body: &[u8]) -> std::result::Result<(String, u64, Option<Grant>), String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "it is not a JSON object")?;
    let a = v.as_object().ok_or("it is not a JSON object")?;
    let token = a.get("access_token").and_then(|t| t.as_str()).ok_or("access_token is missing or is not text")?;
    if token.is_empty() {
        return Err("access_token is empty".into());
    }
    if token.len() > 16 * 1024 {
        return Err("access_token is longer than 16 KiB".into());
    }
    if !token.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err("access_token has a character that is not printable ASCII".into());
    }
    if !a.get("token_type").and_then(|t| t.as_str()).is_some_and(|t| t.eq_ignore_ascii_case("Bearer")) {
        return Err("token_type is not Bearer".into());
    }
    let expires_in = a
        .get("expires_in")
        .and_then(serde_json::Value::as_u64)
        .ok_or("expires_in is missing or is not a whole number of seconds")?;
    if expires_in < 1 {
        return Err("expires_in is less than 1 second".into());
    }
    let people = match a.get("ekka_people").filter(|p| !p.is_null()) {
        None => None,
        Some(p) => {
            let list: Vec<String> = p
                .as_array()
                .and_then(|l| l.iter().map(|e| e.as_str().map(str::to_owned)).collect())
                .ok_or("ekka_people is not a list of text")?;
            if list.len() > bootstrap::MAX_PEOPLE {
                return Err(format!("ekka_people has more than {} people", bootstrap::MAX_PEOPLE));
            }
            if !list.iter().all(|p| bootstrap::is_person_subject(p)) {
                return Err("ekka_people has an entry that is not a person's subject".into());
            }
            Some(list)
        }
    };
    let grant = match (people, a.get("ekka_access_revision").filter(|r| !r.is_null())) {
        (_, None) => None,
        (None, Some(_)) => return Err("ekka_access_revision is there without ekka_people".into()),
        (Some(people), Some(r)) => {
            let revision = r.as_u64().ok_or("ekka_access_revision is not a whole number")?;
            if !(1..=crate::gateway_access::MAX_REVISION).contains(&revision) {
                return Err(format!(
                    "ekka_access_revision is not between 1 and {}",
                    crate::gateway_access::MAX_REVISION
                ));
            }
            Some(Grant { people, revision })
        }
    };
    Ok((token.to_owned(), expires_in, grant))
}

/// Govern's answer as a pass, or why there is none. The pass ends `expires_in` (at most 120 s) after `sent_at`.
/// With it, for a member reconcile only, the people and revision it names (`read_answer`). An answer that breaks a
/// rule is not a token answer, and the refusal names the rule.
pub fn answer_from(status: u16, body: &[u8], sent_at: SystemTime) -> std::result::Result<(Pass, Option<Grant>), Stop> {
    // Only a refusal's body is read for its code: an answer holding a pass is read once, into the pass.
    let code = if status == 200 { String::new() } else { code_of(body) };
    let fresh = format!("open a new setup authorization ({})", os::SETUP_COMMAND);
    match status {
        200 => {}
        400 => {
            return Err(Stop::Failed(format!(
                "Govern refused the exchange as malformed (400, {code}); this is a fault in ekka-desk-host"
            )))
        }
        401 => {
            return Err(Stop::Refused(format!(
                "Govern refused the setup authorization (401, {code}): it was used, closed or expired. Nothing was \
                 changed; {fresh}"
            )))
        }
        403 => {
            return Err(Stop::Refused(format!(
                "Govern refused (403, {code}): no desk access for this gateway. Whoever opened the setup must still \
                 hold org.manage, and the gateway must be registered and not retired. Nothing was changed"
            )))
        }
        409 => {
            return Err(Stop::Failed(format!(
                "Govern refused (409, {code}): the Enclave's class is no longer the gateway's; retire the \
                 registration and register again. Nothing was changed"
            )))
        }
        503 => {
            return Err(Stop::Pending(format!(
                "Govern cannot issue a pass now (503, {code}); nothing was changed. Try again later and {fresh}"
            )))
        }
        s => return Err(Stop::Failed(format!("Govern answered {s} ({code}); nothing was changed"))),
    }
    let (token, expires_in, grant) = read_answer(body)
        .map_err(|rule| Stop::Failed(format!("Govern's answer is not a token answer: {rule}; nothing was changed")))?;
    let lifetime = expires_in.min(PASS_SECONDS);
    Ok((Pass::new(token, sent_at + Duration::from_secs(lifetime)), grant))
}

impl SetupPass for GovernExchange<'_> {
    fn obtain(&mut self, gateway_audience: &str) -> std::result::Result<Pass, Stop> {
        // One authorization, one pass: asking again means a fresh authorization.
        let auth = self.authorization.take().ok_or(Stop::Expired)?;
        let form = [
            ("grant_type", GRANT_TYPE),
            ("audience", gateway_audience),
            ("subject_token", auth.secret()),
            ("subject_token_type", SETUP_TOKEN_TYPE),
        ];
        let sent_at = (self.now)();
        self.sent = true;
        let answer = self.post.post_form(&self.token_endpoint, &form);
        drop(auth);
        let (status, body) = answer.map_err(|e| {
            Stop::Pending(format!(
                "Govern's token endpoint did not answer ({}); nothing was changed at the gateway. The authorization \
                 may have been used: open a new one ({})",
                e.reason,
                os::SETUP_COMMAND
            ))
        })?;
        let (pass, granted) = answer_from(status, &body, sent_at)?;
        self.issued = true;
        self.granted = granted;
        Ok(pass)
    }
}

/// A gateway admin client that could not be made (its CA unreadable, say): no call is ever made, and `available`
/// says why before any authorization is redeemed.
pub struct Unavailable(pub String);

impl GatewayAdmin for Unavailable {
    fn available(&self) -> std::result::Result<(), String> {
        Err(self.0.clone())
    }
    fn workspace_exists(&mut self, _: &Pass, _: &str) -> std::result::Result<bool, Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn create_workspace(&mut self, _: &Pass, _: &str) -> std::result::Result<(), Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn members(&mut self, _: &Pass, _: &str) -> std::result::Result<Vec<Member>, Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn add_member(&mut self, _: &Pass, _: &str, _: &Member) -> std::result::Result<(), Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn remove_member(&mut self, _: &Pass, _: &str, _: &str) -> std::result::Result<(), Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn profiles(&mut self, _: &Pass) -> std::result::Result<Vec<ProviderProfile>, Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn import_profiles(&mut self, _: &Pass, _: &[ProviderProfile]) -> std::result::Result<(), Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn delete_profile(&mut self, _: &Pass, _: &str) -> std::result::Result<(), Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
    fn providers_using(&mut self, _: &Pass, _: &str, _: &str) -> std::result::Result<Vec<String>, Stop> {
        Err(Stop::Pending(self.0.clone()))
    }
}

/// What the last setup that reached the gateway read back. No secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRecord {
    pub schema: String,
    pub gateway_id: String,
    pub installation_id: String,
    /// `Desired::digest` of what this setup brought the gateway to.
    pub desired_sha256: String,
    /// The gateway read back exactly what was wanted.
    pub ready: bool,
    /// The people the gateway last read back as members (`person/{user}`, sorted): Govern's grants when setup ran,
    /// or when an access apply (`gateway-access`) last read them back.
    #[serde(default)]
    pub people: Vec<String>,
    /// Every organization profile at the gateway after this setup: by name, the SHA-256 of its file, and whether
    /// the gateway holds it as that file.
    #[serde(default)]
    pub organization_profiles: Vec<OrgRecord>,
    pub changed: Vec<String>,
    pub problems: Vec<String>,
    pub finished_at_unix: u64,
}

/// How a setup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The gateway read back exactly what was wanted.
    Done,
    /// The gateway holds something other than what was wanted (named in `problems`), left as it is.
    NotReady,
    /// Nothing more can be done now (named in `reason`); run again, with a fresh authorization if it was used.
    Waiting,
    /// Govern or this host refused (named in `reason`); nothing was changed at the gateway.
    Refused,
    /// A step failed part way (named in `reason`); what was done stays done.
    Failed,
}

/// What `gateway-setup` prints: no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetupResult {
    pub schema: &'static str,
    pub ok: bool,
    pub state: State,
    pub gateway_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub changed: Vec<String>,
    pub problems: Vec<String>,
    /// The authorization was sent to Govern: a run after this one needs a fresh authorization.
    pub authorization_used: bool,
}

impl SetupResult {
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
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The gateway's one-time setup with one authorization. `gateway_answers` probes the gateway before the
/// authorization is spent; `keep` saves the record of a setup that reached the gateway.
pub fn setup(
    ctx: &Context,
    authorization: Authorization,
    govern: &mut dyn FormPost,
    gateway: &mut dyn GatewayAdmin,
    gateway_answers: &mut dyn FnMut() -> std::result::Result<(), String>,
    keep: &mut dyn FnMut(&SetupRecord) -> Result<()>,
    now: &dyn Fn() -> SystemTime,
) -> SetupResult {
    let mut out = SetupResult {
        schema: RESULT_SCHEMA,
        ok: false,
        state: State::Waiting,
        gateway_id: ctx.gateway_id.clone(),
        reason: None,
        changed: Vec::new(),
        problems: Vec::new(),
        authorization_used: false,
    };
    let unused = "the authorization was not used";
    if let Err(why) = gateway.available() {
        out.reason = Some(format!("{why}; {unused}"));
        return out;
    }
    if let Err(why) = gateway_answers() {
        out.reason = Some(format!(
            "the gateway does not answer with verified TLS on 127.0.0.1:8080 ({why}); start it with \
             ekka-desk-host install; {unused}"
        ));
        return out;
    }
    let mut exchange = GovernExchange::new(govern, ctx.token_endpoint.clone(), authorization, now);
    let result = bootstrap::reconcile(&mut exchange, gateway, &ctx.gateway_id, &ctx.want, now);
    out.authorization_used = exchange.sent;
    let reached = exchange.issued;
    // Stopped part way, any of the organization's profiles may be at the gateway: the wanted ones, those whose files
    // wait for install, and those on their way out. A later setup removes only what it finds there, never a wanted or
    // shipped one.
    let mut found = ctx.want.organization.clone();
    let earlier = ctx
        .want
        .carried
        .iter()
        .map(|r| OrgRecord { state: OrgState::Differs, ..r.clone() })
        .chain(ctx.want.retire.iter().map(|r| OrgRecord { state: OrgState::Leaving, ..r.clone() }));
    for r in earlier.collect::<Vec<_>>() {
        if !found.iter().any(|l| l.name == r.name) {
            found.push(r);
        }
    }
    let (ready, changed, problems) = match result {
        Ok(r) => {
            out.state = if r.ready { State::Done } else { State::NotReady };
            found = r.organization;
            (r.ready, r.changed, r.problems)
        }
        Err(stop) => {
            let (state, why) = match stop {
                Stop::Expired => (
                    State::Waiting,
                    format!(
                        "the setup pass ended part way; what was done stays done. Run setup again with a fresh \
                         authorization ({}) to finish it",
                        os::SETUP_COMMAND
                    ),
                ),
                Stop::Pending(why) => (State::Waiting, why),
                Stop::Refused(why) => (State::Refused, why),
                Stop::Failed(why) => (State::Failed, format!("the gateway's setup: {why}")),
            };
            out.state = state;
            out.reason = Some(why.clone());
            (false, Vec::new(), vec![why])
        }
    };
    out.changed = changed.clone();
    out.problems = problems.clone();
    out.ok = out.state == State::Done;
    if reached {
        let record = SetupRecord {
            schema: RECORD_SCHEMA.into(),
            gateway_id: ctx.gateway_id.clone(),
            installation_id: ctx.binding.installation_id.clone(),
            desired_sha256: ctx.want.digest(),
            ready,
            people: ctx.want.people.clone(),
            organization_profiles: found,
            changed,
            problems,
            finished_at_unix: secs(now()),
        };
        if let Err(e) = keep(&record) {
            out.ok = false;
            out.state = State::Failed;
            out.reason = Some(format!("the setup ran, and its record was not saved: {}", e.reason));
        }
    }
    out
}

/// The folder the setup record is kept in, the developer's own (`Layout::gateway_setup_dir`): `D/gateway` on a Mac,
/// `D/run` on a Linux server, where the gateway's own folder is another user's.
pub(crate) fn gateway_dir(l: &Layout, owners: Owners) -> Result<OwnedFd> {
    let dir = l.gateway_setup_dir();
    let name = dir.file_name().and_then(|n| n.to_str()).ok_or_else(|| failed("the setup folder has no name"))?;
    fsx::private_dir(&d_dir(l, owners)?, name, &dir, owners.dev.uid)?
        .ok_or_else(|| refused(format!("{} is not there: run ekka-desk-host install", dir.display())))
}

pub(crate) fn lock_gateway(l: &Layout, owners: Owners) -> Result<OwnedFd> {
    let dir = gateway_dir(l, owners)?;
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| failed(format!("locking the gateway folder: {e}")))?;
    Ok(dir)
}

/// Saves the record in `D/gateway/setup.json`, the developer's, 0600, atomically.
pub fn keep_record(l: &Layout, owners: Owners, r: &SetupRecord) -> Result<()> {
    write_record(&gateway_dir(l, owners)?, owners.dev, r)
}

fn write_record(dir: &OwnedFd, owner: Owner, r: &SetupRecord) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(r).map_err(|e| failed(e.to_string()))?;
    bytes.push(b'\n');
    fsx::write_at(dir, RECORD, &bytes, 0o600, owner).map(|_| ())
}

/// Whether the gateway was set up for this installation, its Enclave, this release's profiles and the
/// organization's own, by what the last setup read back: its record (the people it made members, the organization
/// profiles it loaded); why not when it was not.
pub fn check(l: &Layout, owners: Owners) -> std::result::Result<SetupRecord, String> {
    let ctx = Context::load(l, owners).map_err(|e| format!("not done: {}", e.reason))?;
    let again = format!("run it again ({})", os::SETUP_COMMAND);
    let bytes = fsx::read_at(&gateway_dir(l, owners).map_err(|e| e.reason)?, RECORD, 256 * 1024)
        .map_err(|e| e.reason)?
        .ok_or_else(|| format!("not done: the gateway's one-time setup has not run; {} runs it", os::SETUP_COMMAND))?;
    let r: SetupRecord =
        serde_json::from_slice(&bytes).map_err(|_| format!("{} is not a setup record; {again}", RECORD))?;
    if r.schema != RECORD_SCHEMA || r.gateway_id != ctx.gateway_id || r.installation_id != ctx.binding.installation_id {
        return Err(format!("the recorded setup was for another gateway or installation; {again}"));
    }
    if r.desired_sha256 != ctx.want.digest() {
        return Err(format!("the recorded setup is for another Enclave or other provider profiles; {again}"));
    }
    if !r.ready {
        return Err(format!("the last setup did not finish: {}; {again}", r.problems.join("; ")));
    }
    Ok(r)
}

/// The command: as the developer, never root.
/// What `gateway-setup` holds before it reads the authorization.
struct Prepared {
    _lock: OwnedFd,
    ctx: Context,
    /// An administrator's own setup folder on a server (`--enclave-id`): where the record goes, for root to collect.
    output_dir: Option<OwnedFd>,
}

/// The lock and the installation's facts, before the authorization is read.
///
/// WHO RUNS THIS DECIDES WHICH FOLDER IT HOLDS. A Mac's developer, and a server's service, hold their own setup
/// folder (`gateway_dir`: the run folder on a server), as the access follower does. An administrator on a server
/// (`node`: `ekka desk setup` ran as the person who ran the install) is not the service: the run folder is the
/// service user's alone, and opening it stopped every such setup with "Permission denied" before it began. The
/// administrator holds their own setup folder, the one root made for them, and never opens the service's. Root
/// holds the service's for them (`hold_for_admin_setup`).
fn prepare(l: &Layout, owners: Owners, node: Option<&str>) -> Result<Prepared> {
    if node.is_none() {
        let lock = lock_gateway(l, owners)?;
        return Ok(Prepared { _lock: lock, ctx: Context::load_for(l, owners, true, None)?, output_dir: None });
    }
    let uid = owners.dev.uid;
    let machine = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, owners.root.uid, None)?;
    let name = crate::service_setup::workspace(uid);
    let open = || {
        fsx::private_dir(&machine, &name, &l.ekka_dev().join(&name), uid)?
            .ok_or_else(|| refused("The installer has not prepared the admin setup folder."))
    };
    // A lock is held by the open folder, so the lock and the folder the record is written through are opened apart.
    let lock = open()?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| failed(format!("locking the admin setup folder: {e}")))?;
    let ctx = Context::load_for(l, owners, true, node)?;
    Ok(Prepared { _lock: lock, ctx, output_dir: Some(open()?) })
}

/// The access record is marked before any member changes. An administrator on a server cannot write the service's
/// record; root marked it before it ran their setup (`hold_for_admin_setup`).
fn mark_before_members_change(l: &Layout, owners: Owners, admin: bool) -> Result<()> {
    if admin {
        return Ok(());
    }
    crate::gateway_access::mark_needs_apply(l, owners)
}

/// Root's part of an administrator's gateway setup on a server, done before root runs their `ekka desk setup`.
///
/// The setup changes the gateway's members, and two things guard that against the Enclave's access follower
/// (`gateway-access`): one of them runs at a time, by a lock on the service's run folder, and the access record is
/// marked as needing an apply before any member changes. Both live in the service's run folder, the service user's
/// alone, which the administrator cannot open and must never be let into. So root, who runs the administrator's
/// setup, takes the lock and makes the mark for it, and holds the lock until that setup has ended. `owners.dev` is
/// the service's user here. `None` when the run folder is not made yet: there is no record to guard and no follower.
pub(crate) fn hold_for_admin_setup(l: &Layout, owners: Owners) -> Result<Option<OwnedFd>> {
    if !l.gateway_setup_dir().is_dir() {
        return Ok(None);
    }
    let lock = lock_gateway(l, owners)?;
    crate::gateway_access::mark_needs_apply(l, owners)?;
    Ok(Some(lock))
}

pub fn command(args: &[String]) -> Result<ExitCode> {
    let (json, node) = parse_args(args, cfg!(target_os = "linux"))?;
    let uid = rustix::process::getuid().as_raw();
    if node.is_none() && (uid == 0 || rustix::process::geteuid().as_raw() == 0) {
        return Err(usage("run gateway-setup as yourself, not as root"));
    }
    let user = os::user_by_uid(uid)?;
    let l = Layout::system(uid, user.home.clone());
    let dev = Owner { uid, gid: user.gid };
    // The gateway's own folder and keys are never read here: only the developer's (`ekka`'s) and root's.
    let owners = Owners { root: Owner { uid: 0, gid: 0 }, dev, gateway: dev };
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    // Everything about this installation is checked before the authorization is read.
    let Prepared { _lock, ctx, output_dir } = prepare(&l, owners, node)?;
    let input = read_input(std::env::vars_os(), &mut std::io::stdin().lock(), terminal)?;
    let want = ctx.want.clone().with_people(input.people).map_err(|s| match s {
        Stop::Failed(why) | Stop::Pending(why) | Stop::Refused(why) => refused(why),
        Stop::Expired => refused("the people could not be taken"),
    })?;
    let ctx = Context { want, ..ctx };
    let ca = std::fs::read(l.tls_dir().join(os::CA_CERT)).unwrap_or_default();
    let addr = std::net::SocketAddr::from((crate::tls::GATEWAY_IP, os::GATEWAY_PORT));
    // The gateway's admin API over TLS that trusts this installation's CA only, by the gateway's own name.
    let mut gateway: Box<dyn GatewayAdmin> =
        match crate::gateway_grpc::GatewayGrpc::new(&format!("https://{addr}"), &ca, crate::tls::GATEWAY_DNS) {
            Ok(g) => Box::new(g),
            Err(e) => Box::new(Unavailable(format!("the gateway's admin client: {}", e.reason))),
        };
    // Before any member changes: Govern's access revision recorded may no longer be what the gateway holds.
    mark_before_members_change(&l, owners, output_dir.is_some())?;
    let result = setup(
        &ctx,
        input.authorization,
        &mut crate::net::Https,
        gateway.as_mut(),
        &mut || crate::tls::probe(addr, crate::tls::GATEWAY_DNS, &ca).map_err(|e| e.reason),
        &mut |r| match &output_dir {
            Some(dir) => write_record(dir, dev, r),
            None => keep_record(&l, owners, r),
        },
        &SystemTime::now,
    );
    if json {
        println!("{}", serde_json::to_string_pretty(&result).map_err(|e| failed(e.to_string()))?);
    } else {
        for c in &result.changed {
            println!("   changed: {c}");
        }
        for p in &result.problems {
            println!("   problem: {p}");
        }
        if let Some(r) = &result.reason {
            println!("   {r}");
        }
        println!("{}", if result.ok { "the gateway is set up" } else { "the gateway is not set up" });
    }
    Ok(ExitCode::from(result.exit_code()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::apply::tests::{owners, registered, rig, Rig};
    use crate::bootstrap::tests::FakeGateway;
    use std::cell::RefCell;

    const AUTH: &str = "ekds_Q2xhdWRlIGRvZXMgbm90IGtub3cgdGhpcyBvbmUuIEd";

    fn auth() -> Authorization {
        read_input(std::iter::empty(), &mut format!("{AUTH}\n").as_bytes(), false).unwrap().authorization
    }

    /// Govern's token endpoint: the answers it gives, in order, and every form it was sent.
    pub(crate) struct FakeGovern {
        pub(crate) answers: Vec<(u16, String)>,
        pub(crate) forms: Vec<Vec<(String, String)>>,
        pub(crate) urls: Vec<String>,
    }

    impl FakeGovern {
        pub(crate) fn passes(n: usize) -> Self {
            let ok = r#"{"access_token":"the-setup-pass-NEVER-SHOWN","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":120,"scope":"workspace:read workspace:write provider:read provider:write"}"#;
            FakeGovern { answers: vec![(200, ok.into()); n], forms: Vec::new(), urls: Vec::new() }
        }
        pub(crate) fn answering(status: u16, body: &str) -> Self {
            FakeGovern { answers: vec![(status, body.into())], forms: Vec::new(), urls: Vec::new() }
        }
    }

    impl FormPost for FakeGovern {
        fn post_form(&mut self, url: &str, form: &[(&str, &str)]) -> Result<(u16, Zeroizing<Vec<u8>>)> {
            self.urls.push(url.into());
            self.forms.push(form.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
            let (s, b) = self.answers.remove(0);
            Ok((s, Zeroizing::new(b.into_bytes())))
        }
    }

    const NODE: &str = "2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19";

    /// An installed, registered tree with an enrolled Enclave, as setup finds one.
    pub(crate) fn installed() -> (Rig, Context) {
        let mut r = rig();
        let b = registered(&mut r, owners());
        std::fs::write(
            adapter::enclave_env_path(&r.layout, &b.env),
            format!(
                "EKKA_TENANT_ID={}\nEKKA_NODE_ID={NODE}\nEKKA_GOVERN_URL=https://govern.ekka.ai\n",
                crate::apply::tests::ORG
            ),
        )
        .unwrap();
        let ctx = Context::load(&r.layout, owners()).unwrap();
        (r, ctx)
    }

    fn run(r: &Rig, ctx: &Context, govern: &mut FakeGovern, gw: &mut dyn GatewayAdmin) -> SetupResult {
        let _lock = lock_gateway(&r.layout, owners()).unwrap();
        crate::gateway_access::mark_needs_apply(&r.layout, owners()).unwrap();
        setup(
            ctx,
            auth(),
            govern,
            gw,
            &mut || Ok(()),
            &mut |rec| keep_record(&r.layout, owners(), rec),
            &SystemTime::now,
        )
    }

    #[test]
    fn the_authorization_comes_on_stdin_only_and_is_never_echoed() {
        let e = parse_args(&[AUTH.to_string()], true).unwrap_err();
        assert_eq!(e.kind, crate::error::Kind::Refused);
        assert!(e.reason.contains("stdin only") && !e.reason.contains(AUTH), "{e}");
        let e = parse_args(&["--authorization".into(), AUTH.into()], true).unwrap_err();
        assert!(!e.reason.contains(AUTH));
        assert_eq!(parse_args(&["--yes".into()], true).unwrap_err().kind, crate::error::Kind::Usage);
        assert_eq!(parse_args(&["--json".into()], false).unwrap(), (true, None));
        let env =
            vec![(OsString::from("PATH"), OsString::from("/usr/bin")), (OsString::from("EKDS"), OsString::from(AUTH))];
        let e = read_input(env.into_iter(), &mut format!("{AUTH}\n").as_bytes(), false).unwrap_err();
        assert!(e.reason.contains("EKDS") && !e.reason.contains(AUTH), "{e}");
        let e = read_input(std::iter::empty(), &mut format!("{AUTH}\n").as_bytes(), true).unwrap_err();
        assert!(e.reason.contains("never typed at a terminal"), "{e}");
        for bad in [
            String::new(),
            "\n".into(),
            format!(" {AUTH}"),
            AUTH.replace("ekds_", "ekda_"),
            format!("{AUTH}x"),
            format!("{PERSON}\n{AUTH}\n"),
            "x".repeat(70_000),
        ] {
            let e = read_input(std::iter::empty(), &mut bad.as_bytes(), false).unwrap_err();
            assert!(
                e.reason.contains("does not start with one setup authorization") && !e.reason.contains(AUTH),
                "{e}"
            );
        }
        let i = read_input(std::iter::empty(), &mut format!("{AUTH}\r\n").as_bytes(), false).unwrap();
        assert_eq!(i.authorization.secret(), AUTH);
        assert!(i.people.is_empty(), "a Mac sends the authorization alone");
        assert!(!format!("{i:?}").contains(AUTH));
    }

    const PERSON: &str = "person/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    const PERSON_2: &str = "person/1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d5e";

    #[test]
    fn the_people_come_after_the_authorization_one_per_line_and_a_bad_line_is_never_repeated() {
        let i =
            read_input(std::iter::empty(), &mut format!("{AUTH}\n{PERSON}\r\n{PERSON_2}\n").as_bytes(), false).unwrap();
        assert_eq!(i.authorization.secret(), AUTH);
        assert_eq!(i.people, [PERSON, PERSON_2]);
        for (bad, line) in [
            (format!("{AUTH}\n{AUTH}\n"), 2),
            (format!("{AUTH}\n{PERSON}\n\n{PERSON_2}\n"), 3),
            (format!("{AUTH}\nenclave/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d\n"), 2),
            (format!("{AUTH}\n{PERSON} \n"), 2),
        ] {
            let e = read_input(std::iter::empty(), &mut bad.as_bytes(), false).unwrap_err();
            assert_eq!(e.kind, crate::error::Kind::Refused);
            assert_eq!(
                e.reason,
                format!(
                    "line {line} of stdin is not a person's subject (person/ and a lowercase UUID); nothing was sent"
                )
            );
            assert!(!e.reason.contains(AUTH) && !e.reason.contains("enclave/"), "{e}");
        }
        let many: String = std::iter::once(AUTH.to_string())
            .chain((0..=bootstrap::MAX_PEOPLE).map(|_| PERSON.to_string()))
            .collect::<Vec<_>>()
            .join("\n");
        let e = read_input(std::iter::empty(), &mut many.as_bytes(), false).unwrap_err();
        assert!(e.reason.contains("more than 1000 people"), "{e}");
    }

    #[test]
    fn the_exchange_sends_exactly_the_four_fields_to_governs_issuer_for_this_gateway() {
        let (r, ctx) = installed();
        let mut govern = FakeGovern::passes(1);
        let res = run(&r, &ctx, &mut govern, &mut FakeGateway::default());
        assert!(res.ok, "{res:?}");
        assert_eq!(
            govern.urls,
            [format!("https://govern.ekka.ai/oidc/orgs/{}/token", crate::apply::tests::ORG)],
            "Govern's issuer for the organization, compiled in"
        );
        let form: Vec<(&str, &str)> = govern.forms[0].iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(
            form,
            [
                ("grant_type", GRANT_TYPE),
                ("audience", crate::registration::tests::GATEWAY),
                ("subject_token", AUTH),
                ("subject_token_type", SETUP_TOKEN_TYPE),
            ]
        );
    }

    #[test]
    fn setup_twice_with_fresh_authorizations_changes_nothing_the_second_time() {
        let (r, ctx) = installed();
        let mut gw = FakeGateway::default();
        let first = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!((first.state, first.changed.len()), (State::Done, 1 + 2 + 5), "{first:?}");
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![]));
        let second = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(second.state, State::Done);
        assert!(second.changed.is_empty(), "a second run is a no-op: {:?}", second.changed);
        assert_eq!(gw.workspaces, ["desks"]);
        assert_eq!(gw.members, ctx.want.members);
        assert!(gw.bearers_seen.iter().all(|b| b == "the-setup-pass-NEVER-SHOWN"));
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![]));
    }

    #[test]
    fn the_record_names_the_people_a_setup_made_members_and_a_revocation_is_applied_next_time() {
        let (r, ctx) = installed();
        let mut gw = FakeGateway::default();
        let both = Context {
            want: ctx.want.clone().with_people(vec![PERSON_2.into(), PERSON.into()]).unwrap(),
            ..ctx.clone()
        };
        let first = run(&r, &both, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(first.state, State::Done, "{first:?}");
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![PERSON.to_string(), PERSON_2.to_string()]));
        assert_eq!(gw.members, both.want.all_members());

        let access = crate::gateway_access::Record {
            schema: crate::gateway_access::RECORD_SCHEMA.into(),
            gateway_id: ctx.gateway_id.clone(),
            installation_id: ctx.binding.installation_id.clone(),
            revision: 9,
            people: both.want.people.clone(),
            applied_at_unix: 1,
            needs_apply: false,
        };
        let path = r.layout.gateway_setup_dir().join(crate::gateway_access::RECORD);
        std::fs::write(&path, serde_json::to_vec(&access).unwrap()).unwrap();
        // A setup, even one that changes no member, may change them: the revision is kept, so a stale read is still
        // refused, and status shows none, so the Enclave applies Govern's access again.
        assert!(run(&r, &both, &mut FakeGovern::passes(1), &mut gw).ok);
        let kept = crate::gateway_access::applied(&r.layout, owners()).unwrap().unwrap();
        assert_eq!((kept.revision, kept.needs_apply), (9, true));
        assert_eq!(crate::status::status_with(&r.layout, &r.pins, None, owners()).gateway_access_revision, None);
        let one = Context { want: ctx.want.clone().with_people(vec![PERSON.into()]).unwrap(), ..ctx.clone() };
        let second = run(&r, &one, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(
            (second.state, second.changed.clone()),
            (State::Done, vec![format!("removed {PERSON_2} from desks")])
        );
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![PERSON.to_string()]));
        assert_eq!(crate::gateway_access::applied(&r.layout, owners()).unwrap().unwrap().revision, 9);
        assert_eq!(crate::status::status_with(&r.layout, &r.pins, None, owners()).gateway_access_revision, None);
        assert!(!gw.members.iter().any(|m| m.subject == PERSON_2), "the revoked person left the workspace");
    }

    #[test]
    fn an_interrupted_setup_is_recorded_unfinished_and_resumes_with_a_fresh_authorization() {
        let (r, ctx) = installed();
        let mut gw = FakeGateway { fail_add_after: Some(1), ..Default::default() };
        let cut = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!((cut.state, cut.authorization_used, cut.exit_code()), (State::Failed, true, 1), "{cut:?}");
        let why = check(&r.layout, owners()).unwrap_err();
        assert!(why.starts_with("the last setup did not finish"), "{why}");
        gw.fail_add_after = None;
        let resumed = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(resumed.state, State::Done, "{resumed:?}");
        assert_eq!(gw.members, ctx.want.members, "never a duplicate member");
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![]));
    }

    #[test]
    fn a_pass_that_ends_part_way_stops_for_a_fresh_authorization() {
        let (r, ctx) = installed();
        let mut gw = FakeGateway::default();
        // Govern says 120 s, the clock runs ten minutes on between calls.
        let start = SystemTime::now();
        let calls = RefCell::new(0u64);
        let clock = || {
            *calls.borrow_mut() += 1;
            start + Duration::from_secs(if *calls.borrow() <= 2 { 0 } else { 600 })
        };
        let res = setup(
            &ctx,
            auth(),
            &mut FakeGovern::passes(1),
            &mut gw,
            &mut || Ok(()),
            &mut |rec| keep_record(&r.layout, owners(), rec),
            &clock,
        );
        assert_eq!((res.state, res.exit_code()), (State::Waiting, 4), "{res:?}");
        assert!(res.reason.as_deref().unwrap().contains("fresh authorization"));
        assert!(check(&r.layout, owners()).unwrap_err().starts_with("the last setup did not finish"));
        // One authorization is one pass: a second obtain on it is refused before anything is sent.
        let mut govern = FakeGovern::passes(2);
        let now = SystemTime::now;
        let mut x = GovernExchange::new(&mut govern, ctx.token_endpoint.clone(), auth(), &now);
        x.obtain(&ctx.gateway_id).unwrap();
        assert_eq!(x.obtain(&ctx.gateway_id).unwrap_err(), Stop::Expired);
        assert_eq!(govern.forms.len(), 1);
    }

    #[test]
    fn governs_refusals_change_nothing_and_say_what_to_do() {
        let (r, ctx) = installed();
        for (status, body, state, says) in [
            (
                401,
                r#"{"error":"invalid_grant","code":"DESK_PASS_PROOF_INVALID"}"#,
                State::Refused,
                "used, closed or expired",
            ),
            (403, r#"{"error":"access_denied","code":"DESK_ACCESS_DENIED"}"#, State::Refused, "org.manage"),
            (
                503,
                r#"{"error":"temporarily_unavailable","code":"DESK_PASS_KEY_NOT_CONFIGURED"}"#,
                State::Waiting,
                "503",
            ),
            (400, r#"{"error":"invalid_request","code":"<script>"}"#, State::Failed, "no code"),
            (200, r#"{"access_token":"","token_type":"Bearer","expires_in":120}"#, State::Failed, "not a token answer"),
            (200, r#"{"access_token":"x","token_type":"DPoP","expires_in":120}"#, State::Failed, "not a token answer"),
            (200, r#"{"access_token":"x","token_type":"Bearer"}"#, State::Failed, "not a token answer"),
            // A revision never comes without the people it is the revision of.
            (
                200,
                r#"{"access_token":"x","token_type":"Bearer","expires_in":120,"ekka_access_revision":3}"#,
                State::Failed,
                "not a token answer",
            ),
            (
                200,
                r#"{"access_token":"x","token_type":"Bearer","expires_in":120,"ekka_people":["node/x"],"ekka_access_revision":3}"#,
                State::Failed,
                "not a token answer",
            ),
            (
                200,
                r#"{"access_token":"x","token_type":"Bearer","expires_in":120,"ekka_people":[],"ekka_access_revision":0}"#,
                State::Failed,
                "not a token answer",
            ),
        ] {
            let mut gw = FakeGateway::default();
            let res = run(&r, &ctx, &mut FakeGovern::answering(status, body), &mut gw);
            assert_eq!(res.state, state, "{status}: {res:?}");
            assert!(res.reason.as_deref().unwrap().contains(says), "{status}: {res:?}");
            assert!(res.authorization_used, "it was sent");
            assert!(gw.bearers_seen.is_empty() && gw.workspaces.is_empty(), "{status}: no gateway call");
            assert!(check(&r.layout, owners()).unwrap_err().starts_with("not done"), "no record: nothing was set up");
        }
        // A pass longer than Govern's 120 s is not believed.
        let (p, grant) = answer_from(
            200,
            br#"{"access_token":"t","token_type":"bearer","expires_in":3600}"#,
            SystemTime::UNIX_EPOCH,
        )
        .unwrap();
        assert_eq!(grant, None, "a pass that names no people and no revision");
        assert!(p.expired(SystemTime::UNIX_EPOCH + Duration::from_secs(111)));
        assert!(!p.expired(SystemTime::UNIX_EPOCH + Duration::from_secs(100)));
    }

    /// Govern's setup pass answer names the people its setup makes members (`ekka_people`) and no access revision:
    /// that is Govern's contract for a setup authorization, and has been since before `gateway-access` existed. The
    /// two bodies here are what Govern's own token endpoint serialized for a gateway with nobody granted and with
    /// one person, key for key, with only the pass replaced by another of the same shape and length. Reading
    /// "people without a revision" as "not a token answer" refused every setup on a server.
    #[test]
    fn governs_real_setup_pass_answer_is_a_token_answer() {
        let pass = format!("{}.{}.{}", "a".repeat(100), "b".repeat(633), "c".repeat(85));
        assert_eq!(pass.len(), 820);
        let nobody = format!(
            r#"{{"access_token":"{pass}","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":120,"scope":"workspace:read workspace:write provider:read provider:write","ekka_people":[]}}"#
        );
        let one = format!(
            r#"{{"access_token":"{pass}","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":120,"scope":"workspace:read workspace:write provider:read provider:write","ekka_people":["{PERSON}"]}}"#
        );
        for body in [&nobody, &one] {
            let (p, grant) = answer_from(200, body.as_bytes(), SystemTime::UNIX_EPOCH)
                .unwrap_or_else(|e| panic!("Govern's own setup answer was refused: {e:?}"));
            // A setup pass names no access revision, so it is never an access to apply: `gateway-access` gets none.
            assert_eq!(grant, None);
            assert!(!p.expired(SystemTime::UNIX_EPOCH + Duration::from_secs(100)));
        }
        // And setup runs to the end on it.
        let (r, ctx) = installed();
        let mut gw = FakeGateway::default();
        let res = run(&r, &ctx, &mut FakeGovern::answering(200, &nobody), &mut gw);
        assert_eq!((res.state, res.exit_code()), (State::Done, 0), "{res:?}");

        // A member reconcile's answer is still people and revision together, and is still the only access to apply.
        let reconcile = format!(
            r#"{{"access_token":"{pass}","token_type":"Bearer","expires_in":60,"scope":"workspace:read workspace:write","ekka_people":["{PERSON}"],"ekka_access_revision":7}}"#
        );
        let (_, grant) = answer_from(200, reconcile.as_bytes(), SystemTime::UNIX_EPOCH).unwrap();
        assert_eq!(grant, Some(Grant { people: vec![PERSON.into()], revision: 7 }));
    }

    /// A refused answer says which rule it broke, and never repeats the pass or anything else Govern sent.
    #[test]
    fn a_refused_token_answer_names_the_rule_it_broke_and_never_the_pass() {
        const SECRET: &str = "SECRETPASSVALUE";
        let said = |body: &str| match answer_from(200, body.as_bytes(), SystemTime::UNIX_EPOCH) {
            Err(Stop::Failed(why)) => why,
            other => panic!("{body}: {other:?}"),
        };
        let many = (0..=bootstrap::MAX_PEOPLE).map(|_| format!("\"{PERSON}\"")).collect::<Vec<_>>().join(",");
        for (body, rule) in [
            ("not json".to_string(), "it is not a JSON object"),
            (format!(r#"["{SECRET}"]"#), "it is not a JSON object"),
            (r#"{"token_type":"Bearer","expires_in":120}"#.to_string(), "access_token is missing or is not text"),
            (
                r#"{"access_token":7,"token_type":"Bearer","expires_in":120}"#.to_string(),
                "access_token is missing or is not text",
            ),
            (r#"{"access_token":"","token_type":"Bearer","expires_in":120}"#.to_string(), "access_token is empty"),
            (
                format!(r#"{{"access_token":"{}","token_type":"Bearer","expires_in":120}}"#, "x".repeat(16 * 1024 + 1)),
                "access_token is longer than 16 KiB",
            ),
            (
                format!(r#"{{"access_token":"{SECRET} with a space","token_type":"Bearer","expires_in":120}}"#),
                "access_token has a character that is not printable ASCII",
            ),
            (format!(r#"{{"access_token":"{SECRET}","expires_in":120}}"#), "token_type is not Bearer"),
            (
                format!(r#"{{"access_token":"{SECRET}","token_type":"DPoP","expires_in":120}}"#),
                "token_type is not Bearer",
            ),
            (
                format!(r#"{{"access_token":"{SECRET}","token_type":"Bearer"}}"#),
                "expires_in is missing or is not a whole number of seconds",
            ),
            (
                format!(r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":"120"}}"#),
                "expires_in is missing or is not a whole number of seconds",
            ),
            (
                format!(r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":0}}"#),
                "expires_in is less than 1 second",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_people":"{PERSON}"}}"#
                ),
                "ekka_people is not a list of text",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_people":["node/{SECRET}"]}}"#
                ),
                "ekka_people has an entry that is not a person's subject",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_people":[{many}]}}"#
                ),
                "ekka_people has more than 1000 people",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_access_revision":3}}"#
                ),
                "ekka_access_revision is there without ekka_people",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_people":[],"ekka_access_revision":0}}"#
                ),
                "ekka_access_revision is not between 1 and",
            ),
            (
                format!(
                    r#"{{"access_token":"{SECRET}","token_type":"Bearer","expires_in":120,"ekka_people":[],"ekka_access_revision":"3"}}"#
                ),
                "ekka_access_revision is not a whole number",
            ),
        ] {
            let why = said(&body);
            assert!(why.starts_with("Govern's answer is not a token answer: "), "{why}");
            assert!(why.contains(rule), "wanted {rule:?} in {why:?}");
            assert!(why.ends_with("; nothing was changed"), "{why}");
            assert!(!why.contains(SECRET) && !why.contains("xxxx") && !why.contains(PERSON), "{why}");
            assert!(why.len() < 200, "{why}");
        }
    }

    #[test]
    fn without_an_admin_client_or_a_gateway_the_authorization_is_never_spent() {
        let (r, ctx) = installed();
        let mut govern = FakeGovern::passes(1);
        let res = run(&r, &ctx, &mut govern, &mut Unavailable("no CA to trust".into()));
        assert_eq!((res.state, res.authorization_used, res.exit_code()), (State::Waiting, false, 4));
        assert!(
            res.reason.as_deref().unwrap().contains("no CA to trust")
                && res.reason.as_deref().unwrap().contains("not used")
        );
        let down = setup(
            &ctx,
            auth(),
            &mut govern,
            &mut FakeGateway::default(),
            &mut || Err("refused".into()),
            &mut |_| panic!("nothing to record"),
            &SystemTime::now,
        );
        assert_eq!((down.state, down.authorization_used), (State::Waiting, false));
        assert!(govern.forms.is_empty(), "Govern was never asked");
    }

    #[test]
    fn neither_the_authorization_nor_the_pass_is_ever_printed_or_written() {
        let (r, ctx) = installed();
        let mut gw = FakeGateway { fail_add_after: Some(0), ..Default::default() };
        let mut out = vec![serde_json::to_string(&run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw)).unwrap()];
        gw.fail_add_after = None;
        out.push(serde_json::to_string(&run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw)).unwrap());
        out.push(std::fs::read_to_string(r.layout.gateway_setup_dir().join(RECORD)).unwrap());
        for text in out {
            assert!(!text.contains(AUTH) && !text.contains("NEVER-SHOWN"), "{text}");
        }
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(r.layout.gateway_setup_dir().join(RECORD)).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The whole command's path with its real parts: Govern's exchange (faked at its token endpoint), the gRPC client,
    /// and a fake OpenShell gateway over TLS from an installation CA.
    #[test]
    fn gateway_setup_completes_over_grpc_and_a_second_run_changes_nothing() {
        let (r, ctx) = installed();
        let served = crate::gateway_grpc::tests::serve();
        let mut govern = FakeGovern {
            answers: vec![
                (
                    200,
                    r#"{"access_token":"setup-pass-for-the-fake-gateway","token_type":"Bearer","expires_in":120}"#
                        .into()
                );
                2
            ],
            forms: Vec::new(),
            urls: Vec::new(),
        };
        for round in 0..2 {
            let mut gw =
                crate::gateway_grpc::GatewayGrpc::new(&served.uri, &served.ca_pem, crate::tls::GATEWAY_DNS).unwrap();
            let res = setup(
                &ctx,
                auth(),
                &mut govern,
                &mut gw,
                &mut || Ok(()),
                &mut |rec| keep_record(&r.layout, owners(), rec),
                &SystemTime::now,
            );
            assert_eq!((res.state, res.exit_code(), res.authorization_used), (State::Done, 0, true), "{res:?}");
            assert_eq!(res.changed.is_empty(), round == 1, "{round}: {:?}", res.changed);
            assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![]));
        }
        let st = served.fake.0.lock().unwrap();
        assert_eq!((st.workspaces.len(), st.members.len(), st.profiles.len()), (1, 2, 5));
    }

    #[test]
    fn public_setup_uses_the_bound_node_without_opening_the_service_home() {
        use crate::service_setup as service;
        let (r, legacy) = installed();
        let l = &r.layout;
        let own = owners();
        let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, own.root.uid, None).unwrap();
        let node = adapter::read_enclave_values(&adapter::enclave_env_path(l, "prod")).unwrap().unwrap().node_id;
        let gateway = &legacy.gateway_id;
        let b = &legacy.binding;
        let settings = serde_json::json!({"installation_id":b.installation_id,"node_id":node,"tenant_id":b.org,"tier":b.env,"gateway_id":gateway});
        service::write_json(&dir, service::SETTINGS, &settings, 0o644, own.root).unwrap();
        let work = service::Workspace::open(&dir, l, own.dev).unwrap();
        let answer = setup(
            &legacy,
            auth(),
            &mut FakeGovern::passes(1),
            &mut FakeGateway::default(),
            &mut || Ok(()),
            &mut |record| write_record(&work.dir, own.dev, record),
            &SystemTime::now,
        );
        assert!(answer.ok);
        work.collect_receipt(l, own).unwrap();
        assert!(!work.path.join(RECORD).exists());
        let people = check(l, own).unwrap().people;
        let key = crate::adapter_key::ensure(l, own, false, None).unwrap().state;
        service::publish_status(&dir, own.root, b, &key, Some(people)).unwrap();
        std::fs::rename(l.enclave_home(), l.d().join("offline")).unwrap();
        std::fs::write(l.enclave_home(), b"this is not a directory").unwrap();
        let from_public = Context::load_for(l, own, true, Some(&node)).unwrap();
        assert_eq!(from_public.want.digest(), legacy.want.digest());
        assert!(Context::load(l, own).is_err());
        assert!(Context::load_for(l, own, true, Some("00000000-0000-4000-8000-000000000099")).is_err());
        let public = service::public_status(l, own.root).unwrap();
        assert_eq!(public["binding"]["installation_id"], b.installation_id);
        assert_eq!(public["gateway_endpoint"], crate::registration::gateway_endpoint());
        assert_eq!(public["gateway_tls_domain"], crate::registration::GATEWAY_TLS_DOMAIN);
        assert_eq!(public["bootstrap"]["ok"], true);
        assert_eq!(public["adapter_public_jwk"], serde_json::to_value(key.jwk().unwrap()).unwrap());
        assert_eq!(public["adapter_kid"], key.kid().unwrap());
        assert!(!public.to_string().contains("PRIVATE KEY"));
        let args = vec!["--json".into(), "--enclave-id".into(), node.clone()];
        assert_eq!(parse_args(&args, true).unwrap(), (true, Some(node.as_str())));
        assert!(parse_args(&args, false).is_err());
        assert!(parse_args(&["--json".into(), "--enclave-id".into(), "invalid".into()], true).is_err());
        let status_args = vec!["--json".into(), "--public".into()];
        assert!(crate::public_status_args(&status_args, true));
        assert!(!crate::public_status_args(&status_args, false));
    }

    /// On a server `ekka desk setup` runs as the administrator who ran the install, never as the service. The
    /// service's run folder is the service user's alone (mode 700), so the administrator's `gateway-setup` cannot
    /// open it: on a real server it stopped at once with "opening /var/lib/ekka-desk-host/run: Permission denied",
    /// before it read the authorization. The folder is modelled here by closing it to its own owner.
    #[test]
    fn an_administrators_setup_on_a_server_never_opens_the_services_run_folder() {
        use crate::service_setup as service;
        use std::os::unix::fs::PermissionsExt as _;
        let (r, legacy) = installed();
        let l = &r.layout;
        let own = owners();
        let machine = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, own.root.uid, None).unwrap();
        let node = adapter::read_enclave_values(&adapter::enclave_env_path(l, "prod")).unwrap().unwrap().node_id;
        let b = &legacy.binding;
        let settings = serde_json::json!({"installation_id":b.installation_id,"node_id":node,"tenant_id":b.org,"tier":b.env,"gateway_id":legacy.gateway_id});
        service::write_json(&machine, service::SETTINGS, &settings, 0o644, own.root).unwrap();
        let work = service::Workspace::open(&machine, l, own.dev).unwrap();
        // An access record the service keeps, which a setup must leave marked for another apply.
        let access = crate::gateway_access::Record {
            schema: crate::gateway_access::RECORD_SCHEMA.into(),
            gateway_id: legacy.gateway_id.clone(),
            installation_id: b.installation_id.clone(),
            revision: 9,
            people: vec![],
            applied_at_unix: 1,
            needs_apply: false,
        };
        let run = l.gateway_setup_dir();
        std::fs::write(run.join(crate::gateway_access::RECORD), serde_json::to_vec(&access).unwrap()).unwrap();

        // Root, before it runs the administrator's setup: the service's folder is held and its record marked.
        let held = hold_for_admin_setup(l, own).unwrap().expect("the service's run folder is there");
        let kept = crate::gateway_access::applied(l, own).unwrap().unwrap();
        assert_eq!((kept.revision, kept.needs_apply), (9, true));
        let second = gateway_dir(l, own).unwrap();
        assert_eq!(
            rustix::fs::flock(&second, rustix::fs::FlockOperation::NonBlockingLockExclusive),
            Err(rustix::io::Errno::WOULDBLOCK),
            "the access follower waits while the administrator sets the gateway up"
        );

        // The administrator: the service's folder is not theirs to open.
        let closed = |mode| std::fs::set_permissions(&run, std::fs::Permissions::from_mode(mode)).unwrap();
        closed(0o000);
        let admin = prepare(l, own, Some(&node));
        let service_run = prepare(l, own, None);
        let marked = mark_before_members_change(l, own, true);
        let unmarked = mark_before_members_change(l, own, false);
        closed(0o700);
        let admin = admin.unwrap_or_else(|e| panic!("the administrator's setup opened the service's run folder: {e}"));
        assert_eq!(admin.ctx.want.digest(), legacy.want.digest());
        // Its record goes to its own folder, for root to collect, and that folder is what it holds.
        write_record(
            admin.output_dir.as_ref().unwrap(),
            own.dev,
            &SetupRecord {
                schema: RECORD_SCHEMA.into(),
                gateway_id: legacy.gateway_id.clone(),
                installation_id: b.installation_id.clone(),
                desired_sha256: legacy.want.digest(),
                ready: true,
                people: vec![],
                organization_profiles: vec![],
                changed: vec![],
                problems: vec![],
                finished_at_unix: 1,
            },
        )
        .unwrap();
        assert!(work.path.join(RECORD).exists());
        let again =
            fsx::private_dir(&machine, &service::workspace(own.dev.uid), &work.path, own.dev.uid).unwrap().unwrap();
        assert_eq!(
            rustix::fs::flock(&again, rustix::fs::FlockOperation::NonBlockingLockExclusive),
            Err(rustix::io::Errno::WOULDBLOCK),
            "two setups by one administrator still run one at a time"
        );
        marked.expect("the administrator leaves the mark to root, who made it");
        // The service's own setup, and a Mac's, still hold and mark the run folder: closed, they stop.
        assert!(service_run.is_err_and(|e| e.reason.contains("opening")));
        assert!(unmarked.is_err());
        drop(held);

        // No run folder yet (an install that has not made it): nothing to hold, nothing refused.
        std::fs::remove_file(run.join(crate::gateway_access::RECORD)).unwrap();
        std::fs::remove_dir_all(&run).unwrap();
        assert!(hold_for_admin_setup(l, own).unwrap().is_none());
    }

    #[test]
    fn setup_needs_this_installations_registration_and_its_enrolled_enclave() {
        let r = rig();
        crate::apply::root_apply(&r.plan, &r.layout, owners(), &r.pins, &r.roots, &mut crate::apply::Ctx::apply())
            .unwrap();
        let e = Context::load(&r.layout, owners()).unwrap_err();
        assert!(e.reason.contains("not registered"), "{e}");
        let (r, _) = installed();
        std::fs::remove_file(adapter::enclave_env_path(&r.layout, "prod")).unwrap();
        assert!(Context::load(&r.layout, owners()).unwrap_err().reason.contains("not enrolled"));
    }

    #[test]
    fn status_says_a_setup_for_another_enclave_is_not_this_ones() {
        let (r, ctx) = installed();
        run(&r, &ctx, &mut FakeGovern::passes(1), &mut FakeGateway::default());
        assert_eq!(check(&r.layout, owners()).map(|r| r.people), Ok(vec![]));
        std::fs::write(
            adapter::enclave_env_path(&r.layout, "prod"),
            format!(
                "EKKA_TENANT_ID={}\nEKKA_NODE_ID=0d0e0f10-1112-4314-8516-171819202122\nEKKA_GOVERN_URL=https://govern.ekka.ai\n",
                crate::apply::tests::ORG
            ),
        )
        .unwrap();
        assert!(check(&r.layout, owners()).unwrap_err().contains("another Enclave"));
    }

    /// Install again, as `sudo ekka-desk-host install` does before setup: root reads the folder and writes the ceiling.
    fn install_again(r: &Rig) {
        crate::apply::root_apply(&r.plan, &r.layout, owners(), &r.pins, &r.roots, &mut crate::apply::Ctx::apply())
            .unwrap();
    }

    fn rec(name: &str, text: &str, state: OrgState) -> OrgRecord {
        OrgRecord { name: name.into(), sha256: crate::util::sha256_hex(text.as_bytes()), state }
    }

    /// The whole way, as install and then `ekka desk setup` run it: an organization's profile in the folder is
    /// imported with the JSON a shipped one of the same text has, recorded by name and the SHA-256 of its file, listed
    /// by `status`, and a second setup changes nothing. With its file gone, it stays while a provider is made from it,
    /// then leaves.
    #[test]
    fn an_organization_profile_is_set_up_listed_by_status_and_leaves_only_when_unused() {
        let (r, _) = installed();
        let l = &r.layout;
        let good = crate::profiles::tests::GOOD;
        crate::profiles::tests::plant(&l.top, &l.org_profiles(), &[("acme-push.yaml", good)]);
        install_again(&r);
        let ctx = Context::load(l, owners()).unwrap();
        assert_eq!(ctx.want.organization, [rec("acme-push", good, OrgState::Waiting)]);
        let mut gw = FakeGateway::default();
        let first = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(first.state, State::Done, "{first:?}");
        assert!(first.changed.contains(&"imported the acme-push profile".to_string()), "{first:?}");
        let imported = gw.profiles.iter().find(|p| p.name == "acme-push").unwrap();
        assert_eq!(imported.definition, crate::profiles::from_yaml(good).unwrap());
        let loaded = rec("acme-push", good, OrgState::Loaded);
        assert_eq!(check(l, owners()).unwrap().organization_profiles, std::slice::from_ref(&loaded));
        let status = crate::status::status_with(l, &r.pins, None, owners());
        assert!(status.bootstrap.ok, "{:?}", status.bootstrap);
        assert_eq!(status.organization_profiles, std::slice::from_ref(&loaded), "status lists it by name and digest");
        let json = serde_json::to_value(&status).unwrap();
        assert_eq!(
            json["organization_profiles"],
            serde_json::json!([{"name": "acme-push", "sha256": loaded.sha256, "state": "loaded"}])
        );
        // A rerun: the same folder, nothing to change.
        let again = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(again.ok && again.changed.is_empty(), "{again:?}");

        // The file is taken out while a provider is made from the profile: setup refuses, naming it.
        std::fs::remove_file(l.org_profiles().join("acme-push.yaml")).unwrap();
        install_again(&r);
        gw.providers = vec![("acme-push".into(), "acme-push".into())];
        let ctx = Context::load(l, owners()).unwrap();
        assert_eq!(ctx.want.retire, std::slice::from_ref(&loaded));
        let refused = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(refused.state, State::NotReady, "{refused:?}");
        assert!(refused.problems.iter().any(|p| p.contains("made from it: acme-push.")), "{refused:?}");
        assert!(gw.profiles.iter().any(|p| p.name == "acme-push"), "kept at the gateway");
        let s = crate::status::status_with(l, &r.pins, None, owners());
        assert!(!s.bootstrap.ok);
        assert_eq!(s.organization_profiles, [rec("acme-push", good, OrgState::Leaving)], "listed while not ready");
        // The provider is gone: the next setup removes the profile, and status lists none.
        gw.providers.clear();
        let done = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(done.ok, "{done:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"));
        assert!(check(l, owners()).unwrap().organization_profiles.is_empty());
        assert!(crate::status::status_with(l, &r.pins, None, owners()).organization_profiles.is_empty());
        let after = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(after.ok && after.changed.is_empty(), "{after:?}");
    }

    /// A profile changed in place is never left silently: setup is not ready and names it, status says it differs,
    /// and when the new version comes under a new name the old one is removed.
    #[test]
    fn a_profile_changed_in_place_then_renamed_is_named_and_then_removed() {
        let (r, _) = installed();
        let l = &r.layout;
        let good = crate::profiles::tests::GOOD;
        let dir = l.org_profiles();
        crate::profiles::tests::plant(&l.top, &dir, &[("acme-push.yaml", good)]);
        install_again(&r);
        let mut gw = FakeGateway::default();
        assert!(run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw).ok);
        // Edited in place: a wider rule, the same host.
        let wider = good.replace("/**/git-receive-pack", "/**");
        std::fs::write(dir.join("acme-push.yaml"), &wider).unwrap();
        install_again(&r);
        let edited = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(edited.state, State::NotReady, "{edited:?}");
        assert!(edited
            .problems
            .iter()
            .any(|p| p.contains("the acme-push profile at the gateway differs from its file")));
        let s = crate::status::status_with(l, &r.pins, None, owners());
        assert!(!s.bootstrap.ok && s.bootstrap.reason.as_deref().unwrap().contains("acme-push"), "{:?}", s.bootstrap);
        assert_eq!(s.organization_profiles, [rec("acme-push", &wider, OrgState::Differs)]);
        // Renamed, as the guide says: the old one leaves the gateway, the new one comes in.
        std::fs::remove_file(dir.join("acme-push.yaml")).unwrap();
        let renamed = wider.replace("id: acme-push", "id: acme2");
        crate::profiles::tests::plant(&l.top, &dir, &[("acme2.yaml", &renamed)]);
        install_again(&r);
        let moved = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(moved.ok, "{moved:?}");
        assert!(moved.changed.iter().any(|c| c.starts_with("removed the acme-push profile")), "{moved:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"), "never left at the gateway");
        assert_eq!(check(l, owners()).unwrap().organization_profiles, [rec("acme2", &renamed, OrgState::Loaded)]);
    }

    /// A profile whose host is edited in place, set up again before install, then taken out, is never left untracked:
    /// the setup before install still records it (as differing), and the setup after install removes it.
    #[test]
    fn a_profile_whose_host_is_edited_in_place_then_removed_is_never_left_untracked() {
        let (r, _) = installed();
        let l = &r.layout;
        let good = crate::profiles::tests::GOOD;
        let dir = l.org_profiles();
        crate::profiles::tests::plant(&l.top, &dir, &[("acme-push.yaml", good)]);
        install_again(&r);
        let mut gw = FakeGateway::default();
        assert!(run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw).ok);
        // The host edited in place, and setup run with no install before it.
        let moved = good.replace("git.acme.example.com", "git2.acme.example.com");
        std::fs::write(dir.join("acme-push.yaml"), &moved).unwrap();
        let ctx = Context::load(l, owners()).unwrap();
        assert_eq!(ctx.want.waiting, ["acme-push"]);
        assert_eq!(ctx.want.carried, [rec("acme-push", good, OrgState::Loaded)]);
        let res = run(&r, &ctx, &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(res.state, State::NotReady, "{res:?}");
        let s = crate::status::status_with(l, &r.pins, None, owners());
        assert_eq!(s.organization_profiles, [rec("acme-push", &moved, OrgState::Differs)], "still tracked");
        // Taken out, then install: setup removes it.
        std::fs::remove_file(dir.join("acme-push.yaml")).unwrap();
        install_again(&r);
        let done = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(done.ok, "{done:?}");
        assert!(done.changed.iter().any(|c| c.starts_with("removed the acme-push profile")), "{done:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"), "never left at the gateway");
        assert!(crate::status::status_with(l, &r.pins, None, owners()).organization_profiles.is_empty());
    }

    /// The same when the setup before install stops part way: its record still carries the profile forward.
    #[test]
    fn a_setup_that_stops_part_way_still_carries_a_waiting_profile_forward() {
        let (r, _) = installed();
        let l = &r.layout;
        let good = crate::profiles::tests::GOOD;
        let dir = l.org_profiles();
        crate::profiles::tests::plant(&l.top, &dir, &[("acme-push.yaml", good)]);
        install_again(&r);
        let mut gw = FakeGateway::default();
        assert!(run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw).ok);
        std::fs::write(dir.join("acme-push.yaml"), good.replace("git.acme.example.com", "git2.acme.example.com"))
            .unwrap();
        // The pass ends right after it is issued: the setup stops before it reads anything back.
        let calls = std::cell::Cell::new(0);
        let late = || {
            calls.set(calls.get() + 1);
            SystemTime::now() + Duration::from_secs(if calls.get() == 1 { 0 } else { 600 })
        };
        let ctx = Context::load(l, owners()).unwrap();
        let stopped = setup(
            &ctx,
            auth(),
            &mut FakeGovern::passes(1),
            &mut gw,
            &mut || Ok(()),
            &mut |rec| keep_record(&r.layout, owners(), rec),
            &late,
        );
        assert_eq!(stopped.state, State::Waiting, "{stopped:?}");
        let record = last_record(l, owners()).unwrap();
        assert_eq!(record.organization_profiles, [rec("acme-push", good, OrgState::Differs)], "carried forward");
        std::fs::remove_file(dir.join("acme-push.yaml")).unwrap();
        install_again(&r);
        let done = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(done.ok, "{done:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"), "never left at the gateway");
    }

    /// Setup imports only what install checked and listed in the ceiling record: a file added since, or a set install
    /// refused, is not imported, and setup names it.
    #[test]
    fn setup_imports_only_what_install_listed_in_the_ceiling() {
        let (r, _) = installed();
        let l = &r.layout;
        let good = crate::profiles::tests::GOOD;
        crate::profiles::tests::plant(&l.top, &l.org_profiles(), &[("acme-push.yaml", good)]);
        let mut gw = FakeGateway::default();
        let res = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert_eq!(res.state, State::NotReady, "{res:?}");
        assert!(
            res.problems.iter().any(|p| p.contains("acme-push") && p.contains("run sudo ekka-desk-host install")),
            "{res:?}"
        );
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"), "not imported before install listed it");
        assert_eq!(
            crate::status::status_with(l, &r.pins, None, owners()).organization_profiles,
            [rec("acme-push", good, OrgState::Waiting)]
        );
        // More than 64 hosts: install refuses and keeps the ceiling, so setup imports none of them.
        let endpoints: String =
            (0..60).map(|i| format!("  - host: h{i}.example.com\n    port: 443\n    protocol: rest\n    enforcement: enforce\n    access: read-only\n")).collect();
        let many = format!("id: many\ndisplay_name: Many\nbinaries: [/usr/bin/curl]\nendpoints:\n{endpoints}");
        crate::profiles::tests::plant(&l.top, &l.org_profiles(), &[("many.yaml", &many)]);
        let e = crate::apply::root_apply(&r.plan, l, owners(), &r.pins, &r.roots, &mut crate::apply::Ctx::apply())
            .unwrap_err();
        assert!(e.reason.contains("at most 64"), "{e}");
        let res = run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw);
        assert!(res.problems.iter().any(|p| p.contains("the many profile") && p.contains("install")), "{res:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "many" || p.name == "acme-push"));
        // Once install lists it (the big file gone), setup imports it.
        std::fs::remove_file(l.org_profiles().join("many.yaml")).unwrap();
        install_again(&r);
        assert!(run(&r, &Context::load(l, owners()).unwrap(), &mut FakeGovern::passes(1), &mut gw).ok);
        assert!(gw.profiles.iter().any(|p| p.name == "acme-push"));
    }

    /// A wrong file refuses setup before the authorization is read, so the gateway is never called.
    #[test]
    fn an_organization_profile_that_is_not_right_refuses_setup_before_the_authorization() {
        let (r, _) = installed();
        let l = &r.layout;
        let bad = crate::profiles::tests::GOOD.replace("enforcement: enforce", "enforcement: audit");
        crate::profiles::tests::plant(&l.top, &l.org_profiles(), &[("acme-push.yaml", &bad)]);
        let e = Context::load(l, owners()).unwrap_err();
        assert_eq!(e.kind, crate::error::Kind::Refused);
        assert!(e.reason.contains("acme-push.yaml: endpoints[0] is not `enforcement: enforce`"), "{e}");
        assert!(check(l, owners()).unwrap_err().contains("acme-push.yaml"));
    }
}
