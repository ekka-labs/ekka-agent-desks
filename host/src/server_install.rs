//! Decisions shared by the server installer and its offline tests.
use crate::{
    apply::{Ctx, MachineLock},
    fsx::Owner,
    install,
    platform::os,
    server_ready::{read_setup, Setup},
    service_setup::{self, Claims, Redemption, Service, Workspace},
    session_cleanup,
};
use std::io::{IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{ExitCode, Output, Stdio};

use crate::binding::Tenant;
use crate::error::{failed, refused, Result};
use serde_json::Value;
use std::path::Path;

pub fn tier(request: &str, reservation: Option<&Tenant>) -> Result<String> {
    let recorded = reservation.map(|r| r.env.as_str());
    let env = if request.is_empty() { recorded.unwrap_or("prod") } else { request };
    crate::identity::govern_origin(env)?;
    if recorded.is_some_and(|r| r != env) {
        return Err(refused("The requested environment differs from the server's reservation."));
    }
    Ok(env.into())
}

/// The person who ran sudo, or `None` for a direct-root install: no sudo at all, or root running sudo from a root
/// shell (sudo then names root itself, which only root can produce).
pub fn sudo_identity(uid: Option<&str>, name: Option<&str>) -> Result<Option<(u32, String)>> {
    match (uid, name) {
        (None, None) | (Some("0"), Some("root")) => Ok(None),
        (Some(uid), Some(name)) if !name.is_empty() => {
            let uid = uid
                .parse()
                .ok()
                .filter(|uid| *uid != 0)
                .ok_or_else(|| refused("Personal sign-in requires a valid non-root sudo user ID."))?;
            Ok(Some((uid, name.into())))
        }
        _ => Err(refused("Personal sign-in requires both SUDO_UID and SUDO_USER from sudo.")),
    }
}

pub fn personal_account(sudo: &(u32, String), uid: u32, name: &str, shell: &Path, min_uid: u32) -> Result<()> {
    if sudo.0 != uid || sudo.1 != name {
        return Err(refused("The OS account for SUDO_UID does not match SUDO_USER."));
    }
    if uid == 0
        || uid < min_uid
        || uid == 65534
        || matches!(name, "ekka" | "ekka-gateway" | "nobody")
        || !shell.is_absolute()
        || matches!(shell.file_name().and_then(|s| s.to_str()), Some("false" | "nologin"))
    {
        return Err(refused(
            "Use a personal Linux login for sign-in. Root and service accounts cannot sign in as a person.",
        ));
    }
    Ok(())
}

pub fn uid_min(defs: &str) -> Result<u32> {
    for line in defs.lines() {
        let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
        if fields.next() == Some("UID_MIN") {
            return fields.next().and_then(|n| n.parse().ok()).ok_or_else(|| refused("Invalid UID_MIN in login.defs."));
        }
    }
    Ok(1000)
}

#[derive(Debug, PartialEq)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub active: bool,
}

pub fn org_rows(list: &Value) -> Result<Vec<Org>> {
    list["organizations"]
        .as_array()
        .ok_or_else(|| failed("EKKA returned no organization list."))?
        .iter()
        .filter(|r| crate::docker_install::owner_or_admin(r))
        .map(|r| {
            let id = r["org_id"]
                .as_str()
                .filter(|id| crate::util::is_uuid(id))
                .ok_or_else(|| failed("An organization has no valid tenant ID."))?;
            let slug = r["slug"]
                .as_str()
                .filter(|s| !s.is_empty() && !s.starts_with('-') && !s.contains(char::is_control))
                .ok_or_else(|| failed("An organization has no valid slug."))?;
            let name = r["name"].as_str().filter(|s| !s.is_empty() && !s.contains(char::is_control)).unwrap_or(slug);
            Ok(Org { name: name.into(), id: id.into(), slug: slug.into(), active: r["active"] == true })
        })
        .collect()
}

pub fn select<'a>(
    orgs: &'a [Org],
    reserved: Option<&Tenant>,
    request: &str,
    terminal: bool,
) -> Result<Option<&'a Org>> {
    let rights = || refused("Create an organization or ask its owner for the owner or admin role, then run install.");
    if orgs.is_empty() {
        return Err(rights());
    }
    let requested = if request.is_empty() {
        None
    } else {
        let mut matches = orgs.iter().filter(|o| o.id == request || o.slug == request);
        let org = matches.next().ok_or_else(rights)?;
        if matches.next().is_some() {
            return Err(refused("The organization is ambiguous. Supply its tenant ID."));
        }
        Some(org)
    };
    if let Some(r) = reserved {
        let org = orgs.iter().find(|o| o.id == r.org).ok_or_else(rights)?;
        if requested.is_some_and(|choice| choice != org) {
            return Err(refused(format!("This server is already reserved for organization {}.", org.id)));
        }
        return Ok(Some(org));
    }
    match (requested, orgs, terminal) {
        (Some(org), _, _) | (None, [org], _) => Ok(Some(org)),
        (_, _, true) => Ok(None),
        _ => Err(refused("You manage several organizations. Supply --org with the slug or tenant ID.")),
    }
}

pub fn admin_command(program: &Path, home: &Path, env: &str, person: Option<(u32, u32)>) -> std::process::Command {
    use std::process::Command;
    let mut cmd = match person {
        Some((uid, gid)) => {
            // setpriv resolves supplementary groups for the target uid before exec.
            let mut c = Command::new("/usr/bin/setpriv");
            c.args(["--reuid", &uid.to_string(), "--regid", &gid.to_string(), "--init-groups", "--"]).arg(program);
            c
        }
        None => Command::new(program),
    };
    cmd.env_clear()
        .env("HOME", home)
        .env("EKKA_HOME", home.join(".ekka"))
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .current_dir("/")
        .args(["--env", env]);
    cmd
}

fn check_occupied(l: &os::Layout, tenant: &Tenant, fleet: &Value, saved_node: Option<&str>) -> Result<Option<String>> {
    use crate::{adapter, identity, registration};
    let issuer = identity::issuer(&tenant.env, &tenant.org)?;
    let rows = fleet_rows(fleet)?;
    let mut node = None;
    for (tier, origin) in identity::GOVERN_ORIGINS {
        if let Some(e) = adapter::read_enclave_values(&adapter::enclave_env_path(l, tier))? {
            if tier != tenant.env
                || saved_node.is_some_and(|id| id != e.node_id)
                || e.tenant_id != tenant.org
                || e.govern_url.trim_end_matches('/') != origin
                || !rows.iter().any(|r| r["enclave_id"] == e.node_id && r["claimed_by"].as_str().is_some())
            {
                return Err(refused(
                    "The service enrollment does not match the selected tenant, environment and fleet.",
                ));
            }
            node = Some(e.node_id);
        }
    }
    if node.is_none() {
        unclaimed_not_ours(rows, saved_node)?;
    }
    let binding = crate::binding::Binding::read(&l.binding())?;
    let record = optional_json(&l.d().join(registration::RECORD))?
        .map(serde_json::from_value::<registration::Record>)
        .transpose()
        .map_err(|_| refused("The gateway registration is unreadable."))?;
    if let Some(r) = &record {
        if node.is_none()
            || r.issuer != issuer
            || binding.as_ref().is_none_or(|b| b.installation_id != r.installation_id)
        {
            return Err(refused("The gateway registration does not agree with the host binding and enrollment."));
        }
    }
    if let Some(adapter) = optional_json(&l.adapter_config())? {
        let gateway = &adapter["backend_gateway"];
        let signin = &gateway["signin"];
        if node.is_none()
            || adapter["organization_id"] != tenant.org
            || gateway["issuer"] != issuer
            || (!signin.is_null()
                && record.as_ref().is_none_or(|r| {
                    signin["installation_id"] != r.installation_id || signin["gateway_id"] != r.gateway_id
                }))
        {
            return Err(refused("The adapter configuration does not match the enrolled tenant and gateway."));
        }
    }
    Ok(node)
}

/// The rows of `ekka enclave list --json`: the organization's Enclaves, without revoked ones.
fn fleet_rows(fleet: &Value) -> Result<&[Value]> {
    fleet["enclaves"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| refused("Govern did not return the organization's Enclaves."))
}

/// The saved claim, unless the Enclave it names is no longer in the organization's fleet list. Govern leaves a
/// revoked Enclave out of that list, and a revoked Enclave's claim can never be redeemed: presenting it again would
/// stop every later install, and keeping it would refuse the fresh claim setup issues for a new Enclave. Such a
/// claim is cleared, so install continues as a fresh install would.
fn redeemable(claims: &Claims<'_>, saved: Option<Value>, fleet: &Value) -> Result<Option<Value>> {
    let rows = fleet_rows(fleet)?;
    let Some(claim) = saved else { return Ok(None) };
    if rows.iter().any(|r| r["enclave_id"] == claim["enclave_id"]) {
        return Ok(Some(claim));
    }
    claims.clear()?;
    let id = claim["enclave_id"].as_str().unwrap_or_default();
    eprintln!("   cleared the saved enrollment claim: its Enclave {id} is no longer in the organization");
    Ok(None)
}

/// The name `ekka desk setup --this-server` gives the server's Enclave.
const SERVER_ENCLAVE: &str = "server-desks";

/// Refuses, before enrollment, an unclaimed `server-desks` Enclave in the organization that is not provably this
/// server's, naming each one and how an admin removes it. `ekka desk setup` would otherwise take such a row by its
/// name alone. The one proof that an unclaimed row is this server's is the claim Govern issued for it bound to this
/// server's service key, which install saves (root's) before the service redeems it: Govern records an Enclave's key
/// only when a claim is redeemed, so it has none to compare for an unclaimed row. Such a row may be another
/// server's install still in progress, so the advice is to check for one before removing the row.
fn unclaimed_not_ours(rows: &[Value], saved_node: Option<&str>) -> Result<()> {
    let mut foreign = Vec::new();
    for row in rows.iter().filter(|r| r["name"] == SERVER_ENCLAVE && r["claimed_by"].is_null()) {
        let id = row["enclave_id"]
            .as_str()
            .filter(|id| crate::util::is_uuid(id))
            .ok_or_else(|| refused("Govern listed an unclaimed server Enclave without a valid id."))?;
        if saved_node != Some(id) {
            foreign.push(id);
        }
    }
    let (rows, it, whose, each) = match foreign.as_slice() {
        [] => return Ok(()),
        [id] => (
            format!("Unclaimed Enclave {id} ({SERVER_ENCLAVE}) is"),
            "it",
            "It may belong to another server's install that is still in progress",
            format!("it with `ekka enclave revoke {id}"),
        ),
        ids => (
            format!("Unclaimed Enclaves {} ({SERVER_ENCLAVE}) are", ids.join(", ")),
            "them",
            "They may belong to other servers' installs that are still in progress",
            "each with `ekka enclave revoke <id>".into(),
        ),
    };
    Err(refused(format!(
        "{rows} not this server's: no enrollment claim this server saved names {it}. {whose}. Check first: if such \
         an install is running, let it finish, then run sudo ekka-desk-host install here again. If none is running, \
         an organization owner or admin removes {each} --confirm {SERVER_ENCLAVE}`, then runs sudo ekka-desk-host \
         install again."
    )))
}

fn optional_json(path: &Path) -> Result<Option<Value>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map(Some).map_err(|_| refused(format!("{} is unreadable.", path.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(format!("Reading {}: {e}", path.display()))),
    }
}

/// What one run of `ekka desk setup --this-server` came to.
enum Answer {
    /// It answered (`--json`, exit 0).
    Answered(Value),
    /// It refused, in its own words (no JSON: a refusal is said on stderr). A refusal before Govern's registration
    /// is applied is the normal second step; the same refusal twice is the end.
    Refused(String),
}

/// What `ekka` said on stderr, without its environment banner and blank lines.
pub(crate) fn said(stderr: &[u8]) -> String {
    // The banner can sit inside a line (a child's own output, passed on): only the banner goes, never the line.
    let banner = regex_lite_strip(&String::from_utf8_lossy(stderr));
    banner
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// `text` without `ekka`'s environment banners ("DEV   a sandbox: data here is disposable" and the like).
fn regex_lite_strip(text: &str) -> String {
    const TAIL: &str = "a sandbox: data here is disposable";
    let mut out = String::new();
    for line in text.lines() {
        let mut rest = line;
        let mut kept = String::new();
        while let Some(at) = rest.find(TAIL) {
            // Drop the tier word before it ("DEV", "STAGING", ...) and the spaces around it.
            let before = rest[..at].trim_end();
            let cut = before.rfind(char::is_whitespace).map_or(0, |i| i + 1);
            kept.push_str(&before[..cut]);
            rest = &rest[at + TAIL.len()..];
        }
        kept.push_str(rest);
        out.push_str(&kept);
        out.push('\n');
    }
    out
}

/// One run of `ekka desk setup --this-server`, as the signed-in administrator.
fn setup_args<'a>(profile: &'a Path, key: &'a Path) -> Result<[&'a str; 8]> {
    let plain = |p: &'a Path| p.to_str().ok_or_else(|| refused("The setup file name is not valid text."));
    Ok([
        "desk",
        "setup",
        "--this-server",
        "--identity-profile",
        plain(profile)?,
        "--service-key",
        plain(key)?,
        "--json",
    ])
}

fn setup_once(admin: &Admin, profile: &Path, key: &Path) -> Result<Answer> {
    let o = admin.run(&setup_args(profile, key)?, false)?;
    if !o.status.success() {
        return Ok(Answer::Refused(said(&o.stderr)));
    }
    let v = serde_json::from_slice(&o.stdout).map_err(|_| failed("EKKA returned an unreadable setup answer."))?;
    Ok(Answer::Answered(v))
}

/// A saved claim is tried before setup can issue another. A refusal permits one
/// fresh claim. Uncertain errors keep the exact claim for a later install.
/// Until the service is enrolled, each setup run first reads the fleet again (`fleet`): setup takes an unclaimed
/// `server-desks` Enclave by its name, and one may have appeared since install's first check, minutes earlier.
fn finish(
    claims: &Claims<'_>,
    mut node: Option<String>,
    mut fleet: impl FnMut() -> Result<Value>,
    mut setup: impl FnMut() -> Result<Answer>,
    mut enroll: impl FnMut(&Value) -> Result<Redemption>,
    mut apply: impl FnMut(Option<(&Value, &str)>) -> Result<()>,
) -> Result<()> {
    let mut refreshes = 0;
    let mut redeem = |claim: &Value| -> Result<Option<String>> {
        match enroll(claim)? {
            Redemption::Enrolled => {
                claims.clear()?;
                Ok(claim["enclave_id"].as_str().map(str::to_owned))
            }
            Redemption::Refresh if refreshes == 0 => {
                refreshes += 1;
                Ok(None)
            }
            Redemption::Refresh => Err(refused("The Enclave could not enroll with a fresh claim.")),
        }
    };
    if let Some(claim) = claims.pending()? {
        node = redeem(&claim)?;
    }
    let mut applied_for_refusal = false;
    for _ in 0..5 {
        if node.is_none() {
            let saved = claims.pending()?;
            unclaimed_not_ours(fleet_rows(&fleet()?)?, saved.as_ref().and_then(|c| c["enclave_id"].as_str()))?;
        }
        match setup()? {
            Answer::Answered(v) => {
                applied_for_refusal = false;
                if !v["enroll"].is_null() {
                    claims.save(&v["enroll"])?;
                    node = redeem(&v["enroll"])?;
                    continue;
                }
                let confirmed = node.as_deref().ok_or_else(|| refused("The service has not confirmed enrollment."))?;
                if v["service_setup"]["node_id"] != confirmed {
                    return Err(refused("The setup answer does not name the enrolled service."));
                }
                match read_setup(&v) {
                    Setup::Complete => return Ok(()),
                    Setup::InstallAgain => apply(Some((&v["service_setup"], confirmed)))?,
                    Setup::Again => {}
                }
            }
            Answer::Refused(why) if applied_for_refusal => {
                return Err(refused(format!("EKKA could not finish setup. {why}")))
            }
            Answer::Refused(_) => {
                apply(None)?;
                applied_for_refusal = true;
            }
        }
    }
    Err(failed("Server setup did not finish after five attempts."))
}

/// `ekka login` on a server: a link mailed to the address given, or a link printed here to open on any machine
/// (a server has no browser to open).
fn login_args(admin_email: Option<&str>) -> Vec<&str> {
    match admin_email {
        Some(e) => vec!["login", "--email", e],
        None => vec!["login", "--no-browser"],
    }
}

const ROOT: Owner = Owner { uid: 0, gid: 0 };

struct Admin {
    program: PathBuf,
    env: String,
    home: PathBuf,
    person: Option<(u32, u32)>,
}

impl Admin {
    fn run(&self, args: &[&str], terminal: bool) -> Result<Output> {
        let mut cmd = admin_command(&self.program, &self.home, &self.env, self.person);
        cmd.args(args);
        if self.person.is_none() {
            session_cleanup::checkpoint(&self.home, &self.env, ROOT)?;
            #[cfg(target_os = "linux")]
            os::stop_with_installer(&mut cmd);
        }
        if terminal {
            let status = cmd.status().map_err(|e| failed(format!("Running EKKA sign-in: {e}")))?;
            return Ok(Output { status, stdout: Vec::new(), stderr: Vec::new() });
        }
        cmd.stdin(Stdio::null()).output().map_err(|e| failed(format!("Running the verified EKKA CLI: {e}")))
    }

    fn json(&self, args: &[&str]) -> Result<Value> {
        let o = self.run(args, false)?;
        if !o.status.success() {
            return Err(refused(format!("EKKA could not complete {}: {}", args.join(" "), said(&o.stderr))));
        }
        serde_json::from_slice(&o.stdout).map_err(|_| failed("EKKA returned an unreadable answer."))
    }

    fn verify(&self, org: &str) -> Result<()> {
        let list = self.json(&["org", "list", "--json"])?;
        crate::docker_install::require_admin(Some(&list), org)
    }
}

/// The EKKA calls install's sign-in makes: as the person who ran sudo, in their own home (or, for a direct-root
/// install, in a temporary private home).
pub(crate) trait SignIn {
    /// The EKKA environment it signs in to.
    fn env(&self) -> &str;
    /// `ekka org list --json`: an answer only from a live session.
    fn orgs(&self) -> Result<Value>;
    /// `ekka login` on this terminal; whether it completed.
    fn login(&self, admin_email: Option<&str>) -> Result<bool>;
    /// `ekka org switch <slug>`; whether it switched.
    fn switch(&self, slug: &str) -> Result<bool>;
}

impl SignIn for Admin {
    fn env(&self) -> &str {
        &self.env
    }

    fn orgs(&self) -> Result<Value> {
        self.json(&["org", "list", "--json"])
    }

    fn login(&self, admin_email: Option<&str>) -> Result<bool> {
        if self.person.is_none() {
            session_cleanup::before_login(&self.home, ROOT)?;
        }
        let login = self.run(&login_args(admin_email), true)?.status;
        if !login.success() && self.person.is_none() && session_cleanup::login_made_no_session(login.code()) {
            session_cleanup::login_ended_without_session(&self.home, ROOT)?;
        }
        Ok(login.success())
    }

    fn switch(&self, slug: &str) -> Result<bool> {
        if self.person.is_none() {
            session_cleanup::before_switch(&self.home, &self.env, ROOT)?;
        }
        Ok(self.run(&["org", "switch", slug], false)?.status.success())
    }
}

/// The one sign-in, before anything on the machine changes, and the organization. The person who ran sudo signs in
/// once, in their own home, and keeps that session for their own `ekka` afterwards; a rerun whose session still
/// answers asks for no sign-in at all. A direct-root install's home is new each time, so it always signs in. The
/// organization is the reserved one, the one asked for, or the only one where the person is an owner or admin;
/// `ask` is called only when there are several and nothing chose one.
pub(crate) fn sign_in(
    cli: &dyn SignIn,
    personal: bool,
    admin_email: Option<&str>,
    reserved: Option<&Tenant>,
    request: &str,
    terminal: bool,
    ask: &mut dyn FnMut(&[Org]) -> Result<String>,
) -> Result<Tenant> {
    let live = if personal { cli.orgs().ok() } else { None };
    let list = match live {
        Some(list) => {
            println!("   already signed in to EKKA: no sign-in needed");
            list
        }
        None => {
            if !cli.login(admin_email)? {
                return Err(refused("EKKA sign-in did not complete."));
            }
            cli.orgs()?
        }
    };
    let orgs = org_rows(&list)?;
    let org = match select(&orgs, reserved, request, terminal)? {
        Some(org) => org,
        None => {
            let choice = ask(&orgs)?;
            select(&orgs, reserved, choice.trim(), false)?.ok_or_else(|| refused("Choose an organization."))?
        }
    };
    if !org.active && !cli.switch(&org.slug)? {
        return Err(refused("EKKA could not switch to the selected organization."));
    }
    Ok(Tenant { org: org.id.clone(), env: cli.env().to_string() })
}

/// Asks on this terminal which organization, listing each.
fn ask_org(orgs: &[Org]) -> Result<String> {
    for org in orgs {
        eprintln!("  {} ({})  {}", org.name, org.slug, org.id);
    }
    eprint!("Enter an organization slug or ID: ");
    std::io::stderr().flush().map_err(|e| failed(e.to_string()))?;
    let mut choice = String::new();
    std::io::stdin().read_line(&mut choice).map_err(|e| failed(e.to_string()))?;
    Ok(choice)
}

/// The `ekka` this install runs for every EKKA command it makes (sign-in, the organization and Enclave lists,
/// `desk setup`, the service's `enclave key` and `enclave enroll`), staged root-owned under `parent`. Whether it is a
/// developer's local build is the third answer.
///
/// It is the release this host pins (`pinned`: fetched, hashed and checked against EKKA's signature), unless a dev
/// `--local-build` names an `ekka`. Then it is that build, and the pinned release is neither fetched nor run: a
/// rehearsal of an install must run the code that will ship, in the commands that enroll the server and not only in
/// the Enclave it starts. A local build is refused outside dev before its folder is read (`LocalBuild::load`), its
/// program passes every check `verify_local` makes before anything runs it, and what is staged is the very bytes
/// that were hashed, in root's folder, so no later change to the developer's file is ever run. A local build that
/// does not match its manifest is refused; the pinned release is never a fallback for it.
fn stage_cli(
    parent: &Path,
    local_build: Option<&Path>,
    env: &str,
    pinned: impl FnOnce() -> Result<(String, Vec<u8>)>,
) -> Result<(tempfile::TempDir, crate::ekka::Verified, bool)> {
    if let Some(dir) = local_build {
        let local = crate::local_build::LocalBuild::load(dir, env)?;
        if let Some(program) = &local.ekka {
            let (checked, bytes) = crate::ekka::verify_local_bytes(Path::new(&program.path), &program.sha256)?;
            return stage_bytes(parent, checked.version, &bytes).map(|(dir, cli)| (dir, cli, true));
        }
    }
    let (version, bytes) = pinned()?;
    stage_bytes(parent, version, &bytes).map(|(dir, cli)| (dir, cli, false))
}

fn stage_bytes(parent: &Path, version: String, bytes: &[u8]) -> Result<(tempfile::TempDir, crate::ekka::Verified)> {
    let dir = tempfile::Builder::new().prefix(".signin-").tempdir_in(parent).map_err(|e| failed(e.to_string()))?;
    let path = dir.path().join("ekka");
    std::fs::write(&path, bytes)
        .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)))
        .and_then(|()| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711)))
        .map_err(|e| failed(format!("Staging the verified CLI: {e}")))?;
    let verified = crate::ekka::Verified { path, version, sha256: crate::util::sha256_hex(bytes) };
    Ok((dir, verified))
}

pub fn install(mut args: install::Args, caller: impl FnOnce() -> Result<Option<os::User>>) -> Result<ExitCode> {
    let l = crate::developer_layout()?;
    let _session_lock = session_cleanup::lock(&l, ROOT)?;
    // `--sessions-revoked` speaks only for sign-ins left before this run.
    session_cleanup::recover(&l, ROOT, args.sessions_revoked)?;
    let person = caller()?;
    let reserved = Tenant::read(&l, ROOT)?;
    args.env = tier(&args.env, reserved.as_ref())?;
    if args.local_build.is_some() {
        crate::local_build::only_dev(&args.env)?;
    }
    let parent = Path::new(os::HOST_BINARY).parent().expect("host program directory");
    let (_stage_dir, cli, local_cli) = stage_cli(parent, args.local_build.as_deref(), &args.env, install::pinned_ekka)?;
    if local_cli {
        println!(
            "   {}: every ekka command this install runs (sign-in, setup, enrollment) is ekka {} (sha256 {})",
            crate::local_build::LOUD,
            cli.version,
            cli.sha256
        );
    }
    let home = match &person {
        Some(u) => u.home.clone(),
        None => session_cleanup::begin(&l, &args.env)?,
    };
    let admin = Admin {
        program: cli.path.clone(),
        home,
        env: args.env.clone(),
        person: person.as_ref().map(|u| (u.uid, u.gid)),
    };
    let work = (|| {
        // The one sign-in comes before anything on the machine changes, Docker Engine included: its install is
        // authorized by this session (`admin.verify`), which asks Govern and signs in no one.
        let tenant = sign_in(
            &admin,
            admin.person.is_some(),
            args.admin_email.as_deref(),
            reserved.as_ref(),
            &args.org,
            std::io::stdin().is_terminal(),
            &mut ask_org,
        )?;
        args.org.clone_from(&tenant.org);
        admin.verify(&tenant.org)?;
        let held = MachineLock::take(&l, ROOT, &mut Ctx::apply())?;
        let machine_dir = l.ekka_dev();
        let claims = Claims { dir: &held.dir, path: &machine_dir, tenant: &tenant, owner: ROOT };
        let saved = claims.pending()?;
        let key = service_setup::json_at(&held.dir, service_setup::KEY)?;
        if saved.is_some() && (reserved.as_ref() != Some(&tenant) || key.is_none()) {
            return Err(refused("The saved claim has no matching reservation and service key."));
        }
        let fleet = admin.json(&["enclave", "list", "--json"])?;
        let saved = redeemable(&claims, saved, &fleet)?;
        let saved_node = saved.as_ref().and_then(|v| v["enclave_id"].as_str());
        let node = check_occupied(&l, &tenant, &fleet, saved_node)?;
        let default_profile = args.identity_profile.as_os_str().is_empty();
        let profile = service_setup::install_profile(&l, &held.dir, &mut args.identity_profile, &tenant, ROOT)?;
        tenant.reserve(&l, ROOT, &held)?;
        let owner = admin.person.map_or(ROOT, |(uid, gid)| Owner { uid, gid });
        let work = Workspace::open(&held.dir, &l, owner)?;
        let input = if default_profile {
            args.identity_profile = machine_dir.join(service_setup::PROFILE);
            work.prepare_profile(&held.dir, &profile, ROOT, owner)?
        } else {
            args.identity_profile.clone()
        };
        let machine = || install::run_with_docker_authority(&args, Some((&held, &cli)), || admin.verify(&args.org));
        // The first machine pass made the service account before any claim was saved.
        // On recovery, finish redemption before starting a daemon that locks its home.
        if args.no_setup {
            return machine();
        }
        if saved.is_none() {
            crate::print_outcome(&machine()?);
        } else {
            os::plan_service_users()?;
        }
        crate::server_ready::record(&l, ROOT, false)?;
        let user = os::developer()?;
        let service_owner = Owner { uid: user.uid, gid: user.gid };
        let service_home = l.enclave_home();
        let service = Service { program: &cli.path, home: &service_home, owner: service_owner, tenant: &tenant };
        service.key(&held.dir, ROOT)?;
        let key_path = machine_dir.join(service_setup::KEY);
        let owners = crate::apply::Owners { root: ROOT, dev: service_owner, gateway: service_owner };
        finish(
            &claims,
            node,
            || admin.json(&["enclave", "list", "--json"]),
            || {
                admin.verify(&tenant.org)?;
                // The administrator's setup may change the gateway's members and cannot open the service's run
                // folder: root holds the follower's lock and marks its record for them, until setup has ended.
                let service = crate::gateway_setup::hold_for_admin_setup(&l, owners)?;
                let answer = setup_once(&admin, &input, &key_path);
                drop(service);
                let answer = answer?;
                if matches!(&answer, Answer::Answered(v) if !v["enroll"].is_null()) {
                    return Ok(answer);
                }
                if default_profile {
                    work.save_profile(&held.dir, &tenant, ROOT)?;
                }
                work.collect_receipt(&l, owners)?;
                Ok(answer)
            },
            |claim| service.enroll(claim),
            |answer| {
                if let Some((settings, node)) = answer {
                    service_setup::save_settings(&held.dir, &l, &args.identity_profile, node, settings, ROOT)?;
                }
                crate::print_outcome(&machine()?);
                Ok(())
            },
        )?;
        machine()
    })();
    // This run's own sign-in: never cleared on `--sessions-revoked`, which predates it.
    let cleaned = if admin.person.is_none() { session_cleanup::recover(&l, ROOT, false) } else { Ok(()) };
    let out = match (work, cleaned) {
        (Ok(out), Ok(())) => out,
        (Err(e), Ok(())) | (Ok(_), Err(e)) => return Err(e),
        (Err(original), Err(cleanup)) => return Err(session_cleanup::with_cleanup_error(original, &cleanup)),
    };
    let l = crate::developer_layout()?;
    if !args.no_setup {
        crate::server_ready::record(&l, ROOT, true)?;
    }
    let s = crate::status::status(&l, &crate::release::Pins::embedded()?, None);
    crate::install_ready(&s, &out.pending)?;
    println!("ready");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn login_and_setup_diagnostics() {
        assert_eq!(login_args(None), ["login", "--no-browser"]);
        let err = b"\n  DEV   a sandbox: data here is disposable\n\n   the desks write grant, with its limits\n\
            ekka desk setup: `ekka desk grant update --yes` failed (exit 2):   DEV   a sandbox: data here is disposable \
            Dispatching plan\n";
        assert_eq!(
            said(err),
            "the desks write grant, with its limits | ekka desk setup: `ekka desk grant update --yes` failed (exit 2): \
             Dispatching plan"
        );
        assert_eq!(login_args(Some("a@example.com")), ["login", "--email", "a@example.com"]);
    }
    const A: &str = "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7";
    const B: &str = "0d0e0f10-1112-4314-8516-171819202122";

    fn with_claims(test: impl FnOnce(&Claims<'_>, Value)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let fd = std::fs::File::open(path).unwrap().into();
        let tenant = Tenant { org: A.into(), env: "prod".into() };
        let claim = serde_json::json!({"enclave_id":B,"tenant_id":A,"tier":"prod","claim_id":A,"expires_at":"2026-11-30T10:00:00Z"});
        test(&Claims { dir: &fd, path, tenant: &tenant, owner: crate::apply::tests::me() }, claim);
    }

    fn complete() -> Answer {
        complete_for(B)
    }

    fn complete_for(node: &str) -> Answer {
        Answer::Answered(serde_json::json!({"gateway_setup":"done","complete":true,"service_setup":{"node_id":node}}))
    }

    /// The fleet as setup finds it when nothing stray is listed.
    fn no_strays() -> Result<Value> {
        Ok(serde_json::json!({"enclaves":[]}))
    }

    #[test]
    fn setup_keeps_the_claim_on_interruption_and_resumes_before_asking_again() {
        use std::cell::RefCell;
        use std::os::unix::fs::MetadataExt;
        with_claims(|claims, claim| {
            let reply = serde_json::json!({"complete":false,"enroll":claim});
            let failed_enroll = finish(
                claims,
                None,
                no_strays,
                || Ok(Answer::Answered(reply.clone())),
                |received| {
                    assert_eq!(received, &claim);
                    assert_eq!(claims.pending().unwrap().as_ref(), Some(received));
                    Err(failed("interrupted"))
                },
                |_| panic!("no settings yet"),
            );
            assert!(failed_enroll.is_err());
            let kept = std::fs::metadata(claims.path.join("enrollment-claim.json")).unwrap();
            assert_eq!(kept.mode() & 0o7777, 0o600);
            assert_eq!(kept.uid(), claims.owner.uid);
            let calls = RefCell::new(vec![]);
            let mut passes = 0;
            finish(
                claims,
                None,
                no_strays,
                || {
                    assert!(claims.pending().unwrap().is_none());
                    calls.borrow_mut().push("admin setup");
                    passes += 1;
                    if passes == 1 {
                        Ok(Answer::Answered(serde_json::json!({"install":"apply","service_setup":{"node_id":B}})))
                    } else {
                        Ok(complete())
                    }
                },
                |received| {
                    assert_eq!(received, &claim);
                    calls.borrow_mut().push("service enroll");
                    Ok(Redemption::Enrolled)
                },
                |v| {
                    let (settings, node) = v.unwrap();
                    assert_eq!(settings["node_id"], node);
                    assert_eq!(node, B);
                    calls.borrow_mut().push("apply and restart");
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(*calls.borrow(), ["service enroll", "admin setup", "apply and restart", "admin setup"]);
            assert!(!claims.path.join("enrollment-claim.json").exists());
        });
    }

    #[test]
    fn a_fresh_claim_for_the_same_node_completes_after_expiry() {
        with_claims(|claims, mut expired| {
            expired["expires_at"] = serde_json::json!("2000-01-01T00:00:00Z");
            claims.save(&expired).unwrap();
            let mut fresh = expired.clone();
            fresh["claim_id"] = serde_json::json!(B);
            fresh["expires_at"] = serde_json::json!("2099-01-01T00:00:00Z");
            let mut replies = [Answer::Answered(serde_json::json!({"enroll":fresh})), complete()].into_iter();
            let mut confirmed = false;
            finish(
                claims,
                None,
                no_strays,
                || Ok(replies.next().unwrap()),
                |v| {
                    assert_eq!(claims.pending().unwrap().as_ref(), Some(v));
                    if v == &expired {
                        return Ok(Redemption::Refresh);
                    }
                    assert_eq!(v, &fresh);
                    confirmed = true;
                    Ok(Redemption::Enrolled)
                },
                |_| panic!("unexpected machine pass"),
            )
            .unwrap();
            assert!(confirmed);
            assert!(replies.next().is_none());
            assert!(claims.pending().unwrap().is_none());
        });
    }

    #[test]
    fn a_refused_claim_is_replaced_once_and_setup_has_a_five_pass_limit() {
        with_claims(|claims, old| {
            claims.save(&old).unwrap();
            let mut fresh = old.clone();
            fresh["claim_id"] = serde_json::json!(B);
            let mut setup_count = 0;
            let mut redeemed = vec![];
            let err = finish(
                claims,
                None,
                no_strays,
                || {
                    setup_count += 1;
                    Ok(Answer::Answered(serde_json::json!({"enroll":fresh})))
                },
                |v| {
                    redeemed.push(v.clone());
                    Ok(Redemption::Refresh)
                },
                |_| panic!(),
            )
            .unwrap_err();
            assert_eq!(setup_count, 1);
            assert_eq!(redeemed, [old, fresh.clone()]);
            assert_eq!(err.reason, "The Enclave could not enroll with a fresh claim.");
            assert_eq!(claims.pending().unwrap(), Some(fresh));
            let mut passes = 0;
            let err = finish(
                claims,
                None,
                no_strays,
                || {
                    passes += 1;
                    Ok(Answer::Answered(serde_json::json!({"complete":false,"service_setup":{"node_id":B}})))
                },
                |_| Ok(Redemption::Enrolled),
                |_| panic!(),
            )
            .unwrap_err();
            assert_eq!(passes, 5);
            assert_eq!(err.reason, "Server setup did not finish after five attempts.");
        });
    }

    #[test]
    fn setup_runs_as_the_admin_and_names_only_handoff_files() {
        let machine = Path::new("/var/lib/ekka-desk-host/machine");
        let profile = machine.join(service_setup::workspace(1101)).join("identity-profile.json");
        let key = machine.join(service_setup::KEY);
        let args = setup_args(&profile, &key).unwrap();
        assert_eq!(
            args,
            [
                "desk",
                "setup",
                "--this-server",
                "--identity-profile",
                "/var/lib/ekka-desk-host/machine/setup-1101/identity-profile.json",
                "--service-key",
                "/var/lib/ekka-desk-host/machine/service-key.json",
                "--json"
            ]
        );
        let mut cmd = admin_command(Path::new("/stage/ekka"), Path::new("/home/admin"), "prod", Some((1101, 1102)));
        cmd.args(args);
        let argv: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert_eq!(cmd.get_program(), "/usr/bin/setpriv");
        assert_eq!(
            &argv[..9],
            ["--reuid", "1101", "--regid", "1102", "--init-groups", "--", "/stage/ekka", "--env", "prod"]
        );
        assert_eq!(argv[9..], args);
        assert!(argv.iter().all(|a| !a.contains("/ekka-desk-host/enclave")));
        let vars: std::collections::BTreeMap<_, _> =
            cmd.get_envs().map(|(k, v)| (k.to_str().unwrap(), v.unwrap().to_str().unwrap())).collect();
        assert_eq!((vars["HOME"], vars["EKKA_HOME"]), ("/home/admin", "/home/admin/.ekka"));
    }

    #[test]
    fn the_machine_pass_uses_the_same_staged_bytes_as_sign_in() {
        let temp = tempfile::tempdir().unwrap();
        let (dir, cli) = stage_bytes(temp.path(), "1.2.3".into(), b"signed fixture").unwrap();
        assert_eq!(crate::util::sha256_hex(&std::fs::read(&cli.path).unwrap()), cli.sha256);
        assert_eq!(std::fs::metadata(&cli.path).unwrap().permissions().mode() & 0o777, 0o755);
        drop(dir);
        assert!(!cli.path.exists());
    }

    /// A dev rehearsal must run the code that will ship. With `--local-build` naming an `ekka`, every EKKA command
    /// install makes runs that build, and the pinned release is never fetched or run. Before this, only the Enclave
    /// daemon ran the local build: sign-in, `desk setup` and the service's enrollment ran the pinned release, so a
    /// fix on the runner's main branch to any of them was never exercised by a rehearsal.
    #[test]
    fn a_local_build_s_ekka_runs_every_ekka_command_and_the_pinned_release_is_not_used() {
        use std::os::unix::fs::PermissionsExt as _;
        let dev = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dev.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let build = dev.path().canonicalize().unwrap();
        let local = build.join("ekka");
        std::fs::write(&local, "#!/bin/sh\necho 'ekka 9.9.9' # the local build\n").unwrap();
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sha = crate::util::sha256_hex(&std::fs::read(&local).unwrap());
        let manifest = |sha: &str| {
            let m = serde_json::json!({"ekka": {"path": local.to_str().unwrap(), "sha256": sha}});
            std::fs::write(build.join(crate::local_build::MANIFEST), m.to_string()).unwrap();
        };
        manifest(&sha);
        let staging = tempfile::tempdir().unwrap();
        let never = || -> Result<(String, Vec<u8>)> { panic!("the pinned release was fetched with a local build") };

        // The local build's own bytes are what is staged and run: the admin's commands and the service's alike.
        let (dir, cli, is_local) = stage_cli(staging.path(), Some(&build), "dev", never).unwrap();
        assert!(is_local);
        assert_eq!(std::fs::read(&cli.path).unwrap(), std::fs::read(&local).unwrap());
        assert_eq!((cli.version.as_str(), cli.sha256.as_str()), ("9.9.9", sha.as_str()));
        assert!(cli.path.starts_with(staging.path()), "staged under root's folder, never run from the developer's");
        for (who, cmd) in [
            ("the admin", admin_command(&cli.path, Path::new("/home/admin"), "dev", None)),
            (
                "the service",
                service_setup::service_command(
                    &cli.path,
                    Path::new("/var/lib/ekka-desk-host/enclave"),
                    "dev",
                    crate::apply::tests::me(),
                    service_setup::ServiceOp::Enroll,
                ),
            ),
        ] {
            let argv: Vec<_> = std::iter::once(cmd.get_program()).chain(cmd.get_args()).collect();
            assert!(argv.iter().any(|a| *a == cli.path.as_os_str()), "{who} does not run the local build: {argv:?}");
        }
        drop(dir);

        // Bytes that are not the manifest's are refused: nothing is staged, and the pinned release is not a fallback.
        manifest(&"0".repeat(64));
        let e = stage_cli(staging.path(), Some(&build), "dev", never).unwrap_err();
        assert!(e.reason.contains("not the local build manifest's"), "{e}");
        assert_eq!(std::fs::read_dir(staging.path()).unwrap().count(), 0);
        manifest(&sha);

        // Outside dev a local build is refused before anything is read, fetched or staged.
        for env in ["prod", "staging"] {
            let e = stage_cli(staging.path(), Some(&build), env, never).unwrap_err();
            assert_eq!(e.kind, crate::error::Kind::Refused);
            assert!(e.reason.contains("--local-build is for --env dev only"), "{e}");
        }
        assert_eq!(std::fs::read_dir(staging.path()).unwrap().count(), 0);
    }

    /// Without a local build, and for a local build that replaces only other parts, install runs the pinned,
    /// signed release, exactly as before.
    #[test]
    fn without_a_local_ekka_every_ekka_command_runs_the_pinned_release() {
        let staging = tempfile::tempdir().unwrap();
        let mut fetched = 0;
        let (_dir, cli, is_local) = stage_cli(staging.path(), None, "prod", || {
            fetched += 1;
            Ok(("1.2.3".into(), b"the signed release".to_vec()))
        })
        .unwrap();
        assert_eq!((fetched, is_local), (1, false));
        assert_eq!(std::fs::read(&cli.path).unwrap(), b"the signed release");
        assert_eq!(cli.version, "1.2.3");

        // A dev local build of the adapter alone leaves `ekka` the pinned release.
        let build = tempfile::tempdir().unwrap();
        let m = serde_json::json!({"ekka_backend": {"path": "/opt/build/ekka-backend", "sha256": "a".repeat(64)}});
        std::fs::write(build.path().join(crate::local_build::MANIFEST), m.to_string()).unwrap();
        let mut fetched = 0;
        let (_dir, cli, is_local) = stage_cli(staging.path(), Some(build.path()), "dev", || {
            fetched += 1;
            Ok(("1.2.3".into(), b"the signed release".to_vec()))
        })
        .unwrap();
        assert_eq!((fetched, is_local), (1, false));
        assert_eq!(std::fs::read(&cli.path).unwrap(), b"the signed release");
    }

    #[test]
    fn sudo_requires_a_matching_personal_account() {
        assert_eq!(sudo_identity(None, None).unwrap(), None);
        // Root running sudo from a root shell is a direct-root install, not a person.
        assert_eq!(sudo_identity(Some("0"), Some("root")).unwrap(), None);
        for facts in [
            (Some("0"), Some("alice")),
            (Some("0"), Some("")),
            (None, Some("alice")),
            (Some("1001"), None),
            (Some("x"), Some("alice")),
        ] {
            assert!(sudo_identity(facts.0, facts.1).is_err(), "{facts:?}");
        }
        let bash = Path::new("/bin/bash");
        let verify =
            |uid, name: &str, actual, record, shell| personal_account(&(uid, name.into()), actual, record, shell, 1000);
        assert!(verify(1001, "alice", 1001, "alice", bash).is_ok());
        for (uid, name, actual, record, shell) in [
            (1001, "alice", 1002, "alice", bash),
            (1001, "alice", 1001, "bob", bash),
            (0, "root", 0, "root", bash),
            (999, "system", 999, "system", bash),
            (1500, "ekka", 1500, "ekka", bash),
            (1500, "service", 1500, "service", Path::new("/usr/sbin/nologin")),
            (65534, "nobody", 65534, "nobody", bash),
        ] {
            assert!(verify(uid, name, actual, record, shell).is_err());
        }
        assert_eq!(uid_min("# UID_MIN 99\nUID_MIN 2000 # people").unwrap(), 2000);
        assert!(uid_min("UID_MIN bad").is_err());
    }

    #[test]
    fn select_only_eligible_orgs_and_recheck_the_immutable_reservation() {
        use serde_json::json;
        let rows = org_rows(&json!({"organizations":[
            {"org_id": A,"slug":"one","role":"owner","active":false},
            {"org_id": B,"slug":"two","role":"admin","active":true},
            {"org_id": B,"slug":"viewer","role":"member","active":false}
        ]}))
        .unwrap();
        assert_eq!(rows.len(), 2);
        let reserved = Tenant { env: "staging".into(), org: A.into() };
        for tty in [false, true] {
            assert!(select(&[], None, "", tty).unwrap_err().reason.contains("ask its owner"));
            assert_eq!(select(&rows[..1], None, "", tty).unwrap(), Some(&rows[0]));
            assert_eq!(select(&rows, None, "two", tty).unwrap(), Some(&rows[1]));
            assert_eq!(select(&rows, None, B, tty).unwrap(), Some(&rows[1]));
            assert!(select(&rows, None, "viewer", tty).is_err());
            assert_eq!(select(&rows, Some(&reserved), "", tty).unwrap(), Some(&rows[0]));
            assert!(select(&rows, Some(&reserved), "two", tty).is_err());
            assert!(select(&rows[1..], Some(&reserved), "", tty).is_err());
        }
        assert_eq!(select(&rows, None, "", true).unwrap(), None);
        assert!(select(&rows, None, "", false).unwrap_err().reason.contains("--org"));
        assert_eq!(tier("", None).unwrap(), "prod");
        assert_eq!(tier("dev", None).unwrap(), "dev");
        assert_eq!(tier("", Some(&reserved)).unwrap(), "staging");
        assert!(tier("dev", Some(&reserved)).is_err());
    }

    /// EKKA's side of the sign-in, in memory: whether a session answers, the organizations it lists, and every call.
    struct FakeSignIn {
        env: &'static str,
        session: std::cell::Cell<bool>,
        list: Value,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl FakeSignIn {
        fn new(signed_in: bool, list: Value) -> Self {
            FakeSignIn { env: "prod", session: signed_in.into(), list, calls: Default::default() }
        }
        fn logins(&self) -> usize {
            self.calls.borrow().iter().filter(|c| *c == "login").count()
        }
    }

    impl SignIn for FakeSignIn {
        fn env(&self) -> &str {
            self.env
        }
        fn orgs(&self) -> Result<Value> {
            self.calls.borrow_mut().push("orgs".into());
            if self.session.get() {
                Ok(self.list.clone())
            } else {
                Err(refused("EKKA could not complete org list --json: not signed in"))
            }
        }
        fn login(&self, _: Option<&str>) -> Result<bool> {
            self.calls.borrow_mut().push("login".into());
            self.session.set(true);
            Ok(true)
        }
        fn switch(&self, slug: &str) -> Result<bool> {
            self.calls.borrow_mut().push(format!("switch {slug}"));
            Ok(true)
        }
    }

    fn orgs(rows: &[(&str, &str, &str, bool)]) -> Value {
        serde_json::json!({"organizations": rows.iter().map(|(id, slug, role, active)| serde_json::json!(
            {"org_id": id, "slug": slug, "name": slug, "role": role, "active": active})).collect::<Vec<_>>()})
    }

    fn never_ask(_: &[Org]) -> Result<String> {
        panic!("nothing is asked when one organization is eligible")
    }

    /// A clean install with no flags: prod, one sign-in as the person who ran sudo, and the only organization where
    /// they are an owner or admin, with no question. Docker Engine's install is then authorized by that session with
    /// no second sign-in, and a rerun of install asks for no sign-in at all: the person's own session answers, and it
    /// is the one their own `ekka desk create` uses afterwards.
    #[test]
    fn a_clean_install_with_no_flags_signs_in_once_and_takes_the_only_eligible_org() {
        let env = tier("", None).unwrap();
        assert_eq!(env, "prod", "a new server is prod");
        let list = orgs(&[(A, "mine", "owner", false), (B, "theirs", "member", true)]);
        let ekka = FakeSignIn::new(false, list);
        let tenant = sign_in(&ekka, true, None, None, "", false, &mut never_ask).unwrap();
        assert_eq!(tenant, Tenant { org: A.into(), env: "prod".into() });
        assert_eq!(*ekka.calls.borrow(), ["orgs", "login", "orgs", "switch mine"], "sign in once, then choose");
        // Docker Engine's install: authorized by the same session, which asks Govern and signs in no one.
        let mut active = ekka.list.clone();
        active["organizations"][0]["active"] = true.into();
        let authorize = || crate::docker_install::require_admin(Some(&active), &tenant.org);
        assert!(ekka.orgs().is_ok() && authorize().is_ok());
        // A rerun: the session answers, so nothing is asked and the reserved organization is kept.
        let again = FakeSignIn::new(true, active.clone());
        let rerun = sign_in(&again, true, None, Some(&tenant), "", false, &mut never_ask).unwrap();
        assert_eq!(rerun, tenant);
        assert_eq!(ekka.logins() + again.logins(), 1, "one sign-in for install, Docker and a rerun together");
        // A direct-root install's home is new each time: it always signs in, never trusting a session it did not make.
        let root = FakeSignIn::new(true, active);
        sign_in(&root, false, None, None, "", false, &mut never_ask).unwrap();
        assert_eq!(root.logins(), 1);
        // A sign-in that does not complete stops install before any choice or change.
        struct Declined;
        impl SignIn for Declined {
            fn env(&self) -> &str {
                "prod"
            }
            fn orgs(&self) -> Result<Value> {
                Err(refused("not signed in"))
            }
            fn login(&self, _: Option<&str>) -> Result<bool> {
                Ok(false)
            }
            fn switch(&self, _: &str) -> Result<bool> {
                panic!("nothing is chosen without a sign-in")
            }
        }
        let e = sign_in(&Declined, true, None, None, "", false, &mut never_ask).unwrap_err();
        assert!(e.reason.contains("sign-in did not complete"), "{e}");
    }

    /// Several eligible organizations: asked once on a terminal, refused without one; `--org` or the server's own
    /// reservation answers instead.
    #[test]
    fn several_organizations_are_asked_once_and_only_on_a_terminal() {
        let list = orgs(&[(A, "one", "owner", true), (B, "two", "admin", false)]);
        let asked = std::cell::Cell::new(0);
        let mut ask = |o: &[Org]| {
            asked.set(asked.get() + 1);
            assert_eq!(o.len(), 2);
            Ok("two\n".to_string())
        };
        let t = sign_in(&FakeSignIn::new(true, list.clone()), true, None, None, "", true, &mut ask).unwrap();
        assert_eq!((t.org.as_str(), asked.get()), (B, 1));
        let e = sign_in(&FakeSignIn::new(true, list.clone()), true, None, None, "", false, &mut never_ask);
        assert!(e.unwrap_err().reason.contains("several organizations"));
        let t = sign_in(&FakeSignIn::new(true, list.clone()), true, None, None, "one", false, &mut never_ask);
        assert_eq!(t.unwrap().org, A);
        let reserved = Tenant { org: B.into(), env: "prod".into() };
        let t = sign_in(&FakeSignIn::new(true, list), true, None, Some(&reserved), "", false, &mut never_ask);
        assert_eq!(t.unwrap(), reserved);
    }

    /// A machine installed for dev (bound before the reservation existed): a rerun with no flags reads its stored
    /// binding, so it stays dev and keeps its organization, with no --env, no --org and no question, even when the
    /// person manages several organizations. Asking for prod is refused before any change.
    #[test]
    fn a_dev_bound_machine_reruns_with_no_flags() {
        use crate::apply::tests::{owners, registered, rig};
        let mut r = rig();
        r.plan.want.env = "dev".into();
        let bound = registered(&mut r, owners());
        assert!(!r.layout.ekka_dev().join(Tenant::FILE).exists(), "bound by an install that wrote no reservation");
        let stored = Tenant::read(&r.layout, owners().root).unwrap().unwrap();
        assert_eq!(stored, Tenant { org: bound.org.clone(), env: "dev".into() });
        assert_eq!(tier("", Some(&stored)).unwrap(), "dev");
        assert!(tier("prod", Some(&stored)).is_err(), "another environment is refused");
        let list = orgs(&[(&bound.org, "bound", "owner", true), (B, "other", "owner", false)]);
        let ekka = FakeSignIn { env: "dev", ..FakeSignIn::new(true, list) };
        let t = sign_in(&ekka, true, None, Some(&stored), "", false, &mut never_ask).unwrap();
        assert_eq!(t, stored);
        assert_eq!(ekka.logins(), 0);
    }

    #[test]
    fn installed_and_interrupted_bindings_refuse_a_foreign_tenant_before_writes() {
        use crate::apply::tests::{owners, registered, rig};
        let r = rig();
        let root = owners().root;
        let first = Tenant { env: "dev".into(), org: A.into() };
        let other = Tenant { env: "dev".into(), org: B.into() };
        let lock = MachineLock::take(&r.layout, root, &mut Ctx::apply()).unwrap();
        first.reserve(&r.layout, root, &lock).unwrap();
        drop(lock);
        let lock = MachineLock::take(&r.layout, root, &mut Ctx::apply()).unwrap();
        assert_eq!(Tenant::read(&r.layout, root).unwrap(), Some(first.clone()));
        assert!(other.reserve(&r.layout, root, &lock).is_err());
        assert_eq!(Tenant::read(&r.layout, root).unwrap(), Some(first));
        assert!(!r.layout.binding().exists());
        drop(lock);
        let mut r2 = rig();
        let installed = registered(&mut r2, owners());
        let old = std::fs::read(r2.layout.binding()).unwrap();
        assert_ne!(installed.org, B);
        let lock = MachineLock::take(&r2.layout, root, &mut Ctx::apply()).unwrap();
        assert!(other.reserve(&r2.layout, root, &lock).is_err());
        assert_eq!(std::fs::read(r2.layout.binding()).unwrap(), old);
        assert!(!r2.layout.ekka_dev().join("tenant-reservation.json").exists());
    }

    #[test]
    fn two_first_installs_cannot_reserve_different_tenants() {
        use std::sync::Barrier;
        let rig = crate::apply::tests::rig();
        let layout = &rig.layout;
        let owner = crate::apply::tests::me();
        let start = &Barrier::new(2);
        let chosen = std::thread::scope(|scope| {
            let attempts = [A, B].map(|id| {
                scope.spawn(move || {
                    start.wait();
                    let lock = MachineLock::take(layout, owner, &mut Ctx::apply()).unwrap();
                    let tenant = Tenant { env: "prod".into(), org: id.into() };
                    tenant.reserve(layout, owner, &lock).map(|_| tenant)
                })
            });
            attempts.into_iter().filter_map(|t| t.join().unwrap().ok()).collect::<Vec<_>>()
        });
        assert_eq!(chosen.len(), 1);
        assert_eq!(Tenant::read(layout, owner).unwrap().as_ref(), chosen.first());
    }

    #[test]
    fn service_enrollments_in_other_tiers_or_missing_from_fleet_stop_install() {
        use crate::adapter::enclave_env_path;
        use serde_json::json;
        let r = crate::apply::tests::rig();
        let tenant = Tenant { env: "dev".into(), org: A.into() };
        let fleet = json!({"enclaves":[{"enclave_id":B,"claimed_by":"member"}]});
        check_occupied(&r.layout, &tenant, &fleet, None).unwrap();
        let write = |env, org| {
            let file = enclave_env_path(&r.layout, env);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(
                &file,
                format!(
                    "EKKA_GOVERN_URL={}\nEKKA_NODE_ID={B}\nEKKA_TENANT_ID={org}\n",
                    crate::identity::govern_origin(env).unwrap()
                ),
            )
            .unwrap();
            file
        };
        let unclaimed = json!({"enclaves":[{"name":"server-desks","enclave_id":B,"claimed_by":null}]});
        assert!(check_occupied(&r.layout, &tenant, &unclaimed, None).is_err());
        check_occupied(&r.layout, &tenant, &unclaimed, Some(B)).unwrap();
        assert!(check_occupied(&r.layout, &tenant, &unclaimed, Some(A)).is_err());
        write("dev", A);
        check_occupied(&r.layout, &tenant, &fleet, None).unwrap();
        assert!(check_occupied(&r.layout, &tenant, &json!({"enclaves":[]}), None).is_err());
        std::fs::write(r.layout.adapter_config(), br#"{"organization_id":"another"}"#).unwrap();
        assert!(check_occupied(&r.layout, &tenant, &fleet, None).is_err());
        std::fs::remove_file(r.layout.adapter_config()).unwrap();
        write("prod", B);
        assert!(check_occupied(&r.layout, &tenant, &fleet, None).is_err());
    }

    /// Before enrollment, an unclaimed `server-desks` Enclave is taken only when this server's saved claim names
    /// it. Any other is refused in one line naming it and the command an admin removes it with, never adopted by
    /// name. A claimed row (the runner resumes one only for its registered key) and other names are left alone.
    #[test]
    fn an_unclaimed_server_enclave_is_named_with_how_to_remove_it_unless_this_servers_claim_names_it() {
        use serde_json::json;
        const C: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        let r = crate::apply::tests::rig();
        let tenant = Tenant { env: "dev".into(), org: A.into() };
        let row = |id: &str| json!({"name":"server-desks","enclave_id":id,"claimed_by":null,"health":"unclaimed"});
        let fleet = |rows: Vec<Value>| json!({ "enclaves": rows });
        let occupied = |rows, saved| check_occupied(&r.layout, &tenant, &fleet(rows), saved);

        let one = occupied(vec![row(B)], None).unwrap_err();
        assert_eq!(
            one.reason,
            format!(
                "Unclaimed Enclave {B} (server-desks) is not this server's: no enrollment claim this server saved \
                 names it. It may belong to another server's install that is still in progress. Check first: if \
                 such an install is running, let it finish, then run sudo ekka-desk-host install here again. If none \
                 is running, an organization owner or admin removes it with `ekka enclave revoke {B} --confirm \
                 server-desks`, then runs sudo ekka-desk-host install again."
            )
        );
        assert!(occupied(vec![row(B)], Some(A)).unwrap_err().reason.contains(B));
        assert_eq!(occupied(vec![row(B)], Some(B)).unwrap(), None, "the row this server's saved claim names");

        // Beside the saved claim's row, only the other is named.
        let other = occupied(vec![row(B), row(C)], Some(B)).unwrap_err();
        assert!(other.reason.starts_with(&format!("Unclaimed Enclave {C} ")) && !other.reason.contains(B));
        let both = occupied(vec![row(B), row(C)], None).unwrap_err();
        assert!(both.reason.starts_with(&format!("Unclaimed Enclaves {B}, {C} (server-desks) are not")));
        assert!(both.reason.contains(
            "saved names them. They may belong to other servers' installs that are still in progress. Check first:"
        ));
        assert!(both.reason.contains(
            "If none is running, an organization owner or admin removes each with `ekka enclave revoke <id> \
             --confirm server-desks`"
        ));
        assert!(!both.reason.contains('\n'));

        // Claimed rows, other names and a valid enrollment are not this check's.
        let claimed = json!({"name":"server-desks","enclave_id":C,"claimed_by":"member","health":"offline"});
        let laptop = json!({"name":"laptop","enclave_id":C,"claimed_by":null,"health":"unclaimed"});
        assert_eq!(occupied(vec![claimed, laptop], None).unwrap(), None);
        let bad = json!({"name":"server-desks","enclave_id":"../x","claimed_by":null});
        assert!(occupied(vec![bad], None).unwrap_err().reason.contains("without a valid id"));
    }

    /// A row as `ekka enclave list --json` shows an unclaimed server Enclave.
    fn server_row(id: &str) -> Value {
        serde_json::json!({"name":"server-desks","enclave_id":id,"claimed_by":null,"health":"unclaimed"})
    }

    /// The new Enclave setup makes once the saved claim's Enclave is gone.
    const Y: &str = "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f";

    /// What setup answers a fresh install: a claim for the new Enclave `Y`, then, once it is redeemed, done.
    fn new_enclave_replies(saved: &Value) -> impl FnMut() -> Result<Answer> {
        let mut fresh = saved.clone();
        fresh["enclave_id"] = serde_json::json!(Y);
        fresh["claim_id"] = serde_json::json!(Y);
        let mut replies = vec![complete_for(Y), Answer::Answered(serde_json::json!({"complete":false,"enroll":fresh}))];
        move || Ok(replies.pop().expect("setup ran more often than a fresh install needs"))
    }

    /// Servers A and B are in one organization. A saved claim X and was interrupted before redeeming it. B's
    /// install names X as possibly another server's install in progress, and an admin revokes X anyway. Govern then
    /// leaves X out of the fleet list, so A's next install clears the saved claim, continues as a fresh install and
    /// enrolls with a fresh claim for a new Enclave. The install after that has nothing to refuse or clear.
    #[test]
    fn a_saved_claim_whose_enclave_was_revoked_for_another_servers_install_is_cleared_and_install_recovers() {
        use serde_json::json;
        const X: &str = B;
        let server_a = crate::apply::tests::rig();
        let server_b = crate::apply::tests::rig();
        with_claims(|claims, x| {
            assert_eq!(x["enclave_id"], X);
            claims.save(&x).unwrap();
            let listed = json!({"enclaves":[server_row(X)]});
            let named = check_occupied(&server_b.layout, claims.tenant, &listed, None).unwrap_err();
            assert!(named.reason.starts_with(&format!("Unclaimed Enclave {X} ")), "{}", named.reason);
            assert!(named.reason.contains("may belong to another server's install that is still in progress"));

            // The admin revokes X, and Govern lists the organization's Enclaves without it.
            let revoked = json!({"enclaves":[]});
            assert_eq!(redeemable(claims, claims.pending().unwrap(), &revoked).unwrap(), None);
            assert!(!claims.path.join("enrollment-claim.json").exists());
            assert_eq!(check_occupied(&server_a.layout, claims.tenant, &revoked, None).unwrap(), None);
            let mut presented = Vec::new();
            finish(
                claims,
                None,
                || Ok(revoked.clone()),
                new_enclave_replies(&x),
                |claim| {
                    presented.push(claim["enclave_id"].clone());
                    // Govern refuses a revoked Enclave's claim.
                    Ok(if claim["enclave_id"] == X { Redemption::Refresh } else { Redemption::Enrolled })
                },
                |_| panic!("no machine pass is needed"),
            )
            .unwrap();
            assert_eq!(presented, [json!(Y)]);
            assert_eq!(claims.pending().unwrap(), None);

            // The next install: the new Enclave is the service's, and nothing is left to refuse or clear.
            let after =
                json!({"enclaves":[{"name":"server-desks","enclave_id":Y,"claimed_by":"enclave","health":"online"}]});
            assert_eq!(redeemable(claims, claims.pending().unwrap(), &after).unwrap(), None);
            assert_eq!(check_occupied(&server_a.layout, claims.tenant, &after, None).unwrap(), None);
        });
    }

    /// One server saved claim X and was interrupted, then an admin revoked X from `ekka enclave list`. Govern may
    /// answer a revoked Enclave's claim with anything (here an unclear failure, which keeps a claim for the next
    /// install), so the next install never presents it: it clears the claim and enrolls with a fresh one. A claim
    /// whose Enclave is still listed is kept, and an unreadable list clears nothing.
    #[test]
    fn a_saved_claim_whose_enclave_an_admin_revoked_on_a_single_server_is_cleared() {
        use serde_json::json;
        let r = crate::apply::tests::rig();
        with_claims(|claims, x| {
            claims.save(&x).unwrap();
            // Still listed, as after any interrupted install: kept, and its row is this server's own.
            let listed = json!({"enclaves":[server_row(B)]});
            assert_eq!(redeemable(claims, claims.pending().unwrap(), &listed).unwrap(), Some(x.clone()));
            assert_eq!(check_occupied(&r.layout, claims.tenant, &listed, Some(B)).unwrap(), None);
            assert!(redeemable(claims, claims.pending().unwrap(), &json!({"error":"unavailable"})).is_err());
            assert_eq!(claims.pending().unwrap(), Some(x.clone()));

            let revoked = json!({"enclaves":[]});
            assert_eq!(redeemable(claims, claims.pending().unwrap(), &revoked).unwrap(), None);
            assert_eq!(claims.pending().unwrap(), None);
            let mut presented = Vec::new();
            finish(
                claims,
                None,
                || Ok(revoked.clone()),
                new_enclave_replies(&x),
                |claim| {
                    presented.push(claim["enclave_id"].clone());
                    if claim["enclave_id"] == B {
                        return Err(failed(
                            "The Enclave could not confirm enrollment. The claim is saved for the next install.",
                        ));
                    }
                    Ok(Redemption::Enrolled)
                },
                |_| panic!("no machine pass is needed"),
            )
            .unwrap();
            assert_eq!(presented, [json!(Y)]);
            assert_eq!(claims.pending().unwrap(), None);
        });
    }

    /// Until the service is enrolled, the fleet is read again right before each setup run. An unclaimed server
    /// Enclave that another install makes after install's first check (while Docker Engine and images install) is
    /// named before setup can take it by its name. The row this server's own saved claim names is not, and once the
    /// service is enrolled setup resumes its own Enclave without another read.
    #[test]
    fn a_stray_server_enclave_that_appears_after_the_first_check_is_named_before_setup_runs() {
        use serde_json::json;
        const C: &str = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        let r = crate::apply::tests::rig();
        with_claims(|claims, x| {
            let quiet = json!({"enclaves":[]});
            assert_eq!(check_occupied(&r.layout, claims.tenant, &quiet, None).unwrap(), None, "the first check");
            // Read before setup run 1: nothing stray. Read before setup run 2: another install's row.
            let mut lists = vec![json!({"enclaves":[server_row(C)]}), quiet];
            let mut runs = 0;
            let err = finish(
                claims,
                None,
                || Ok(lists.pop().expect("one fleet read per setup run")),
                || {
                    runs += 1;
                    assert_eq!(runs, 1, "setup ran while a stray server Enclave was listed");
                    Ok(Answer::Refused("The gateway is not ready yet.".into()))
                },
                |_| panic!("nothing to redeem"),
                |_| Ok(()),
            )
            .unwrap_err();
            assert!(
                err.reason.starts_with(&format!("Unclaimed Enclave {C} (server-desks) is not this server's")),
                "{}",
                err.reason
            );
            assert_eq!(runs, 1);
            assert!(lists.is_empty());

            // This server's own claim: its row is not stray, and after enrollment the fleet is not read again.
            claims.save(&x).unwrap();
            let mut fresh = x.clone();
            fresh["claim_id"] = json!(C);
            let mut replies = vec![complete(), Answer::Answered(json!({"complete":false,"enroll":fresh}))];
            let mut reads = 0;
            finish(
                claims,
                None,
                || {
                    reads += 1;
                    Ok(json!({"enclaves":[server_row(B)]}))
                },
                || Ok(replies.pop().unwrap()),
                |claim| Ok(if claim == &x { Redemption::Refresh } else { Redemption::Enrolled }),
                |_| panic!("no machine pass is needed"),
            )
            .unwrap();
            assert_eq!(reads, 1, "one read, before the run that issued the fresh claim");
            assert_eq!(claims.pending().unwrap(), None);
        });
    }

    #[test]
    fn both_admin_paths_use_only_the_selected_home_tier_and_verified_program() {
        let home = Path::new("/home/alice");
        let program = Path::new("/stage/ekka");
        for person in [None, Some((1101, 1102))] {
            let cmd = admin_command(program, home, "prod", person);
            let args: Vec<_> = cmd.get_args().map(|v| v.to_str().unwrap()).collect();
            assert!(args.ends_with(&["--env", "prod"]));
            if person.is_some() {
                assert_eq!(cmd.get_program(), "/usr/bin/setpriv");
                assert!(args.starts_with(&[
                    "--reuid",
                    "1101",
                    "--regid",
                    "1102",
                    "--init-groups",
                    "--",
                    "/stage/ekka"
                ]));
            } else {
                assert_eq!(cmd.get_program(), program);
            }
            let vars: std::collections::BTreeMap<_, _> =
                cmd.get_envs().map(|(k, v)| (k.to_str().unwrap(), v.unwrap().to_str().unwrap())).collect();
            assert_eq!(vars.len(), 4);
            assert_eq!(vars["HOME"], "/home/alice");
            assert_eq!(vars["EKKA_HOME"], "/home/alice/.ekka");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs a disposable Linux container with root, installer and nobody accounts"]
    fn linux_admin_exec_uses_the_persons_groups_and_a_private_home() {
        use std::process::Command;
        let user = os::user_by_name("installer").unwrap().unwrap();
        let person = os::user_by_uid(user.uid).unwrap();
        assert_eq!(person, user);
        let stage = tempfile::tempdir_in("/tmp").unwrap();
        let set_mode = |p: &Path, mode| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        set_mode(stage.path(), 0o711);
        let home = stage.path().join("person");
        std::fs::create_dir(&home).unwrap();
        std::os::unix::fs::chown(&home, Some(person.uid), Some(person.gid)).unwrap();
        let program = stage.path().join("ekka");
        std::fs::write(
            &program,
            br#"#!/bin/sh
set -eu
[ "$1" = "--env" ] && [ "$2" = "prod" ] || exit 12
[ "$EKKA_HOME" = "$HOME/.ekka" ] || exit 13
[ -z "${EKKA_HOME_OVERRIDE+x}${EKKA_GOVERN_URL+x}${EKKA_AUTH_URL+x}" ] || exit 14
umask 077
mkdir -p "$EKKA_HOME"
printf fixture > "$EKKA_HOME/token.jwt"
printf fixture > "$EKKA_HOME/refresh.jwt"
id -u
id -G
"#,
        )
        .unwrap();
        set_mode(&program, 0o755);
        let admin = Admin { program, env: "prod".into(), home: home.clone(), person: Some((person.uid, person.gid)) };
        let result = admin.run(&["login"], false).unwrap();
        assert!(result.status.success(), "{:?}", result.stderr);
        let out = String::from_utf8(result.stdout).unwrap();
        let mut lines = out.lines();
        assert_eq!(lines.next().unwrap(), person.uid.to_string());
        let groups = Command::new("/usr/bin/id").args(["-G", "installer"]).output().unwrap();
        assert_eq!(lines.next().unwrap(), String::from_utf8(groups.stdout).unwrap().trim());
        for file in ["token.jwt", "refresh.jwt"] {
            let path = home.join(".ekka").join(file);
            assert!(path.exists());
            let denied = Command::new("/usr/bin/setpriv")
                .args(["--reuid", "nobody", "--regid", "nogroup", "--init-groups", "--", "/usr/bin/test", "-r"])
                .arg(path)
                .status()
                .unwrap();
            assert_eq!(denied.code(), Some(1));
        }
    }
}
