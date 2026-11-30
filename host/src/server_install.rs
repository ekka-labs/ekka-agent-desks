//! Decisions shared by the server installer and its offline tests.
use crate::{
    apply::{Ctx, MachineLock},
    fsx::Owner,
    install,
    platform::os,
    server_ready::{read_setup, Setup},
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

pub fn sudo_identity(uid: Option<&str>, name: Option<&str>) -> Result<Option<(u32, String)>> {
    match (uid, name) {
        (None, None) => Ok(None),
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

pub fn check_occupied(l: &crate::platform::os::Layout, tenant: &Tenant, fleet: &Value) -> Result<()> {
    use crate::{adapter, identity, registration};
    let issuer = identity::issuer(&tenant.env, &tenant.org)?;
    let rows =
        fleet["enclaves"].as_array().ok_or_else(|| refused("Govern did not return the organization's Enclaves."))?;
    let mut node = None;
    for (tier, origin) in identity::GOVERN_ORIGINS {
        if let Some(e) = adapter::read_enclave_values(&adapter::enclave_env_path(l, tier))? {
            if tier != tenant.env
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
    if node.is_none() && rows.iter().any(|row| row["name"] == "server-desks" && row["claimed_by"].is_null()) {
        return Err(refused(
            "Govern already has an unclaimed server-desks Enclave. Its name alone cannot identify this server.",
        ));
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
    Ok(())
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
    Answered(Setup),
    /// It refused, in its own words (no JSON: a refusal is said on stderr). A refusal before Govern's registration
    /// is applied is the normal second step; the same refusal twice is the end.
    Refused(String),
}

/// What `ekka` said on stderr, without its environment banner and blank lines.
fn said(stderr: &[u8]) -> String {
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
fn setup_once(admin: &Admin, profile: &Path) -> Result<Answer> {
    let profile = profile.display().to_string();
    let o = admin.run(&["desk", "setup", "--this-server", "--identity-profile", &profile, "--json"], false)?;
    for line in String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.starts_with("   ")) {
        say(line.trim());
    }
    if !o.status.success() {
        return Ok(Answer::Refused(said(&o.stderr)));
    }
    let v: Value = serde_json::from_slice(&o.stdout).map_err(|_| {
        failed(format!(
            "ekka desk setup answered without JSON (exit 0). stdout: {:?}; stderr: {}",
            String::from_utf8_lossy(&o.stdout).chars().take(300).collect::<String>(),
            said(&o.stderr)
        ))
    })?;
    for (k, val) in v.as_object().into_iter().flatten() {
        if !val.is_object() {
            say(format!("{k}: {}", val.as_str().map(str::to_string).unwrap_or_else(|| val.to_string())));
        }
    }
    Ok(Answer::Answered(read_setup(&v)))
}

/// The existing setup loop, run under the selected admin identity.
fn finish(admin: &Admin, org: &str, profile: &Path, again: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    let mut applied_for_refusal = false;
    for _ in 0..5 {
        admin.verify(org)?;
        match setup_once(admin, profile)? {
            Answer::Answered(Setup::Complete) => {
                say("set up: the gateway, the desks agent, its plans and grants, and the connection");
                return Ok(());
            }
            Answer::Answered(Setup::InstallAgain) => {
                say("applying Govern's answer on this machine");
                again()?;
                applied_for_refusal = false;
            }
            Answer::Answered(Setup::Again) => applied_for_refusal = false,
            Answer::Refused(why) if applied_for_refusal => {
                return Err(refused(format!("ekka desk setup: {why}")));
            }
            Answer::Refused(_) => {
                say("setup waits on this machine: applying what it wrote, then asking again");
                again()?;
                applied_for_refusal = true;
            }
        }
    }
    Err(failed("setup did not finish after five rounds; run install again, it resumes"))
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

fn say(message: impl AsRef<str>) {
    println!("   {}", message.as_ref());
}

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

    fn use_org(&self, reserved: Option<&Tenant>, request: &str) -> Result<Tenant> {
        let orgs = org_rows(&self.json(&["org", "list", "--json"])?)?;
        let org = match select(&orgs, reserved, request, std::io::stdin().is_terminal())? {
            Some(org) => org,
            None => {
                for org in &orgs {
                    eprintln!("  {} ({})  {}", org.name, org.slug, org.id);
                }
                eprint!("Enter an organization slug or ID: ");
                std::io::stderr().flush().map_err(|e| failed(e.to_string()))?;
                let mut choice = String::new();
                std::io::stdin().read_line(&mut choice).map_err(|e| failed(e.to_string()))?;
                select(&orgs, reserved, choice.trim(), false)?.ok_or_else(|| refused("Choose an organization."))?
            }
        };
        if !org.active {
            if self.person.is_none() {
                session_cleanup::before_switch(&self.home, &self.env, ROOT)?;
            }
            if !self.run(&["org", "switch", &org.slug], false)?.status.success() {
                return Err(refused("EKKA could not switch to the selected organization."));
            }
        }
        Ok(Tenant { org: org.id.clone(), env: self.env.clone() })
    }
}

fn stage() -> Result<(tempfile::TempDir, crate::ekka::Verified)> {
    let parent = Path::new(os::HOST_BINARY).parent().expect("host program directory");
    let (version, bytes) = install::pinned_ekka()?;
    stage_bytes(parent, version, &bytes)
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
    session_cleanup::recover(&l, ROOT)?;
    let person = caller()?;
    let reserved = Tenant::read(&l, ROOT)?;
    args.env = tier(&args.env, reserved.as_ref())?;
    if args.local_build.is_some() {
        crate::local_build::only_dev(&args.env)?;
    }
    let (_stage_dir, cli) = stage()?;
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
        if admin.person.is_none() {
            session_cleanup::before_login(&admin.home, ROOT)?;
        }
        if !admin.run(&login_args(args.admin_email.as_deref()), true)?.status.success() {
            return Err(refused("EKKA sign-in did not complete."));
        }
        let tenant = admin.use_org(reserved.as_ref(), &args.org)?;
        args.org.clone_from(&tenant.org);
        admin.verify(&tenant.org)?;
        let held = MachineLock::take(&l, ROOT, &mut Ctx::apply())?;
        check_occupied(&l, &tenant, &admin.json(&["enclave", "list", "--json"])?)?;
        let profile = l.run_dir().join("identity-profile.json");
        let input = if args.identity_profile.as_os_str().is_empty() { &profile } else { &args.identity_profile };
        if input.try_exists().map_err(|e| failed(e.to_string()))?
            && crate::identity::Profile::load(input)?.org != tenant.org
        {
            return Err(refused("The identity profile belongs to another organization."));
        }
        tenant.reserve(&l, ROOT, &held)?;
        let machine = || install::run_with_docker_authority(&args, Some((&held, &cli)), || admin.verify(&args.org));
        let mut out = machine()?;
        if !args.no_setup {
            crate::print_outcome(&out);
            crate::server_ready::record(&l, ROOT, false)?;
            finish(&admin, &tenant.org, input, &mut || machine().map(|o| crate::print_outcome(&o)))?;
            out = machine()?;
        }
        Ok(out)
    })();
    if admin.person.is_none() {
        session_cleanup::recover(&l, ROOT)?;
    }
    let out = work?;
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

    #[test]
    fn the_machine_pass_uses_the_same_staged_bytes_as_sign_in() {
        let temp = tempfile::tempdir().unwrap();
        let (dir, cli) = stage_bytes(temp.path(), "1.2.3".into(), b"signed fixture").unwrap();
        assert_eq!(crate::util::sha256_hex(&std::fs::read(&cli.path).unwrap()), cli.sha256);
        assert_eq!(std::fs::metadata(&cli.path).unwrap().permissions().mode() & 0o777, 0o755);
        drop(dir);
        assert!(!cli.path.exists());
    }

    #[test]
    fn sudo_requires_a_matching_personal_account() {
        assert_eq!(sudo_identity(None, None).unwrap(), None);
        for facts in
            [(Some("0"), Some("root")), (None, Some("alice")), (Some("1001"), None), (Some("x"), Some("alice"))]
        {
            assert!(sudo_identity(facts.0, facts.1).is_err());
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
        check_occupied(&r.layout, &tenant, &fleet).unwrap();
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
        assert!(check_occupied(&r.layout, &tenant, &unclaimed).is_err());
        write("dev", A);
        check_occupied(&r.layout, &tenant, &fleet).unwrap();
        assert!(check_occupied(&r.layout, &tenant, &json!({"enclaves":[]})).is_err());
        std::fs::write(r.layout.adapter_config(), br#"{"organization_id":"another"}"#).unwrap();
        assert!(check_occupied(&r.layout, &tenant, &fleet).is_err());
        std::fs::remove_file(r.layout.adapter_config()).unwrap();
        write("prod", B);
        assert!(check_occupied(&r.layout, &tenant, &fleet).is_err());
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
