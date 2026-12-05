//! `ekka-desk-host install --profile developer-native --runtime docker-desktop --env <env> --org <tenant id>
//! --identity-profile <file>`: one native Mac desk host for the developer running it.
//!
//! In order: run only from the root-owned copy of this program; refuse another organization, developer or
//! environment before any change (one installation per Mac); check every download and image as the developer;
//! work out what root must change, and ask for the password once only when something does; then, as the
//! developer, make the adapter's signing key if there is none, write the LaunchAgents and start them in the login
//! session (the gateway only after the Enclave's interceptor answers), start a fresh memory meter, and say whether
//! the gateway's one-time setup (`gateway-setup`) is done. Every other step reads first and changes only what
//! differs. What cannot be done yet is named, with what it waits for.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::adapter::{self, AdapterInputs};
use crate::adapter_key;
use crate::apply::{self, Ctx, Owners, RootPlan, PLAN_SCHEMA};
use crate::binding::{Binding, Want};
use crate::error::{failed, refused, usage, Result};
use crate::fsx::Owner;
use crate::identity::{self, Profile};
use crate::local_build::{self, LocalBuild};
use crate::meter;
use crate::platform::os::{self, Layout, ServiceInputs, LABEL_BACKEND, LABEL_ENCLAVE, LABEL_GATEWAY};
use crate::records::Resources;
use crate::registration::{finish, gateway_action, restarted, GatewayAction, Launchd, Registration, RestartPending};
use crate::release::{self, Pins};
use crate::runtime::docker::Docker;
use crate::tls;

#[derive(Debug, Clone, Default)]
pub struct Args {
    pub profile: String,
    pub runtime: String,
    pub env: String,
    pub org: String,
    pub identity_profile: PathBuf,
    pub ekka: Option<PathBuf>,
    pub cpu_millicores: Option<u64>,
    pub memory_mib: Option<u64>,
    pub rotate_ca: bool,
    pub raise_ceiling: bool,
    /// Replace the adapter's signing key, which is otherwise never replaced; the new one must be registered.
    pub rotate_adapter_key: bool,
    /// A folder holding `local-build.json`: a developer's own builds in place of releases, `--env dev` only.
    pub local_build: Option<PathBuf>,
    /// Linux only: stop after the machine part (no `ekka desk setup`).
    pub no_setup: bool,
    pub no_docker_install: bool,
    /// Linux only: sign the administrator in with a link mailed to this address, instead of a link printed here.
    pub admin_email: Option<String>,
}

/// What an install did and what it still waits for.
#[derive(Debug, Default)]
pub struct Outcome {
    pub changes: Vec<String>,
    pub pending: Vec<String>,
}

fn say(s: impl AsRef<str>) {
    println!("   {}", s.as_ref());
}

fn wait_for(what: &str, limit: Duration, mut ready: impl FnMut(Duration) -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if ready(deadline.saturating_duration_since(Instant::now())) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500).min(deadline.saturating_duration_since(Instant::now())));
    }
    say(format!("{what}: not yet, after {} s", limit.as_secs()));
    false
}

pub(crate) fn wait_for_interceptor(path: &Path, limit: Duration) -> bool {
    wait_for("the Enclave's interceptor", limit, |remaining| crate::status::socket_answers(path, remaining).is_ok())
}

/// The gateway's LaunchAgent, as `registration::finish` drives it.
struct GatewayLaunchd {
    uid: u32,
    plist: PathBuf,
}

impl Launchd for GatewayLaunchd {
    fn state(&self) -> os::ServiceState {
        os::service_state(self.uid, LABEL_GATEWAY)
    }
    fn restart(&self) -> Result<()> {
        os::kickstart(self.uid, LABEL_GATEWAY)
    }
    /// Only a pending restart calls this (`registration::finish`), so it is a restart too: a state query that failed
    /// reads as "not loaded", and a plain start would leave a running gateway on its old trust.
    fn start(&self) -> Result<()> {
        os::bootstrap(self.uid, LABEL_GATEWAY, &self.plist, true)
    }
    fn stop(&self) -> Result<()> {
        os::bootout(self.uid, LABEL_GATEWAY)
    }
}

/// The restart marker, if there is one. Only "not there" is absence: a marker that cannot be read or is not one
/// stops the install, with the fix, rather than passing as "nothing pending".
pub fn read_pending(marker: &Path, uid: u32) -> Result<Option<RestartPending>> {
    let fix = |why: String| {
        refused(format!(
            "{} {why}. Restart the gateway yourself ({}), remove the file, and run install again",
            marker.display(),
            os::restart_hint(uid, LABEL_GATEWAY)
        ))
    };
    let meta = match std::fs::symlink_metadata(marker) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fix(format!("cannot be read ({e})"))),
        Ok(m) => m,
    };
    if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return Err(fix("is not a restart marker".into()));
    }
    let bytes = std::fs::read(marker).map_err(|e| fix(format!("cannot be read ({e})")))?;
    serde_json::from_slice(&bytes).map(Some).map_err(|_| fix("is not a restart marker".into()))
}

/// Removes the restart marker once launchd confirmed what it asked for, and only that marker: one a later install
/// wrote meanwhile (another digest or action) is left for its own confirmation.
fn clear_pending(marker: &Path, confirmed: &RestartPending, uid: u32) -> Result<bool> {
    match read_pending(marker, uid)? {
        Some(now) if &now == confirmed => match std::fs::remove_file(marker) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(failed(format!("removing {}: {e}", marker.display()))),
        },
        Some(_) => Ok(false),
        None => Ok(true),
    }
}

/// What install says when the pinned desk image is in Docker: on this machine (a Mac or a server), never another's.
fn pinned_image_line(image: &str, id: &str) -> String {
    format!("the desk image {image} is the pinned one, {id} to Docker on this {}", os::MACHINE)
}

/// What install leaves pending when no backend adapter release is pinned for this kind of machine.
fn no_adapter_pinned_line() -> String {
    format!("the backend adapter: no release for a {} is pinned in this release yet", os::MACHINE)
}

/// What install leaves pending when no published desk image is pinned for this kind of machine.
fn no_pinned_image_line() -> String {
    let m = os::MACHINE;
    format!(
        "desks: no published desk image is pinned for a {m} yet, so no desk-image record is written and desks wait \
         (closed). An image built on this {m} is never recorded"
    )
}

/// The backend adapter's part of the root plan: the program root places, and the inputs its configuration is made
/// from. A pinned adapter, checked and staged, always goes into the release: the release is named for it
/// (`Pins::release_id`) and `status` checks it there, so a first install or a `--no-setup` run places it too. Only
/// its configuration, and with it its service (`services`), waits for the enrolled Enclave: Govern's keys are
/// fetched only then.
fn adapter_plan(
    staged: Option<PathBuf>,
    enclave: Option<&adapter::EnclaveValues>,
    govern_keys: impl FnOnce() -> Result<Vec<adapter::GovernKey>>,
    pending: &mut Vec<String>,
) -> Result<(Option<PathBuf>, Option<AdapterInputs>)> {
    let inputs = match (&staged, enclave) {
        (Some(_), Some(e)) => Some(AdapterInputs { node_id: e.node_id.clone(), govern_keys: govern_keys()? }),
        (Some(_), None) => {
            pending.push("the backend adapter's configuration: it needs the enrolled Enclave's node id".into());
            None
        }
        _ => None,
    };
    Ok((staged, inputs))
}

/// The services install writes and starts: the Enclave always, the gateway once it is registered for this
/// installation, and the backend adapter once root has written its configuration (`plan.adapter`). Its program is
/// in the release before then, but no service runs it without a configuration.
fn services(l: &Layout, inputs: &ServiceInputs, registered: bool, plan: &RootPlan) -> Vec<os::Agent> {
    let mut agents = vec![os::enclave_agent(l, inputs)];
    if registered {
        agents.push(os::gateway_agent(l));
    }
    if plan.adapter.is_some() {
        agents.push(os::backend_agent(l));
    }
    agents
}

/// What status, doctor and install say about desk limits on a developer's Mac.
pub fn no_desk_limits(vm: Option<(u64, u64)>) -> String {
    let size = match vm {
        Some((cpus, mib)) => format!("{cpus} CPUs, {mib} MiB"),
        None => "unknown while Docker Desktop is not answering".to_string(),
    };
    format!(
        "desks on this Mac have no CPU or memory limit of their own; Docker Desktop's VM size ({size}) bounds them; the \
         room check still holds jobs when the VM is short of memory"
    )
}

/// The per-desk CPU and memory ceiling for `profile`. The developer-native profile has none in this release: the
/// adapter and the runner cannot apply one on a Mac yet (no cgroup files to read limits back from), so a limit would
/// only make every desk refuse. Asking for one there is refused, saying so; a later release adds it.
pub fn desk_limits(
    profile: &str,
    cpu_millicores: Option<u64>,
    memory_mib: Option<u64>,
    info: &crate::runtime::docker::Info,
) -> Result<Option<Resources>> {
    if profile == crate::binding::DEVELOPER_PROFILE {
        if cpu_millicores.is_some() || memory_mib.is_some() {
            return Err(usage(format!(
                "{}. --desk-cpu-millicores and --desk-memory-mib are not taken on a developer's Mac; a later release \
                 gives a desk on a Mac its own CPU and memory limit",
                no_desk_limits(Some((info.cpus, info.memory_bytes >> 20)))
            )));
        }
        return Ok(None);
    }
    match (cpu_millicores, memory_mib) {
        (None, None) => Resources::half_of(info.cpus, info.memory_bytes).map(Some),
        (Some(c), Some(m)) => {
            let r = Resources { max_cpu_millicores: c, max_memory_mib: m };
            r.fits(info.cpus, info.memory_bytes)?;
            Ok(Some(r))
        }
        _ => Err(usage("give both --desk-cpu-millicores and --desk-memory-mib, or neither")),
    }
}

/// The identity profile: the one named, or on a Linux server its fixed place, `D/run/identity-profile.json`,
/// made on the first install with only this organization in it. It is the `ekka` service user's (0600): `ekka desk
/// setup`, run as that user, writes Govern's registration answer into it.
/// The identity profile install will read, when it is already there: the one named, or a server's own. Read only.
fn existing_identity_profile(args: &Args, user: &os::User) -> Result<Option<PathBuf>> {
    if !args.identity_profile.as_os_str().is_empty() {
        return Ok(Some(args.identity_profile.clone()));
    }
    if cfg!(target_os = "macos") {
        return Err(usage("install needs --identity-profile <file>"));
    }
    let path = Layout::system(user.uid, user.home.clone()).run_dir().join("identity-profile.json");
    Ok(std::fs::symlink_metadata(&path).is_ok().then_some(path))
}

fn identity_profile_path(args: &Args, user: &os::User) -> Result<PathBuf> {
    if !args.identity_profile.as_os_str().is_empty() {
        return Ok(args.identity_profile.clone());
    }
    if cfg!(target_os = "macos") {
        return Err(usage("install needs --identity-profile <file>"));
    }
    let l = Layout::system(user.uid, user.home.clone());
    let path = l.run_dir().join("identity-profile.json");
    if std::fs::symlink_metadata(&path).is_err() {
        let run = l.run_dir();
        // Only D here, root's: `run` itself is made by `ensure_dir` with its owner, which refuses a folder someone
        // else already owns (a `run` made here first would be root's, and refused).
        std::fs::create_dir_all(l.d()).map_err(|e| failed(format!("making {}: {e}", l.d().display())))?;
        let owner = Owner { uid: user.uid, gid: user.gid };
        let dir = crate::fsx::open_trusted_dir(&l.d(), &l.top, 0, Some(0o755))?;
        crate::fsx::ensure_dir(&dir, "run", 0o700, owner, &run.display().to_string())?;
        let body = serde_json::json!({"schema": identity::SCHEMA, "org": args.org});
        let mut bytes = serde_json::to_vec_pretty(&body).map_err(|e| failed(e.to_string()))?;
        bytes.push(b'\n');
        let rfd = crate::fsx::private_dir(&dir, "run", &run, user.uid)?
            .ok_or_else(|| failed(format!("{} is not there", run.display())))?;
        crate::fsx::create_at(&rfd, "identity-profile.json", &bytes, 0o600, owner)?;
        say(format!("made {} for organization {}", path.display(), args.org));
    }
    Ok(path)
}

/// On a Linux server: publishes the backend file a person on this server passes to `ekka desk backend set`, from
/// the one `ekka desk setup` wrote in the Enclave's home, as root's world-readable copy. Root publishes only a file
/// that names this installation's own gateway: its address, CA, TLS name and workspace, and the issuer and audience
/// of the registration install just verified. Anything else is refused, so the service user's file can never point
/// people at another gateway. Nothing is published before setup has written it. Returns the sha256 of the bytes it
/// published (for install's record) and, when the file changed, what it did.
#[cfg(target_os = "linux")]
fn publish_person_backend(
    l: &Layout,
    env: &str,
    gateway: Option<&crate::identity::Gateway>,
) -> Result<Option<(String, Option<String>)>> {
    let home = if env == "prod" { l.enclave_home() } else { l.enclave_home().join(env) };
    let src = home.join("openshell/backend.json");
    if std::fs::symlink_metadata(&src).is_err() {
        return Ok(None);
    }
    let Some(gateway) = gateway else {
        return Err(refused("this installation is not registered yet, so nothing is published"));
    };
    let bytes = crate::fsx::read_regular(crate::fsx::open_owned_path(&src, l.uid)?, "backend.json", 64 * 1024)?;
    let v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| refused(format!("{} is not JSON", src.display())))?;
    let ca = l.tls_dir().join("ca.crt").display().to_string();
    let endpoint = crate::registration::gateway_endpoint();
    let checks = [
        (v["sign_in"] == "ekka_pass", "it is not a desk-pass backend"),
        (v["url"] == endpoint.as_str(), "it names another gateway address"),
        (v["ca_pem_path"] == ca.as_str(), "it names another CA"),
        (v["tls_domain"] == crate::registration::GATEWAY_TLS_DOMAIN, "it names another TLS name"),
        (v["workspace"] == crate::registration::GATEWAY_WORKSPACE, "it names another workspace"),
        (v["oidc"]["issuer"] == gateway.issuer.as_str(), "it names another issuer"),
        (v["oidc"]["audience"] == gateway.audience.as_str(), "it names another gateway's audience"),
    ];
    if let Some((_, why)) = checks.iter().find(|(ok, _)| !ok) {
        return Err(refused(format!("{}: {why}; nothing was published. Run install again", src.display())));
    }
    let dest = l.person_backend();
    let dir = dest.parent().ok_or_else(|| failed("the backend file has no folder"))?;
    let dfd = crate::fsx::open_trusted_dir(dir, &l.top, 0, Some(0o755))?;
    let root = Owner { uid: 0, gid: 0 };
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("backend.json");
    let changed = crate::fsx::write_at(&dfd, name, &bytes, 0o644, root)? == crate::fsx::Wrote::Changed;
    Ok(Some((
        crate::util::sha256_hex(&bytes),
        changed.then(|| format!("wrote {} for people on this server", dest.display())),
    )))
}

/// The enrolled Enclave's node id, published for people on this server: a person's `ekka` reads it to ask Govern to
/// place a desk change on this server's own Enclave, with their own sign-in and no sudo. Only
/// the id, one line, root's, mode 0644, beside the people's backend file. Nothing is published before the Enclave is
/// enrolled, and an Enclave enrolled in another organization is refused. Returns the sha256 of the bytes and, when the
/// file changed, what it did.
#[cfg(target_os = "linux")]
fn publish_enclave_id(l: &Layout, env: &str, org: &str) -> Result<Option<(String, Option<String>)>> {
    publish_enclave_id_as(l, env, org, Owner { uid: 0, gid: 0 })
}

/// [`publish_enclave_id`] with the owner its folder and file must have: root on a server, the test's own user in a
/// test.
#[cfg(target_os = "linux")]
fn publish_enclave_id_as(l: &Layout, env: &str, org: &str, owner: Owner) -> Result<Option<(String, Option<String>)>> {
    // The Enclave's own record, read as root the way the people's backend file is: never through a link, only a
    // regular file owned by root or the service user in folders no one else can write. The service user can still
    // name another Enclave of this organization here; that gives it nothing it does not already have, since Govern
    // checks each person's role and the desks ceiling at the action and every key ticket is bound to one node.
    let path = adapter::enclave_env_path(l, env);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let bytes = crate::fsx::read_regular(crate::fsx::open_owned_path(&path, l.uid)?, "enclave.env", 64 * 1024)?;
    let text = String::from_utf8(bytes).map_err(|_| refused(format!("{} is not text", path.display())))?;
    let enclave = adapter::enclave_values(&text)?;
    if enclave.tenant_id != org {
        return Err(refused(format!(
            "the Enclave is enrolled in organization {}, not {org}; its id was not published",
            enclave.tenant_id
        )));
    }
    let bytes = enclave_id_bytes(&enclave.node_id);
    let dest = l.enclave_id_file();
    let dir = dest.parent().ok_or_else(|| failed("the Enclave id file has no folder"))?;
    let dfd = crate::fsx::open_trusted_dir(dir, &l.top, owner.uid, Some(0o755))?;
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("enclave-id");
    let changed = crate::fsx::write_at(&dfd, name, &bytes, 0o644, owner)? == crate::fsx::Wrote::Changed;
    Ok(Some((
        crate::util::sha256_hex(&bytes),
        changed.then(|| format!("wrote {} for people on this server", dest.display())),
    )))
}

/// The environment this server is installed for, published for people on it: one line, root's, mode 0644, beside
/// the Enclave id. A person's `ekka` reads it so plain commands reach this environment's Govern. Only an environment
/// this host knows a Govern for is written. Returns the sha256 of the bytes and, when the file changed, what it did.
#[cfg(target_os = "linux")]
fn publish_environment(l: &Layout, env: &str) -> Result<(String, Option<String>)> {
    publish_environment_as(l, env, Owner { uid: 0, gid: 0 })
}

/// [`publish_environment`] with the owner its folder and file must have: root on a server, the test's own user in a
/// test.
#[cfg(target_os = "linux")]
fn publish_environment_as(l: &Layout, env: &str, owner: Owner) -> Result<(String, Option<String>)> {
    if !crate::binding::is_env(env) {
        return Err(refused("the environment is not a plain environment name; it was not published"));
    }
    identity::govern_origin(env)?;
    let bytes = format!("{env}\n").into_bytes();
    let dest = l.environment_file();
    let dir = dest.parent().ok_or_else(|| failed("the environment file has no folder"))?;
    let dfd = crate::fsx::open_trusted_dir(dir, &l.top, owner.uid, Some(0o755))?;
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("environment");
    let changed = crate::fsx::write_at(&dfd, name, &bytes, 0o644, owner)? == crate::fsx::Wrote::Changed;
    Ok((
        crate::util::sha256_hex(&bytes),
        changed.then(|| format!("wrote {} for people on this server", dest.display())),
    ))
}

/// The Enclave id file's bytes: the id, already checked as a lowercase UUID, and a newline.
#[cfg(target_os = "linux")]
fn enclave_id_bytes(node_id: &str) -> Vec<u8> {
    format!("{node_id}\n").into_bytes()
}

/// Whose files a local build may be on a Linux server: root's or the administrator's who ran sudo (`SUDO_UID`). On a
/// Mac, the developer's own.
fn local_owner(user: &os::User) -> u32 {
    if cfg!(target_os = "linux") {
        std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok()).unwrap_or(0)
    } else {
        user.uid
    }
}

/// The root step. On a Mac: once, through sudo, for the files root owns. On a Linux server install already runs as
/// root, so the same step runs here, with the same plan and the same checks.
#[cfg(target_os = "linux")]
fn root_step(plan: &RootPlan, l: &Layout, owners: Owners, pins: &Pins, roots: &[u8]) -> Result<Vec<String>> {
    let mut ctx = Ctx::apply();
    let result = apply::root_apply(plan, l, owners, pins, roots, &mut ctx);
    result.map(|_| ctx.changes)
}

#[cfg(target_os = "macos")]
fn root_step(plan: &RootPlan, _l: &Layout, _owners: Owners, _pins: &Pins, _roots: &[u8]) -> Result<Vec<String>> {
    let plan_json = serde_json::to_vec(plan).map_err(|e| failed(e.to_string()))?;
    let done = os::run_elevated(&plan_json)?;
    let done: serde_json::Value =
        serde_json::from_slice(&done).map_err(|_| failed("the root step did not report what it did"))?;
    Ok(done["changes"].as_array().into_iter().flatten().filter_map(|c| c.as_str()).map(str::to_string).collect())
}

pub fn run(args: &Args) -> Result<Outcome> {
    run_with_docker_authority(args, || crate::docker_install::require_admin(None, &args.org))
}

/// The machine pass after the installer has checked the administrator and
/// selected the tenant. Only a missing Engine needs that authority to write.
pub fn run_with_docker_authority(args: &Args, authorize: impl FnOnce() -> Result<()>) -> Result<Outcome> {
    #[cfg(target_os = "macos")]
    let _ = authorize;
    let mut out = Outcome::default();
    // A local build is for dev only: refused for any other environment before anything else is read or changed.
    let local = match &args.local_build {
        Some(dir) => Some(LocalBuild::load(dir, &args.env)?),
        None => None,
    };
    // Before anything else: the program that will ask for the password is the root-owned copy, and nothing the
    // developer's processes can change.
    let exe = std::env::current_exe().map_err(|e| failed(format!("finding this program: {e}")))?;
    os::trusted_self(&exe, Path::new(os::HOST_BINARY), Path::new("/"), 0)?;
    // A Linux server's two service users: checked first (an account someone else made by the same name is refused),
    // made only after every read-only refusal below, so a refusal changes nothing at all. A Mac runs everything as the
    // developer: nothing to check or make.
    let users = os::plan_service_users()?;
    // Who runs the services: on a server the `ekka` service user, which a first install has not made yet. Until it is
    // made, only paths are read, and a server's paths never depend on it.
    let known = os::existing_developer()?;
    let pre = known.clone().unwrap_or_else(os::future_developer);
    let or = |given: &str, default: &str| if given.is_empty() { default.to_string() } else { given.to_string() };
    let mut want = Want {
        org: args.org.clone(),
        uid: pre.uid,
        env: args.env.clone(),
        profile: or(&args.profile, os::PROFILE),
        runtime: or(&args.runtime, os::RUNTIME),
    };
    want.check()?;
    // An identity profile already there (the one named, or a server's own) must be for this organization. A first
    // install on a server has none yet: its default (this organization, no registration) is written with the users.
    let pre_profile = match existing_identity_profile(args, &pre)? {
        Some(path) => {
            let profile = Profile::load(&path)?;
            if profile.org != want.org {
                return Err(refused(format!(
                    "the identity profile is for organization {}, not --org {}; nothing was changed",
                    profile.org, want.org
                )));
            }
            Some(profile)
        }
        None => None,
    };
    let l = Layout::system(pre.uid, pre.home.clone());
    // The organization's own provider profiles: one that is not right stops install here, by name, before anything
    // is changed. Root's step and the gateway's setup read them again, the same way.
    let org = crate::profiles::read_org(&l.top, &l.org_profiles(), 0)?;
    crate::records::ceiling(&org, None)?;
    for p in &org {
        say(format!(
            "the organization's {} profile, from {}/{}.yaml (sha256 {})",
            p.name,
            crate::profiles::ORG_DIR,
            p.name,
            p.sha256
        ));
    }

    println!("== the installation's binding");
    if let Some(b) = Binding::read(&l.binding())? {
        if known.is_none() {
            return Err(refused(format!(
                "{} names an installation, but its service user is gone: this {} is half removed. Run sudo \
                 ekka-desk-host uninstall --purge, then install; nothing was changed",
                l.binding().display(),
                os::MACHINE
            )));
        }
        b.check_same(&want)?;
        say(format!("bound to organization {} (installation {}): the same, continuing", b.org, b.installation_id));
    }
    let origin = identity::govern_origin(&want.env)?;
    let enclave = adapter::read_enclave_values(&adapter::enclave_env_path(&l, &want.env))?;
    if let Some(e) = &enclave {
        if e.tenant_id != want.org {
            return Err(refused(format!(
                "the Enclave in {} is enrolled in organization {}, not {}; nothing was changed",
                l.enclave_home().display(),
                e.tenant_id,
                want.org
            )));
        }
        if e.govern_url.trim_end_matches('/') != origin {
            return Err(refused(format!(
                "the Enclave in {} is enrolled with another Govern than {}'s ({origin}); nothing was changed",
                l.enclave_home().display(),
                want.env
            )));
        }
    }
    for line in local.iter().flat_map(LocalBuild::lines) {
        println!("   {line}");
    }
    // On a Linux server the ekka is the release this host pins, or a dev local build: never a program named here.
    if cfg!(target_os = "linux") && args.ekka.is_some() {
        return Err(refused(
            "on a Linux server install places the ekka release this host pins (or a dev local build); --ekka names \
             the ekka of a Mac. Nothing was changed",
        ));
    }
    // EKKA's pinned release, as install fetched and checked it: kept in memory and handed to root's step.
    let mut ekka_bytes: Option<Vec<u8>> = None;
    let ekka = match local.as_ref().and_then(|lb| lb.ekka.as_ref()) {
        Some(p) => {
            if args.ekka.as_deref().is_some_and(|e| e != Path::new(&p.path)) {
                return Err(refused("--ekka and the local build name different ekka programs; nothing was changed"));
            }
            let v = crate::ekka::verify_local(Path::new(&p.path), &p.sha256)?;
            say(format!("the Enclave runs {}: ekka {}, {}", v.path.display(), v.version, local_build::LOUD));
            v
        }
        // A Linux server: root never runs a program to learn its version. It installs the ekka release this host
        // pins, fetched and checked before anything runs it, staged where root reads and hashes it again (`apply`).
        None if cfg!(target_os = "linux") => {
            let pin = Pins::embedded()?.ekka.ok_or_else(|| {
                refused("this ekka-desk-host release pins no ekka for this server; nothing was changed")
            })?;
            let (version, bytes) = crate::ekka::fetch_pinned(
                &pin,
                &crate::ekka::PublicRelease,
                &crate::sigstore::Trust::embedded()?,
                &crate::sigstore::PublicRekor,
            )?;
            say(format!(
                "ekka {version}: EKKA's signed release, its archive matching this host's pin and EKKA's signature, \
                 checked before anything ran it"
            ));
            let sha256 = crate::util::sha256_hex(&bytes);
            ekka_bytes = Some(bytes);
            crate::ekka::Verified { path: l.current_bin("ekka"), version, sha256 }
        }
        None => {
            let v = crate::ekka::verify(
                &crate::ekka::find(args.ekka.as_deref())?,
                &crate::ekka::PublicRelease,
                &crate::sigstore::Trust::embedded()?,
                &crate::sigstore::PublicRekor,
            )?;
            say(format!(
                "the Enclave runs {}: EKKA's signed ekka {} release, byte for byte",
                v.path.display(),
                v.version
            ));
            v
        }
    };
    let ekka_sha256 = ekka.sha256.clone();
    let ekka = ekka.path;
    say(format!("the gateway trusts sign-in from {} only", identity::issuer(&want.env, &want.org)?));

    println!("== Docker");
    let docker = Docker::new(&l.docker_socket());
    #[cfg(target_os = "linux")]
    let info = crate::docker_install::ensure(&docker, &l.docker_socket(), args.no_docker_install, authorize)?;
    #[cfg(target_os = "macos")]
    let info = {
        docker.ping()?;
        let info = docker.info()?;
        let arch = crate::runtime::docker::ENGINE_ARCH;
        if info.os_type != "linux" || info.arch != arch {
            return Err(refused(format!("Docker is {}/{}; desks here need linux/{arch}", info.os_type, info.arch)));
        }
        info
    };
    say(format!(
        "{} {}, {} CPUs, {} MiB",
        info.operating_system,
        info.server_version,
        info.cpus,
        info.memory_bytes >> 20
    ));
    // A developer's Mac sets no CPU or memory limit for a desk in this release; a server sets one (`desk_limits`).
    let resources = desk_limits(&want.profile, args.cpu_millicores, args.memory_mib, &info)?;
    match &resources {
        None => say(no_desk_limits(Some((info.cpus, info.memory_bytes >> 20)))),
        Some(r) => {
            say(format!("each desk may use at most {} millicores and {} MiB", r.max_cpu_millicores, r.max_memory_mib))
        }
    }

    println!("== verified downloads");
    let pins = Pins::embedded()?.with_local(local.as_ref());
    // Downloads are staged by the release's own pins: a local adapter rebuild never downloads the gateway again.
    let staging = l.staging(&Pins::embedded()?.release_id());
    let gateway_staged = release::stage(&pins.gateway, &staging)?;
    say(format!("NVIDIA OpenShell gateway {}: archive and program match their pins", pins.openshell_version));
    let adapter_staged = match &pins.adapter {
        // A local adapter is checked here, read as root will read it, before anything changes; root hashes it again.
        Some(pin) if pins.adapter_local => {
            let path = PathBuf::from(&local.as_ref().and_then(|lb| lb.ekka_backend.as_ref()).expect("local").path);
            let fd = crate::fsx::open_owned_path(&path, local_owner(&pre))?;
            release::verify_binary(pin, &crate::fsx::read_regular(fd, &pin.binary, 256 * 1024 * 1024)?)
                .map_err(|e| refused(format!("the local adapter {}: {}", path.display(), e.reason)))?;
            say(format!("the backend adapter {}: {}", path.display(), local_build::LOUD));
            Some(path)
        }
        Some(pin) => {
            let p = release::stage(pin, &staging)?;
            say("EKKA backend adapter: archive and program match their pins");
            Some(p)
        }
        None => {
            out.pending.push(no_adapter_pinned_line());
            None
        }
    };

    println!("== images, by digest");
    docker.verify_image(&pins.supervisor)?;
    docker.verify_image(&pins.sandbox)?;
    say("the supervisor and sandbox runtime hold their pinned programs");
    // The id Docker reported for the pulled, pinned desk image: what root records, since the runner sends exactly it.
    let desk_image_id = match (local.as_ref().and_then(|lb| lb.desk_image.as_ref()), &pins.desk_image) {
        (Some(want), _) => {
            let img = docker
                .image(local_build::LOCAL_IMAGE)?
                .ok_or_else(|| refused(format!("Docker has no {}; build it first", local_build::LOCAL_IMAGE)))?;
            if img["Id"].as_str() != Some(want.image_id.as_str()) {
                return Err(refused(format!(
                    "{} is not the local build's desk image {}; nothing was changed",
                    local_build::LOCAL_IMAGE,
                    want.image_id
                )));
            }
            say(format!("the desk image {} ({}): {}", local_build::LOCAL_IMAGE, want.image_id, local_build::LOUD));
            None
        }
        (None, Some(pin)) => {
            docker.pull(&pin.image)?;
            let img = docker.image(&pin.image)?.ok_or_else(|| failed(format!("Docker does not have {}", pin.image)))?;
            // Its id (the index digest or the pinned config digest), its RepoDigests and its platform.
            let id = pin.check_pulled(&img)?;
            say(pinned_image_line(&pin.image, &id));
            Some(id)
        }
        (None, None) => {
            out.pending.push(no_pinned_image_line());
            None
        }
    };

    let (adapter_staged, adapter_inputs) =
        adapter_plan(adapter_staged, enclave.as_ref(), || adapter::fetch_govern_keys(origin), &mut out.pending)?;
    // A registration that is not well-formed is no registration: the gateway is stopped and its trust removed.
    let registration = match pre_profile.as_ref().and_then(|p| p.registration.as_ref()).map(Registration::from_answer) {
        Some(Ok(r)) => Some(r),
        Some(Err(e)) => {
            out.pending.push(format!("the gateway: {}; it is stopped and its configuration removed", e.reason));
            None
        }
        None => None,
    };

    // Every read-only refusal has passed (the profile, binding, Enclave, ekka, Docker, the desk limits, the downloads
    // and the images): from here on, install changes what root owns, first the service users.
    out.changes.extend(os::apply_service_users(users)?);
    let user = os::developer()?;
    want.uid = user.uid;
    // A first install's default identity profile (this organization, no registration), now that its owner exists.
    // One already there was checked against --org above, before anything changed, and is not read again.
    identity_profile_path(args, &user)?;
    let l = Layout::system(user.uid, user.home.clone());
    #[cfg(target_os = "linux")]
    hold_install_lock(&l)?;

    println!("== what root owns");
    let dev = Owner { uid: user.uid, gid: user.gid };
    #[cfg(target_os = "linux")]
    let gateway = os::gateway_user().map(|g| Owner { uid: g.uid, gid: g.gid })?;
    #[cfg(target_os = "macos")]
    let gateway = dev;
    let owners = Owners { root: Owner { uid: 0, gid: 0 }, dev, gateway };
    // Who writes the start records (`read_digest_record`): root on a server, the developer on a Mac.
    let record_owner = if cfg!(target_os = "linux") { owners.root.uid } else { owners.dev.uid };
    // A Linux server's `ekka` is installed with the release, for every person and the Enclave alike.
    let ekka_program = cfg!(target_os = "linux").then(|| apply::EkkaProgram {
        path: ekka.clone(),
        sha256: ekka_sha256.clone(),
        owner_uid: if ekka_bytes.is_some() { 0 } else { local_owner(&user) },
        bytes: ekka_bytes.clone(),
    });
    let plan = RootPlan {
        schema: PLAN_SCHEMA.into(),
        want: want.clone(),
        gateway_staged,
        adapter_staged,
        resources,
        registration: registration.clone(),
        adapter: adapter_inputs,
        rotate_ca: args.rotate_ca,
        raise_ceiling: args.raise_ceiling,
        rotate_adapter_key: args.rotate_adapter_key,
        local_build: local.clone(),
        desk_image_id,
        ekka: ekka_program,
        local_owner: Some(local_owner(&user)).filter(|_| cfg!(target_os = "linux")),
    };
    let roots = std::fs::read(crate::net::system_roots_path())
        .map_err(|e| failed(format!("reading the system's public roots: {e}")))?;
    let release_before = std::fs::read_link(l.opt().join("current")).ok();
    let mut check = Ctx::check();
    apply::root_apply(&plan, &l, owners, &pins, &roots, &mut check)?;
    // What the adapter last started on, read now and removed once the dry run has passed, before anything it reads can
    // change. Only a new process writes it again (below), so an install stopped in between, or a reboot that starts
    // the adapter on files this install changed, leaves no record, and the next install restarts the adapter.
    let adapter_record = l.adapter_started_record();
    let adapter_started_on = read_digest_record(&adapter_record, record_owner);
    match std::fs::remove_file(&adapter_record) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed(format!("removing {} before anything changes: {e}", adapter_record.display())))
        }
        _ => {}
    }
    if check.changes.is_empty() {
        say("nothing root owns needs to change");
    } else {
        for c in &check.changes {
            say(format!("to do as root: {c}"));
        }
        out.changes.extend(root_step(&plan, &l, owners, &pins, &roots)?);
    }
    // A new release (a new gateway, adapter or ekka) is started on: every service restarts onto it below.
    let release_changed = std::fs::read_link(l.opt().join("current")).ok() != release_before;
    let binding = Binding::read(&l.binding())?.ok_or_else(|| failed("the root step left no binding"))?;
    // The same check root made: only this installation's registration makes a gateway.
    let registered = match registration.as_ref().map(|r| r.verify(&binding)) {
        Some(Ok(_)) => true,
        Some(Err(e)) => {
            out.pending.push(format!("the gateway: {}; it is stopped and its configuration removed", e.reason));
            false
        }
        None => {
            out.pending.push(
                "the gateway: not registered yet. Register it (ekka desk setup), which puts Govern's answer in the \
                 identity profile, then run install again"
                    .into(),
            );
            false
        }
    };

    println!("== the adapter's signing key");
    let registered_kid = registration.as_ref().filter(|_| registered).and_then(|r| r.adapter_kid.as_deref());
    let key = adapter_key::ensure(&l, owners, args.rotate_adapter_key, registered_kid)?;
    out.changes.extend(key.changed.clone());
    out.pending.extend(key.problem.clone());
    if let Some(kid) = key.state.kid() {
        say(format!(
            "kid {kid}: its public half is in status --json (adapter_public_jwk), for registering the gateway"
        ));
    }
    if plan.adapter.is_some() && key.problem.is_none() {
        if let Err(why) = adapter::signin(&l, &binding, registration.as_ref(), key.state.kid(), &pins) {
            out.pending.push(format!("the adapter's desk-pass sign-in is not written: {why}"));
        }
    }
    // The adapter reads its configuration once, when it starts.
    let adapter_config_changed = out.changes.iter().any(|c| c.contains(&l.adapter_config().display().to_string()));

    println!("== the services");
    let public = std::fs::read_to_string(l.jwt_dir().join(os::JWT_PUBLIC))
        .map_err(|e| failed(format!("reading the gateway's public token key: {e}")))?;
    let key_b64 = tls::public_b64_of_pem(&public)?;
    std::fs::create_dir_all(l.logs()).map_err(|e| failed(format!("making {}: {e}", l.logs().display())))?;
    std::fs::set_permissions(l.logs(), std::fs::Permissions::from_mode(0o700)).ok();
    // The Enclave runs the installed `ekka` on a Linux server, the developer's verified one on a Mac.
    let enclave_ekka = if cfg!(target_os = "linux") { l.current_bin("ekka") } else { ekka.clone() };
    let inputs = ServiceInputs {
        ekka: &enclave_ekka,
        env: &want.env,
        gateway_key_b64: &key_b64,
        installation_id: &binding.installation_id,
    };
    // A restart (or stop) the root step asked for, now or in an earlier install that did not finish it.
    let marker = l.run_dir().join(crate::registration::RESTART_PENDING);
    let mut pending: Option<RestartPending> = read_pending(&marker, user.uid)?;
    if !registered {
        // Not registered, or not this installation's: never leave a gateway running on an old configuration.
        let launchd = GatewayLaunchd { uid: user.uid, plist: l.plist(LABEL_GATEWAY) };
        let stop = RestartPending::new(true, String::new());
        let state = os::service_state(user.uid, LABEL_GATEWAY);
        if gateway_action(false, &state, false, false) == GatewayAction::Unload || pending.is_some() {
            if finish(&launchd, &stop, Duration::from_secs(30))? {
                out.changes.push("stopped the gateway: it has no registration for this installation".into());
                if let Some(p) = pending.take() {
                    if !clear_pending(&marker, &p, user.uid)? {
                        pending = read_pending(&marker, user.uid)?;
                    }
                }
            } else {
                out.pending.push(
                    "the gateway: the service manager did not confirm it stopped; install finishes it next time".into(),
                );
            }
        }
        if std::fs::symlink_metadata(l.plist(LABEL_GATEWAY)).is_ok() {
            std::fs::remove_file(l.plist(LABEL_GATEWAY))
                .map_err(|e| failed(format!("removing {}: {e}", l.plist(LABEL_GATEWAY).display())))?;
            out.changes.push(format!("removed {}", l.plist(LABEL_GATEWAY).display()));
        }
    }
    let agents = services(&l, &inputs, registered, &plan);
    let mut changed = BTreeMap::new();
    for a in &agents {
        let c = os::write_plist(&l.plist(a.label), &os::render_plist(a))?;
        if c {
            out.changes.push(format!("wrote {}", l.plist(a.label).display()));
        }
        changed.insert(a.label, c || release_changed);
    }
    // Desk jobs run when the Enclave's executor is set up for this installation's gateway. `ekka desk setup
    // --this-mac` writes that into enclave.env; read it back rather than assume either way.
    let executor = match &enclave {
        Some(_) => adapter::read_executor_settings(&adapter::enclave_env_path(&l, &want.env))?,
        None => None,
    };
    let executor_gateway = executor.as_ref().and_then(|e| e.gateway.as_deref());
    let registered_gateway = registration.as_ref().filter(|_| registered).map(|r| r.gateway_id.as_str());
    out.pending.extend(desk_jobs_waiting(enclave.is_some(), executor_gateway, registered_gateway));
    if enclave.is_none() {
        out.pending.push(format!(
            "the Enclave: not enrolled in {} yet. Enroll it (ekka desk setup), then run install again",
            l.enclave_home().display()
        ));
    } else {
        // The Enclave reads enclave.env only when it starts: a running one whose executor settings changed since
        // (setup wrote a new gateway, say) is restarted, or it would keep working with the old ones.
        let record = l.enclave_executor_record();
        let started_with = read_digest_record(&record, record_owner);
        let now = executor.as_ref().map(|e| e.digest.as_str());
        let state = os::service_state(user.uid, LABEL_ENCLAVE);
        match enclave_action(&state, changed[LABEL_ENCLAVE], started_with.as_deref(), now) {
            EnclaveAction::Start => {
                os::bootstrap(user.uid, LABEL_ENCLAVE, &l.plist(LABEL_ENCLAVE), changed[LABEL_ENCLAVE])?
            }
            EnclaveAction::Restart => {
                os::kickstart(user.uid, LABEL_ENCLAVE)?;
                out.changes.push("restarted the Enclave: its executor settings in enclave.env changed".into());
            }
            EnclaveAction::Keep => {}
        }
        let answers = wait_for_interceptor(&l.interceptor_socket(), Duration::from_secs(60));
        // Recorded only once the Enclave answers: one that did not start is restarted by the next install.
        if let Some(now) = now.filter(|n| answers && started_with.as_deref() != Some(*n)) {
            if let Err(e) = write_digest_record(&record, now, 0o600) {
                out.pending.push(format!(
                    "the Enclave's executor record: writing {}: {e}; the next install restarts the Enclave again",
                    record.display()
                ));
            }
        }
        if !answers {
            out.pending.push(format!(
                "the gateway waits for the Enclave's interceptor, which did not answer; see {}",
                l.logs().join("enclave.log").display()
            ));
        } else if registered {
            say("the Enclave's interceptor answers");
            let state = os::service_state(user.uid, LABEL_GATEWAY);
            match gateway_action(true, &state, changed[LABEL_GATEWAY], pending.is_some()) {
                GatewayAction::Start => {
                    // Starting leaves a running process as it is. One running on the old trust (on a server, running
                    // though not enabled at boot) is restarted, and the marker clears only for a new process.
                    let restart = start_restarts(changed[LABEL_GATEWAY], pending.is_some());
                    os::bootstrap(user.uid, LABEL_GATEWAY, &l.plist(LABEL_GATEWAY), restart)?;
                    if pending.is_some()
                        && wait_for("the gateway", Duration::from_secs(30), |_| {
                            restarted(&state, &os::service_state(user.uid, LABEL_GATEWAY))
                        })
                    {
                        let p = pending.take().expect("checked just above");
                        if !clear_pending(&marker, &p, user.uid)? {
                            pending = read_pending(&marker, user.uid)?;
                        }
                    }
                }
                GatewayAction::Reload => {
                    let launchd = GatewayLaunchd { uid: user.uid, plist: l.plist(LABEL_GATEWAY) };
                    let restart = pending.clone().expect("a reload is for a pending restart");
                    if finish(&launchd, &restart, Duration::from_secs(30))? {
                        out.changes.push("restarted the gateway on its new trust configuration".into());
                        pending = if clear_pending(&marker, &restart, user.uid)? {
                            None
                        } else {
                            read_pending(&marker, user.uid)?
                        };
                    }
                }
                GatewayAction::Unload | GatewayAction::Keep => {}
            }
            if pending.is_some() {
                out.pending.push(
                    "the gateway: the service manager did not confirm its restart; install finishes it next time"
                        .into(),
                );
            }
            let ca = std::fs::read(l.tls_dir().join(os::CA_CERT)).unwrap_or_default();
            let addr = std::net::SocketAddr::from((tls::GATEWAY_IP, os::GATEWAY_PORT));
            if wait_for("the gateway", Duration::from_secs(60), |_| tls::probe(addr, tls::GATEWAY_DNS, &ca).is_ok()) {
                say("the gateway answers with verified TLS on 127.0.0.1");
                if plan.adapter.is_some() {
                    // The adapter reads its service file, configuration, release, CA, trust bundle and signing key
                    // only when it starts. One running on others is restarted, whether they changed now or in an
                    // install that stopped before it restarted the adapter. The record of what it started on was
                    // removed before anything changed, and is written again once a new process runs, or as it was
                    // when nothing it reads changed.
                    let record = &adapter_record;
                    let now = adapter::started_digest(&l, key.state.kid());
                    let before = os::service_state(user.uid, LABEL_BACKEND);
                    let again = adapter_again(
                        changed[LABEL_BACKEND] || adapter_config_changed,
                        adapter_started_on.as_deref(),
                        now.as_deref(),
                    );
                    os::bootstrap(user.uid, LABEL_BACKEND, &l.plist(LABEL_BACKEND), again)?;
                    let started = !again
                        || wait_for("the backend adapter's new process", Duration::from_secs(30), |_| {
                            restarted(&before, &os::service_state(user.uid, LABEL_BACKEND))
                        });
                    match (started, now) {
                        (false, _) => out.pending.push(
                            "the backend adapter: the service manager did not confirm its restart; the next install \
                             restarts it"
                                .into(),
                        ),
                        (true, None) => out.pending.push(format!(
                            "the backend adapter: cannot read its service file, configuration, release, CA or trust \
                             bundle to record what it started on ({}); the next install restarts it",
                            record.display()
                        )),
                        // Readable by the Enclave's user, whose status compares it (`adapter_current`): a digest only.
                        (true, Some(now)) => {
                            if let Err(e) = write_digest_record(record, &now, 0o644) {
                                out.pending.push(format!(
                                    "the adapter's start record: writing {}: {e}; the next install restarts the \
                                     adapter again",
                                    record.display()
                                ));
                            }
                        }
                    }
                    if !wait_for("the backend adapter", Duration::from_secs(60), |remaining| {
                        crate::status::socket_answers(&l.adapter_socket(), remaining).is_ok()
                    }) {
                        out.pending.push(format!(
                            "the backend adapter did not answer on {}; see {}",
                            l.adapter_socket().display(),
                            l.logs().join("backend.log").display()
                        ));
                    }
                }
            } else {
                out.pending.push(format!("the gateway did not answer; see {}", l.logs().join("gateway.log").display()));
            }
        }
    }

    if cfg!(target_os = "macos") {
        println!("== the memory meter");
        out.changes.extend(meter::replace(&docker, &pins.meter_image)?);
        say(format!("a fresh {} runs on your Docker Desktop", meter::NAME));
    }

    // What install wrote in the shared /etc folders, by the sha256 of the bytes it wrote: the adapter's copy of the
    // baseline (the root step above wrote it, or found it already exactly so), and the backend file for people when
    // it was published now. Purge removes such a file only while it still holds those bytes.
    #[cfg(target_os = "linux")]
    {
        let baseline = l.top.join(os::ADAPTER_BASELINE_DIR).join(crate::records::BASELINE);
        let mut written = vec![(baseline, crate::util::sha256_hex(&crate::records::baseline_bytes()?))];
        let gateway = registration.as_ref().and_then(|r| r.verify(&binding).ok());
        match publish_person_backend(&l, &want.env, gateway.as_ref()) {
            Ok(Some((sha, change))) => {
                written.push((l.person_backend(), sha));
                out.changes.extend(change);
            }
            Ok(None) => {}
            Err(e) => out.pending.push(format!("the desk backend file for people on this server: {}", e.reason)),
        }
        match publish_enclave_id(&l, &want.env, &want.org) {
            Ok(Some((sha, change))) => {
                written.push((l.enclave_id_file(), sha));
                out.changes.extend(change);
            }
            Ok(None) => {}
            Err(e) => out.pending.push(format!("this server's Enclave id for people on it: {}", e.reason)),
        }
        match publish_environment(&l, &binding.env) {
            Ok((sha, change)) => {
                written.push((l.environment_file(), sha));
                out.changes.extend(change);
            }
            Err(e) => out.pending.push(format!("this server's environment for people on it: {}", e.reason)),
        }
        os::record_installed_files(&written)?;
    }

    println!("== the gateway's one-time setup");
    match crate::gateway_setup::check(&l, owners).map(|r| r.people) {
        Ok(people) => say(format!(
            "done: the gateway read back the desks workspace, its members (the Enclave, the adapter and {} {}) and \
             every profile",
            people.len(),
            if people.len() == 1 { "person" } else { "people" }
        )),
        Err(why) => out.pending.push(format!(
            "the gateway's one-time setup: {why}. ekka desk setup opens a one-time authorization at Govern and passes \
             it to ekka-desk-host gateway-setup on stdin"
        )),
    }
    Ok(out)
}

/// What keeps desk jobs off, if anything: the Enclave's executor runs jobs only with its EKKA desk pass for this
/// installation's registered gateway, which `ekka desk setup --this-mac` writes into enclave.env. Nothing is said
/// while the Enclave is not enrolled or the gateway not registered: their own waiting lines say what to do first.
fn desk_jobs_waiting(
    enrolled: bool,
    executor_gateway: Option<&str>,
    registered_gateway: Option<&str>,
) -> Option<String> {
    let registered = registered_gateway.filter(|_| enrolled)?;
    match executor_gateway {
        Some(g) if g == registered => None,
        Some(g) => Some(format!(
            "desk jobs: the Enclave's executor names gateway {g}, but this installation is registered as {registered}. \
             Run {}, then restart the Enclave",
            os::SETUP_COMMAND
        )),
        None => Some(format!(
            "desk jobs: the Enclave's executor is not set up yet. {} writes it into the Enclave's enclave.env",
            os::SETUP_COMMAND
        )),
    }
}

/// What install does with the Enclave's LaunchAgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnclaveAction {
    /// Not loaded, or its LaunchAgent changed: bootstrap it, and it reads enclave.env fresh.
    Start,
    /// Loaded with the same LaunchAgent, but its executor settings changed since it started: restart it.
    Restart,
    /// Running as it should.
    Keep,
}

/// `started_with` is the digest recorded when the Enclave last started, `now` the one in enclave.env. An Enclave
/// started by an install that kept no record is restarted once: what it read then is unknown.
/// `state` is the Enclave's service as the service manager reports it: only one install may keep as it is
/// (`ServiceState::kept`) is kept or restarted, and any other is started.
fn enclave_action(
    state: &os::ServiceState,
    plist_changed: bool,
    started_with: Option<&str>,
    now: Option<&str>,
) -> EnclaveAction {
    if !state.kept() || plist_changed {
        return EnclaveAction::Start;
    }
    match now {
        Some(n) if started_with != Some(n) => EnclaveAction::Restart,
        _ => EnclaveAction::Keep,
    }
}

/// The whole-install lock of a server, once taken: kept until this program exits.
#[cfg(target_os = "linux")]
static INSTALL_LOCK: std::sync::OnceLock<std::os::fd::OwnedFd> = std::sync::OnceLock::new();

/// One install at a time on a server. The first pass takes the lock once its read-only checks pass, so a refused
/// command line changes nothing, and keeps it until the program exits: through setup and the later passes of the
/// same install (`install_server`). The root step holds its own lock only while it runs; this one keeps two installs
/// from each recording the other's adapter files as the ones it started on, or one taking over the other's setup.
#[cfg(target_os = "linux")]
fn hold_install_lock(l: &Layout) -> Result<()> {
    if INSTALL_LOCK.get().is_none() {
        let _ = INSTALL_LOCK.set(install_run_lock(l, 0)?);
    }
    Ok(())
}

/// `D/.install-run.lock`, root's: a second install is refused at once rather than queued behind the first.
#[cfg(target_os = "linux")]
fn install_run_lock(l: &Layout, root: u32) -> Result<std::os::fd::OwnedFd> {
    use rustix::fs::{flock, openat, FlockOperation, Mode, OFlags};
    let dir = crate::fsx::open_trusted_dir(&l.d(), &l.top, root, Some(0o755))?;
    let fd = openat(
        &dir,
        ".install-run.lock",
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| crate::error::errno("taking the install lock", e))?;
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(fd),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(refused(
            "another ekka-desk-host install is running on this server; wait for it to finish, then run install again",
        )),
        Err(e) => Err(crate::error::errno("taking the install lock", e)),
    }
}

/// Whether starting a service restarts it: its unit file changed, or a restart is pending. Starting leaves a running
/// process as it is, and it keeps what it read when it started (on a server, one running though not enabled at boot
/// is started, `ServiceState::kept`). A pending restart restarts whatever the service manager said before: a query
/// that failed reads as "not running", and must not turn the restart into a start.
fn start_restarts(unit_changed: bool, restart_pending: bool) -> bool {
    unit_changed || restart_pending
}

/// Whether the adapter is (re)started: its unit or configuration changed in this install, or what it last started on
/// (`started_on`, recorded once a new adapter answered) is not what is there now (`adapter::started_digest`). The
/// second covers an install that wrote the new files and stopped before it restarted the adapter. With no record it
/// is restarted once: what it read is unknown.
fn adapter_again(changed: bool, started_on: Option<&str>, now: Option<&str>) -> bool {
    changed || started_on.is_none() || started_on != now
}

/// The digest a service was last started on (the Enclave's executor settings, the adapter's files), or `None`
/// when there is none or it is not a digest.
pub(crate) fn read_digest_record(path: &Path, owner: u32) -> Option<String> {
    use rustix::fs::{fstat, open, FileType, Mode, OFlags};
    use std::io::Read;
    // Never through a link, never a FIFO or device (opened without blocking), only `owner`'s regular file, and a
    // digest's size at most.
    let fd = open(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != owner || st.st_size > 128 {
        return None;
    }
    let mut text = String::new();
    std::fs::File::from(fd).take(128).read_to_string(&mut text).ok()?;
    let d = text.trim();
    crate::util::is_sha256_hex(d).then(|| d.to_string())
}

/// Writes the record whole: a new file beside it, with `mode`, renamed over it, so a link in its place is replaced rather
/// than followed.
pub(crate) fn write_digest_record(path: &Path, digest: &str, mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("sha256.new");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    // The mode exactly, whatever the umask: the Enclave's user reads the adapter's record.
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.write_all(format!("{digest}\n").as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Install publishes the enrolled Enclave's id for people, readable by anyone, refreshed on
    // a new enrollment, and never for an Enclave of another organization.
    /// A server installed for dev says so to every person on it: `/etc/ekka-desk-host/environment` holds `dev`, one
    /// line, readable by all, written only by its owner, the same on a rerun and following a reinstall for another
    /// environment. A name this host knows no Govern for is never written.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_environment_is_published_for_people_on_this_server() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let me = crate::apply::tests::me();
        let l = Layout { top: t.path().to_path_buf(), uid: me.uid, home: t.path().join("home") };
        std::fs::create_dir_all(l.environment_file().parent().unwrap()).unwrap();
        let (sha, change) = publish_environment_as(&l, "dev", me).unwrap();
        assert!(change.is_some(), "the first publish says what it wrote");
        assert_eq!(std::fs::read(l.environment_file()).unwrap(), b"dev\n");
        assert_eq!(sha, crate::util::sha256_hex(b"dev\n"));
        assert_eq!(l.environment_file(), t.path().join("etc/ekka-desk-host/environment"));
        let meta = std::fs::symlink_metadata(l.environment_file()).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o644, "any user on the server reads it, only its owner writes it");
        assert!(meta.file_type().is_file());
        assert!(publish_environment_as(&l, "dev", me).unwrap().1.is_none(), "a rerun changes nothing");
        assert!(publish_environment_as(&l, "prod", me).unwrap().1.is_some());
        assert_eq!(std::fs::read(l.environment_file()).unwrap(), b"prod\n");
        for bad in ["Dev", "dev\nprod", "nowhere"] {
            assert!(publish_environment_as(&l, bad, me).is_err(), "{bad:?}");
        }
        assert_eq!(std::fs::read(l.environment_file()).unwrap(), b"prod\n", "a refusal leaves the file as it was");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_enclave_id_is_published_for_people_and_follows_a_new_enrollment() {
        use std::os::unix::fs::MetadataExt;
        const ORG: &str = "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7";
        const NODE: &str = "2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19";
        const NODE2: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
        let t = tempfile::tempdir_in("/tmp").unwrap();
        let me = crate::apply::tests::me();
        let l = Layout { top: t.path().to_path_buf(), uid: me.uid, home: t.path().join("home") };
        let env_file = adapter::enclave_env_path(&l, "prod");
        let enroll = |node: &str, org: &str| {
            std::fs::create_dir_all(env_file.parent().unwrap()).unwrap();
            std::fs::write(
                &env_file,
                format!("EKKA_TENANT_ID={org}\nEKKA_NODE_ID={node}\nEKKA_GOVERN_URL=https://govern.example.com\n"),
            )
            .unwrap();
        };

        // Not enrolled yet: nothing is published.
        assert!(publish_enclave_id_as(&l, "prod", ORG, me).unwrap().is_none());
        assert!(!l.enclave_id_file().exists());

        enroll(NODE, ORG);
        let (sha, change) = publish_enclave_id_as(&l, "prod", ORG, me).unwrap().unwrap();
        assert!(change.is_some(), "the first publish says what it wrote");
        assert_eq!(std::fs::read(l.enclave_id_file()).unwrap(), format!("{NODE}\n").into_bytes());
        assert_eq!(sha, crate::util::sha256_hex(format!("{NODE}\n").as_bytes()));
        let meta = std::fs::symlink_metadata(l.enclave_id_file()).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o644, "any user on the server reads it, only its owner writes it");
        assert_eq!((meta.uid(), meta.gid()), (me.uid, me.gid));

        // The same again: nothing changes.
        assert!(publish_enclave_id_as(&l, "prod", ORG, me).unwrap().unwrap().1.is_none());

        // A new enrollment: the file follows it.
        enroll(NODE2, ORG);
        assert!(publish_enclave_id_as(&l, "prod", ORG, me).unwrap().unwrap().1.is_some());
        assert_eq!(std::fs::read(l.enclave_id_file()).unwrap(), format!("{NODE2}\n").into_bytes());

        // enclave.env swapped for a link: refused, never read through it, and the file keeps what it had.
        let real = env_file.with_extension("real");
        std::fs::rename(&env_file, &real).unwrap();
        std::os::unix::fs::symlink(&real, &env_file).unwrap();
        let e = publish_enclave_id_as(&l, "prod", ORG, me).unwrap_err();
        assert!(e.reason.contains("link"), "{e}");
        assert_eq!(std::fs::read(l.enclave_id_file()).unwrap(), format!("{NODE2}\n").into_bytes());
        std::fs::remove_file(&env_file).unwrap();
        std::fs::rename(&real, &env_file).unwrap();

        // An Enclave of another organization: refused, and the file keeps what it had.
        let e = publish_enclave_id_as(&l, "prod", "11111111-2222-4333-8444-555555555555", me).unwrap_err();
        assert!(e.reason.contains("not published"), "{e}");
        assert_eq!(std::fs::read(l.enclave_id_file()).unwrap(), format!("{NODE2}\n").into_bytes());
    }

    // Install speaks of the machine it runs on: a server is never told about "this Mac".
    #[test]
    fn install_names_the_machine_it_runs_on() {
        let lines = [
            pinned_image_line("ghcr.io/ekka-labs/ekka-desk@sha256:00", "sha256:00"),
            no_pinned_image_line(),
            no_adapter_pinned_line(),
            crate::status::gateway_on_network("192.0.2.1"),
            crate::status::no_image_pinned(),
            crate::status::no_adapter_pinned_no_config(),
            crate::release::signin_support(None, None).unwrap_err(),
        ];
        for line in &lines {
            #[cfg(target_os = "linux")]
            assert!((line.contains("this server") || line.contains("a server")) && !line.contains("Mac"), "{line}");
            #[cfg(target_os = "macos")]
            assert!((line.contains("this Mac") || line.contains("a Mac")) && !line.contains("server"), "{line}");
        }
        // Every machine joins the same environments: the refusal names no kind of machine.
        let e = crate::identity::govern_origin("nowhere").unwrap_err();
        assert!(!e.reason.contains("Mac") && !e.reason.contains("server"), "{e}");
    }

    #[test]
    fn the_enclave_is_restarted_only_when_its_executor_settings_changed() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let (a, b) = (Some(a.as_str()), Some(b.as_str()));
        // Not loaded, or its LaunchAgent changed: started fresh, whatever the record says.
        let (up, gone) = (svc(true, true), svc(false, false));
        assert_eq!(enclave_action(&gone, false, a, a), EnclaveAction::Start);
        assert_eq!(enclave_action(&gone, false, None, b), EnclaveAction::Start);
        assert_eq!(enclave_action(&up, true, a, b), EnclaveAction::Start);
        // Running with what it started with: left alone.
        assert_eq!(enclave_action(&up, false, a, a), EnclaveAction::Keep);
        // Running, and setup wrote new executor settings since: restarted.
        assert_eq!(enclave_action(&up, false, a, b), EnclaveAction::Restart);
        // Running, started by an install that kept no record: restarted once.
        assert_eq!(enclave_action(&up, false, None, a), EnclaveAction::Restart);
        // No enclave.env to read: nothing to compare, left alone.
        assert_eq!(enclave_action(&up, false, a, None), EnclaveAction::Keep);
    }

    /// A service systemd left failed (enabled, not running) is started by install, the Enclave and the gateway alike,
    /// rather than kept as it is and waited on. One that runs is kept.
    #[test]
    fn a_failed_service_is_started_not_kept() {
        let failed = os::ServiceState { loaded: true, running: false, pid: None, failed: true };
        assert_eq!(enclave_action(&failed, false, None, None), EnclaveAction::Start);
        assert_eq!(gateway_action(true, &failed, false, false), GatewayAction::Start);
        assert_eq!(gateway_action(true, &failed, false, true), GatewayAction::Start, "a pending restart too");
        let up = svc(true, true);
        assert_eq!(enclave_action(&up, false, None, None), EnclaveAction::Keep);
        assert_eq!(gateway_action(true, &up, false, false), GatewayAction::Keep);
        // On a server, enabled but not running (as after an install stopped between clearing a failed state and the
        // start): started too, never waited on. A Mac's launchd starts a loaded job again itself.
        #[cfg(target_os = "linux")]
        {
            let stopped = svc(true, false);
            assert_eq!(enclave_action(&stopped, false, None, None), EnclaveAction::Start);
            assert_eq!(gateway_action(true, &stopped, false, false), GatewayAction::Start);
        }
    }

    /// A restart pending for a gateway that runs, though not enabled at boot, restarts it: starting alone leaves the
    /// process running on the old trust. The marker then clears only for a new process: seeing the old one still run
    /// is no restart.
    #[test]
    fn a_pending_restart_of_a_running_gateway_restarts_it_and_its_old_process_is_no_restart() {
        let running_not_enabled = svc(false, true);
        assert_eq!(gateway_action(true, &running_not_enabled, false, true), GatewayAction::Start);
        assert!(start_restarts(false, true), "a pending restart is a restart, whatever the state query said");
        assert!(!start_restarts(false, false), "nothing pending: left as it is");
        assert!(start_restarts(true, false), "its unit changed");

        assert!(!restarted(&running_not_enabled, &running_not_enabled.clone()), "the same process");
        let new_process = os::ServiceState { pid: Some(8), ..running_not_enabled.clone() };
        assert!(restarted(&running_not_enabled, &new_process));
        assert!(restarted(&svc(false, false), &svc(true, true)), "it was not running: any process is new");
        assert!(!restarted(&svc(false, false), &svc(true, false)), "not running yet");
    }

    /// The adapter is restarted whenever what it started on is not what is there now, also by an install that
    /// changed nothing: an earlier one may have written its new configuration and stopped before restarting it.
    #[test]
    fn an_adapter_started_on_older_files_is_restarted_by_an_install_that_changed_nothing() {
        let (old, new) = ("a".repeat(64), "b".repeat(64));
        assert!(adapter_again(false, Some(&old), Some(&new)), "an earlier install wrote the files, then stopped");
        assert!(adapter_again(false, None, Some(&new)), "no record: restarted once");
        assert!(!adapter_again(false, Some(&new), Some(&new)), "started on what is there");
        assert!(adapter_again(true, Some(&new), Some(&new)), "changed now");
    }

    /// One install at a time on a server: a second is refused at once while the first holds the lock, and takes it
    /// once the first is done.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_install_is_refused_while_one_runs() {
        let r = crate::apply::tests::rig();
        let me = crate::apply::tests::me().uid;
        crate::apply::root_apply(
            &r.plan,
            &r.layout,
            crate::apply::tests::owners(),
            &r.pins,
            &r.roots,
            &mut Ctx::apply(),
        )
        .unwrap();
        let first = install_run_lock(&r.layout, me).unwrap();
        let e = install_run_lock(&r.layout, me).unwrap_err();
        assert!(e.reason.contains("another ekka-desk-host install is running"), "{e}");
        drop(first);
        install_run_lock(&r.layout, me).unwrap();
    }

    /// A service as the service manager reports it, neither failed.
    fn svc(loaded: bool, running: bool) -> os::ServiceState {
        os::ServiceState { loaded, running, pid: running.then_some(7), failed: false }
    }

    #[test]
    fn the_executor_record_round_trips_and_a_bad_one_is_no_record() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("enclave-executor.sha256");
        let me = crate::apply::tests::me().uid;
        assert_eq!(read_digest_record(&p, me), None);
        let d = "c".repeat(64);
        write_digest_record(&p, &d, 0o600).unwrap();
        assert_eq!(read_digest_record(&p, me).as_deref(), Some(d.as_str()));
        assert_eq!(read_digest_record(&p, me + 1), None, "another owner's record is none");
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A link in its place is replaced, never written through.
        let elsewhere = t.path().join("elsewhere");
        std::fs::write(&elsewhere, "keep").unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
        write_digest_record(&p, &d, 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep");
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
        std::fs::write(&p, "not a digest\n").unwrap();
        assert_eq!(read_digest_record(&p, me), None);
        std::fs::write(&p, format!("{d}\n{}", " ".repeat(200))).unwrap();
        assert_eq!(read_digest_record(&p, me), None, "more than a digest");
    }

    /// The record is read only as its owner's small regular file: a link to a digest, or a FIFO no one writes to
    /// (which would hang a blocking read), is no record, and reading it returns at once.
    #[test]
    fn a_record_that_is_a_link_or_a_fifo_is_no_record() {
        let t = tempfile::tempdir().unwrap();
        let me = crate::apply::tests::me().uid;
        let real = t.path().join("real.sha256");
        write_digest_record(&real, &"d".repeat(64), 0o644).unwrap();
        let link = t.path().join("link.sha256");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(read_digest_record(&link, me), None);
        let fifo = t.path().join("fifo.sha256");
        assert!(std::process::Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap().success());
        assert_eq!(read_digest_record(&fifo, me), None);
    }

    /// The adapter's record is 0644 whatever the umask, so the Enclave's user can read it for status. The umask is
    /// the whole process's, so the restrictive one is set in a child run of this one test, never beside other tests.
    #[test]
    fn a_record_has_its_mode_whatever_the_umask() {
        const CHILD: &str = "EKKA_DESK_HOST_UMASK_CHILD";
        let Some(dir) = std::env::var_os(CHILD) else {
            let t = tempfile::tempdir().unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "install::tests::a_record_has_its_mode_whatever_the_umask", "--test-threads=1"])
                .env(CHILD, t.path())
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && said.contains("1 passed"),
                "{said}{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let p = t.path().join("adapter-started.sha256");
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644);
            return;
        };
        rustix::process::umask(rustix::fs::Mode::from(0o077));
        write_digest_record(&std::path::Path::new(&dir).join("adapter-started.sha256"), &"e".repeat(64), 0o644)
            .unwrap();
    }

    #[test]
    fn desk_jobs_wait_only_for_what_is_really_missing() {
        let g = "urn:ekka:desk-gateway:development:84f8f3e2-4a2e-4a94-a2ce-0058e38a1776";
        // Set up for this gateway: nothing waits, so install can finish with 0.
        assert_eq!(desk_jobs_waiting(true, Some(g), Some(g)), None);
        // Enrolled and registered, but setup has not written the executor yet.
        let w = desk_jobs_waiting(true, None, Some(g)).unwrap();
        assert!(w.starts_with("desk jobs: the Enclave's executor is not set up yet"), "{w}");
        // The executor names another gateway than the registration.
        let w = desk_jobs_waiting(true, Some("urn:ekka:desk-gateway:development:other"), Some(g)).unwrap();
        assert!(w.contains("names gateway urn:ekka:desk-gateway:development:other") && w.contains(g), "{w}");
        // Not enrolled, or not registered: their own lines speak, this one stays quiet.
        assert_eq!(desk_jobs_waiting(false, None, Some(g)), None);
        assert_eq!(desk_jobs_waiting(true, None, None), None);
        assert_eq!(desk_jobs_waiting(true, Some(g), None), None);
    }

    #[test]
    fn the_executor_settings_are_read_from_enclave_env_and_a_missing_file_is_none() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("enclave.env");
        let read = || adapter::read_executor_settings(&p).unwrap();
        assert_eq!(read(), None);
        std::fs::write(&p, "EKKA_NODE_ID=x\n").unwrap();
        let none = read().unwrap();
        assert_eq!(none.gateway, None);
        std::fs::write(&p, "EKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=old\nEKKA_OPENSHELL_EXECUTOR_GATEWAY_ID= new \n")
            .unwrap();
        let set = read().unwrap();
        assert_eq!(set.gateway.as_deref(), Some("new"), "the last line wins");
        assert_ne!(set.digest, none.digest);
        std::fs::write(&p, "EKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=\n").unwrap();
        assert_eq!(read().unwrap().gateway, None, "empty is none");
        // The digest follows the executor's keys only, by the value the Enclave reads, in any line order.
        std::fs::write(&p, "EKKA_DESKS_AUTO=true\nEKKA_NODE_ID=x\nEKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=g\n").unwrap();
        let one = read().unwrap().digest;
        std::fs::write(&p, "EKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=old\nEKKA_NODE_ID=y\nEKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=g\nEKKA_DESKS_AUTO=true\n")
            .unwrap();
        assert_eq!(read().unwrap().digest, one, "another key, the order and an overridden line change nothing");
        std::fs::write(&p, "EKKA_DESKS_AUTO=false\nEKKA_OPENSHELL_EXECUTOR_GATEWAY_ID=g\n").unwrap();
        assert_ne!(read().unwrap().digest, one, "a changed executor value does");
    }

    fn vm() -> crate::runtime::docker::Info {
        crate::runtime::docker::Info {
            os_type: "linux".into(),
            arch: "aarch64".into(),
            cpus: 8,
            memory_bytes: 16 << 30,
            server_version: "29".into(),
            operating_system: "Docker Desktop".into(),
        }
    }

    #[test]
    fn a_developer_mac_gets_no_desk_limit_and_asking_for_one_is_refused_plainly() {
        assert_eq!(desk_limits("developer-native", None, None, &vm()).unwrap(), None);
        let e = desk_limits("developer-native", Some(2000), Some(4096), &vm()).unwrap_err();
        assert!(e.reason.contains("desks on this Mac have no CPU or memory limit of their own"), "{e}");
        assert!(e.reason.contains("(8 CPUs, 16384 MiB)") && e.reason.contains("a later release"), "{e}");
    }

    #[test]
    fn a_server_always_gets_a_desk_limit_half_of_the_machine_or_the_one_asked_for() {
        // Half of 8 CPUs and 16 GiB when none is asked for, and a server's own profile is never limit-free.
        let half = Resources { max_cpu_millicores: 4000, max_memory_mib: 8192 };
        assert_eq!(desk_limits("server", None, None, &vm()).unwrap(), Some(half));
        #[cfg(target_os = "linux")]
        assert_eq!(desk_limits(crate::binding::PROFILE, None, None, &vm()).unwrap(), Some(half));
        let asked = Resources { max_cpu_millicores: 2000, max_memory_mib: 4096 };
        assert_eq!(desk_limits("server", Some(2000), Some(4096), &vm()).unwrap(), Some(asked));
        assert!(desk_limits("server", Some(2000), None, &vm()).is_err(), "both or neither");
        assert!(desk_limits("server", Some(9000), Some(4096), &vm()).is_err(), "more than the machine has");
    }

    #[test]
    fn only_a_missing_marker_is_no_marker_and_only_the_confirmed_one_is_removed() {
        let t = tempfile::tempdir().unwrap();
        let m = t.path().join("gateway-restart.pending");
        assert_eq!(read_pending(&m, 501).unwrap(), None);
        std::fs::write(&m, b"not a marker").unwrap();
        let e = read_pending(&m, 501).unwrap_err();
        assert!(e.reason.contains("is not a restart marker"), "{e}");
        #[cfg(target_os = "macos")]
        assert!(e.reason.contains("launchctl kickstart -k gui/501/com.ekka.desks.gateway"), "{e}");
        #[cfg(target_os = "linux")]
        assert!(
            e.reason.contains("sudo systemctl restart ekka-gateway.service") && !e.reason.contains("launchctl"),
            "{e}"
        );
        std::fs::remove_file(&m).unwrap();
        std::fs::create_dir(&m).unwrap();
        assert!(read_pending(&m, 501).is_err(), "a folder is not absence");
        std::fs::remove_dir(&m).unwrap();
        // Confirmed A, while a second install wrote B: B stays for its own confirmation.
        let a = RestartPending::new(false, "a".into());
        let b = RestartPending::new(false, "b".into());
        std::fs::write(&m, b.bytes()).unwrap();
        assert!(!clear_pending(&m, &a, 501).unwrap());
        assert_eq!(read_pending(&m, 501).unwrap(), Some(b.clone()));
        assert!(clear_pending(&m, &b, 501).unwrap());
        assert!(!m.exists());
    }

    /// A first install, or any `--no-setup` run, with a backend adapter pinned and no Enclave enrolled: the pinned
    /// program is in the release that is named for it, and status finds it there. Only its configuration and its
    /// service wait for the Enclave; once it is enrolled, both follow.
    #[test]
    fn a_first_install_places_the_pinned_adapter_and_only_its_configuration_and_service_wait_for_the_enclave() {
        use crate::apply::{root_apply, tests as apply_tests};
        let mut r = apply_tests::rig();
        apply_tests::with_adapter(&mut r, "0.3.0");
        let pin = r.pins.adapter.clone().unwrap();
        let owners = apply_tests::owners();
        let mut pending = Vec::new();
        let (staged, inputs) = adapter_plan(
            r.plan.adapter_staged.clone(),
            None,
            || panic!("Govern's keys are fetched only for an enrolled Enclave"),
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending, ["the backend adapter's configuration: it needs the enrolled Enclave's node id"]);
        (r.plan.adapter_staged, r.plan.adapter) = (staged, inputs);
        root_apply(&r.plan, &r.layout, owners, &r.pins, &r.roots, &mut Ctx::apply()).unwrap();

        let status = crate::status::status_with(&r.layout, &r.pins, None, owners);
        let check = status.checks.iter().find(|c| c.id == "release").unwrap();
        assert!(check.ok, "{check:?}");
        let rel = r.layout.release_dir(&r.pins.release_id());
        let placed = std::fs::read(rel.join("bin").join(&pin.binary)).expect("the pinned adapter is in the release");
        release::verify_binary(&pin, &placed).unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&std::fs::read(rel.join("release.json")).unwrap()).unwrap();
        assert_eq!(record["adapter"]["binary_sha256"], pin.binary_sha256.as_str(), "release.json names what bin holds");
        assert!(std::fs::symlink_metadata(r.layout.adapter_config()).is_err(), "no configuration without the Enclave");
        let b = Binding::read(&r.layout.binding()).unwrap().unwrap();
        let inputs = ServiceInputs {
            ekka: Path::new("/usr/local/bin/ekka"),
            env: "prod",
            gateway_key_b64: "AAAA",
            installation_id: &b.installation_id,
        };
        let labels = |plan: &RootPlan, registered| -> Vec<&str> {
            services(&r.layout, &inputs, registered, plan).iter().map(|a| a.label).collect()
        };
        assert_eq!(labels(&r.plan, false), [LABEL_ENCLAVE], "no adapter service without its configuration");
        assert_eq!(labels(&r.plan, true), [LABEL_ENCLAVE, LABEL_GATEWAY]);

        // The Enclave enrolled: the adapter's configuration is written, and its service with it.
        let enclave = adapter::EnclaveValues {
            tenant_id: b.org.clone(),
            node_id: "2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19".into(),
            govern_url: "https://api.ekka.ai".into(),
        };
        let keys = vec![adapter::GovernKey {
            key_id: "govern-gate-token-v1".into(),
            public_key_b64: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
        }];
        let mut pending = Vec::new();
        let (staged, inputs) =
            adapter_plan(r.plan.adapter_staged.clone(), Some(&enclave), || Ok(keys), &mut pending).unwrap();
        assert!(pending.is_empty(), "{pending:?}");
        (r.plan.adapter_staged, r.plan.adapter) = (staged, inputs);
        root_apply(&r.plan, &r.layout, owners, &r.pins, &r.roots, &mut Ctx::apply()).unwrap();
        assert!(r.layout.adapter_config().is_file());
        assert_eq!(labels(&r.plan, true), [LABEL_ENCLAVE, LABEL_GATEWAY, LABEL_BACKEND]);
    }
}
