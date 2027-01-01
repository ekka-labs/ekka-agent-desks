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
use crate::desks::{self, Machine};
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
    /// Serve the step hook and register it with the gateway, or stop both; `None` keeps what is there.
    pub step_hook: Option<bool>,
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
    /// Linux only: the administrator revoked at Govern every session of an unfinished root sign-in, so its local
    /// record may go although this machine cannot confirm the revocation itself.
    pub sessions_revoked: bool,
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

/// The system desk backend file every person's `ekka` desk commands read on a server
/// (`/etc/ekka-desk-host/backend.json`), rendered from this host's own gateway configuration, the values
/// `gateway.toml` is rendered from: the address the gateway listens on here and the name its certificate holds, this
/// installation's CA, the workspace, and the issuer and audience of the registration install verified. A person signs
/// in with an EKKA desk pass for that one gateway, through EKKA's own sign-in client. Once the enrolled node is
/// known, the Enclave's own subject (`enclave_subject`), which `ekka desk access` needs to mark and keep the Enclave.
/// Exactly the fields `ekka`'s strict backend parser takes, nothing secret, and nothing read from any account's home.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn system_backend(l: &Layout, gateway: &identity::Gateway, enclave_subject: Option<&str>) -> Result<Vec<u8>> {
    let mut body = serde_json::json!({
        "gateway": os::GATEWAY_NAME,
        "url": format!("https://{}:{}", tls::GATEWAY_IP, os::GATEWAY_PORT),
        "ca_pem_path": l.tls_dir().join(os::CA_CERT).display().to_string(),
        "tls_domain": crate::registration::GATEWAY_TLS_DOMAIN,
        "workspace": crate::registration::GATEWAY_WORKSPACE,
        "oidc": {"issuer": gateway.issuer, "client_id": "ekka-cli", "audience": gateway.audience},
        "sign_in": "ekka_pass",
    });
    if let Some(subject) = enclave_subject {
        body["enclave_subject"] = subject.into();
    }
    let mut bytes = serde_json::to_vec_pretty(&body).map_err(|e| failed(format!("the desk backend file: {e}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Publishes `system_backend` at `dest`: root's, 0644, replacing any file there in one rename, through folders only
/// root can change (made 0755 when missing). It reads no account's home, the Enclave's included. Returns the sha256 of
/// the bytes (for install's record) and, when the file changed, what it did.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn publish_system_backend(
    l: &Layout,
    dest: &Path,
    root: Owner,
    gateway: &identity::Gateway,
    enclave_subject: Option<&str>,
) -> Result<(String, Option<String>)> {
    let bytes = system_backend(l, gateway, enclave_subject)?;
    let (Some(dir), Some(name)) = (dest.parent(), dest.file_name().and_then(|n| n.to_str())) else {
        return Err(failed(format!("{} names no folder and file", dest.display())));
    };
    let dfd = crate::fsx::open_trusted_dir(dir, &l.top, root.uid, Some(0o755))?;
    let changed = crate::fsx::write_at(&dfd, name, &bytes, 0o644, root)? == crate::fsx::Wrote::Changed;
    Ok((
        crate::util::sha256_hex(&bytes),
        changed.then(|| format!("wrote {} for people on this server", dest.display())),
    ))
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
fn root_step(
    plan: &RootPlan,
    l: &Layout,
    owners: Owners,
    pins: &Pins,
    roots: &[u8],
    lock: Option<&apply::MachineLock>,
) -> Result<Vec<String>> {
    let mut ctx = Ctx::apply();
    let result = apply::root_apply_with_lock(plan, l, owners, pins, roots, &mut ctx, lock);
    result.map(|_| ctx.changes)
}

#[cfg(target_os = "macos")]
fn root_step(
    plan: &RootPlan,
    _l: &Layout,
    _owners: Owners,
    _pins: &Pins,
    _roots: &[u8],
    _lock: Option<&apply::MachineLock>,
) -> Result<Vec<String>> {
    let plan_json = serde_json::to_vec(plan).map_err(|e| failed(e.to_string()))?;
    let done = os::run_elevated(&plan_json)?;
    let done: serde_json::Value =
        serde_json::from_slice(&done).map_err(|_| failed("the root step did not report what it did"))?;
    Ok(done["changes"].as_array().into_iter().flatten().filter_map(|c| c.as_str()).map(str::to_string).collect())
}

pub fn pinned_ekka() -> Result<(String, Vec<u8>)> {
    let pin = Pins::embedded()?
        .ekka
        .ok_or_else(|| refused("this ekka-desk-host release pins no ekka for this server; nothing was changed"))?;
    crate::ekka::fetch_pinned(
        &pin,
        &crate::ekka::PublicRelease,
        &crate::sigstore::Trust::embedded()?,
        &crate::sigstore::PublicRekor,
    )
}

#[cfg(target_os = "macos")]
pub fn run(args: &Args) -> Result<Outcome> {
    run_with_docker_authority(args, None, || crate::docker_install::require_admin(None, &args.org))
}

/// The machine pass after the installer has checked the administrator and
/// selected the tenant. Only a missing Engine needs that authority to write.
pub fn run_with_docker_authority(
    args: &Args,
    server: Option<(&apply::MachineLock, &crate::ekka::Verified)>,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<Outcome> {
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
    let ekka = match local.as_ref().and_then(|lb| lb.ekka.as_ref()) {
        Some(p) => {
            if args.ekka.as_deref().is_some_and(|e| e != Path::new(&p.path)) {
                return Err(refused("--ekka and the local build name different ekka programs; nothing was changed"));
            }
            let v = crate::ekka::verify_local(Path::new(&p.path), &p.sha256)?;
            say(format!("the Enclave runs {}: ekka {}, {}", v.path.display(), v.version, local_build::LOUD));
            v
        }
        // Use the same root-owned, verified program that signed the administrator in.
        None if cfg!(target_os = "linux") => {
            let (_, staged) =
                server.ok_or_else(|| refused("Server setup needs a verified sign-in and tenant reservation."))?;
            staged.clone()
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
        owner_uid: if local.as_ref().is_some_and(|build| build.ekka.is_some()) { local_owner(&user) } else { 0 },
        bytes: None,
    });
    let asks = if cfg!(target_os = "linux") { l.current_bin("ekka") } else { ekka.clone() };
    let machine = desks::Host::new(&docker, &l, (user.uid, user.gid), asks, &want.env);
    let desks_note = l.desks_note();
    let mut note = desks::Note::read(&desks_note, record_owner)?;
    let keeps_registration = match (&registration, Binding::read(&l.binding())?) {
        (Some(r), Some(b)) => r.verify(&b).is_ok(),
        _ => false,
    };
    let hook_there = std::fs::symlink_metadata(l.tls_dir().join(tls::STEP_HOOK_META)).is_ok();
    // A gateway without a registration is stopped below whatever its desks do, and it starts them again when it is
    // registered. They need the hook then, so it is not removed now unless there is no desk.
    let no_desks = || machine.desks().is_ok_and(|d| d.is_empty());
    let hook = hook_plan(args.step_hook, hook_there, note.hook_off.is_some(), || keeps_registration || no_desks());
    let enclave_env = adapter::enclave_env_path(&l, &want.env);
    hook_not_needed(hook, adapter::read_executor_settings(&enclave_env)?.as_ref(), &enclave_env)?;
    if hook == Hook::KeptForNow {
        out.pending.push(
            "the step hook was not removed: the gateway has no registration for this installation. Register it (ekka \
             desk setup), stop every desk with `ekka desk stop`, then run install --step-hook off again"
                .into(),
        );
    }
    let plan = RootPlan {
        schema: PLAN_SCHEMA.into(),
        want: want.clone(),
        gateway_staged,
        adapter_staged,
        resources,
        registration: registration.clone(),
        adapter: adapter_inputs,
        rotate_ca: args.rotate_ca,
        step_hook: if hook == Hook::KeptForNow { None } else { args.step_hook },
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
    let unfinished = l.unfinished_install();
    let cut_off = is_there(&unfinished)?;
    let mut check = Ctx::check();
    apply::root_apply(&plan, &l, owners, &pins, &roots, &mut check)?;
    // What follows may restart the gateway, and a restart at the wrong moment costs a desk (`desks`): looked at now,
    // while a refusal still changes nothing. A gateway that lost its registration is stopped whatever its desks do:
    // one that trusts what it no longer may is worse than a desk that does not come back.
    let marker = l.run_dir().join(crate::registration::RESTART_PENDING);
    let restart_ahead =
        !check.changes.is_empty() || cut_off || note.restart_owed || read_pending(&marker, user.uid)?.is_some();
    if keeps_registration {
        before_root_step(hook, restart_ahead, &machine, &mut note, &desks_note)?;
    }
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
        mark_unfinished(&unfinished)?;
        out.changes.extend(root_step(&plan, &l, owners, &pins, &roots, server.map(|(lock, _)| lock))?);
    }
    // The settings have the hook, whatever an earlier install was about to do: a restart onto them is an ordinary one.
    if hook == Hook::There && note.hook_off.take().is_some() {
        note.restart_owed = true;
        note.write(&desks_note)?;
    }
    // A new release (a new gateway, adapter or ekka) is started on: every service restarts onto it below.
    let release_changed = release_changed(
        cut_off,
        release_before.as_deref(),
        std::fs::read_link(l.opt().join("current")).ok().as_deref(),
    );
    if cut_off {
        say("an earlier install was cut off: every service restarts, so that none keeps running an old program");
    }
    // Whether every service was seen on what this install put there. Until then the next install restarts them all.
    let mut all_started = true;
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
    if let Some((held, _)) = server {
        crate::service_setup::publish_status(
            &held.dir,
            owners.root,
            &binding,
            &key.state,
            crate::gateway_setup::check(&l, owners).ok().map(|r| r.people),
        )?;
    }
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
        step_hook: tls::step_hook_env(&l.tls_dir())?,
    };
    // A restart (or stop) the root step asked for, now or in an earlier install that did not finish it.
    let mut pending: Option<RestartPending> = read_pending(&marker, user.uid)?;
    if !registered {
        // Not registered, or not this installation's: never leave a gateway running on an old configuration.
        let launchd = GatewayLaunchd { uid: user.uid, plist: l.plist(LABEL_GATEWAY) };
        let stop = RestartPending::new(true, String::new());
        let state = os::service_state(user.uid, LABEL_GATEWAY);
        if gateway_action(false, &state, false, false) == GatewayAction::Unload || pending.is_some() {
            // Never put off: its trust is gone. A desk this can cost is named instead.
            if let Some(why) = machine.desks().ok().and_then(|d| desks::unsafe_now(&d, &desks::Work::NoEnclave)) {
                out.pending.push(format!("the gateway was stopped without a registration, although {why}"));
            }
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
        let settings =
            server.map(|(held, _)| crate::service_setup::restart_needed(&held.dir, owners.root)).transpose()?.flatten();
        let restart_unit = changed[LABEL_ENCLAVE] || settings.is_some();
        match enclave_action(&state, restart_unit, started_with.as_deref(), now) {
            EnclaveAction::Start => os::bootstrap(user.uid, LABEL_ENCLAVE, &l.plist(LABEL_ENCLAVE), restart_unit)?,
            EnclaveAction::Restart => {
                os::kickstart(user.uid, LABEL_ENCLAVE)?;
                out.changes.push("restarted the Enclave: its executor settings in enclave.env changed".into());
            }
            EnclaveAction::Keep => {}
        }
        let answers = wait_for_interceptor(&l.interceptor_socket(), Duration::from_secs(60));
        // An old process can answer too.
        let enclave_is_new = !release_changed || restarted(&state, &os::service_state(user.uid, LABEL_ENCLAVE));
        // The gateway does not start while a hook it registers is not there.
        let hook_on = std::fs::symlink_metadata(l.tls_dir().join(tls::STEP_HOOK_META)).is_ok();
        let hook_answers = !hook_on || {
            let ca = std::fs::read(l.tls_dir().join(os::CA_CERT)).unwrap_or_default();
            let at = std::net::SocketAddr::from((tls::GATEWAY_IP, tls::STEP_HOOK_PORT));
            wait_for("the step hook", Duration::from_secs(30), |_| tls::probe(at, "127.0.0.1", &ca).is_ok())
        };
        all_started = answers && hook_answers && enclave_is_new;
        let applied = if let (Some((held, _)), Some(digest)) = (server, settings) {
            // Startup writes the executor settings. Record the digest it actually loaded.
            let applied = adapter::read_executor_settings(&adapter::enclave_env_path(&l, &want.env))?;
            crate::service_setup::confirm_restart(
                &held.dir,
                owners.root,
                &digest,
                answers,
                registered_gateway,
                applied.as_ref().and_then(|e| e.gateway.as_deref()),
            )?;
            applied
        } else {
            None
        };
        let now = applied.as_ref().map(|e| e.digest.as_str()).or(now);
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
        } else if !hook_answers {
            out.pending.push(format!(
                "the gateway waits for the Enclave's step hook, which did not answer on 127.0.0.1:{}; see {}. An ekka \
                 that does not know the hook cannot serve it: run install --step-hook off, or install a newer ekka",
                tls::STEP_HOOK_PORT,
                l.logs().join("enclave.log").display()
            ));
        } else if registered {
            say("the Enclave's interceptor answers");
            let state = os::service_state(user.uid, LABEL_GATEWAY);
            // A restart an earlier install put off, or did not get to, is as good as a changed unit.
            let gateway_changed = changed[LABEL_GATEWAY] || note.restart_owed;
            let mut action = gateway_action(true, &state, gateway_changed, pending.is_some());
            let restarts = action == GatewayAction::Reload
                || (action == GatewayAction::Start && start_restarts(gateway_changed, pending.is_some()));
            let mut put_off = None;
            if restarts && desks::gateway_runs(user.uid) {
                put_off = desks::hold_for_restart(&machine, &mut note, &desks_note)?;
                if put_off.is_some() {
                    action = GatewayAction::Keep;
                }
            }
            match action {
                GatewayAction::Start => {
                    // Starting leaves a running process as it is. One running on the old trust (on a server, running
                    // though not enabled at boot) is restarted, and the marker clears only for a new process.
                    let restart = start_restarts(gateway_changed, pending.is_some());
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
            let is_new = put_off.is_none() && restarted(&state, &os::service_state(user.uid, LABEL_GATEWAY));
            // A restart that was put off is kept in the note of its own.
            all_started &= !release_changed || is_new || put_off.is_some();
            if is_new && note.restart_owed {
                note.restart_owed = false;
                note.write(&desks_note)?;
            }
            if let Some(why) = put_off {
                out.pending.push(format!("the gateway was not restarted and runs on what it read before: {why}"));
            } else if pending.is_some() || note.restart_owed || (note.hook_off.is_some() && !is_new) {
                out.pending.push(
                    "the gateway: the service manager did not confirm its restart; install finishes it next time"
                        .into(),
                );
            }
            let ca = std::fs::read(l.tls_dir().join(os::CA_CERT)).unwrap_or_default();
            let addr = std::net::SocketAddr::from((tls::GATEWAY_IP, os::GATEWAY_PORT));
            if wait_for("the gateway", Duration::from_secs(60), |_| tls::probe(addr, tls::GATEWAY_DNS, &ca).is_ok()) {
                say("the gateway answers with verified TLS on 127.0.0.1");
                let wait = if is_new { desks::RESTARTED } else { desks::NOT_RESTARTED };
                out.pending.extend(desks::after_restart(&machine, &mut note, &desks_note, wait)?);
                // A new gateway answers on settings without the hook: only now is the removal over.
                if is_new && note.hook_off.take().is_some() {
                    note.write(&desks_note)?;
                }
                let there = machine.desks()?;
                if let Some(line) = desks::not_running(&there) {
                    say(line);
                }
                if !there.is_empty() && machine.told()?.is_none() {
                    say("not checked: the gateway's log does not show its last start, so a desk it refuses is not named");
                }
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

    if all_started {
        match std::fs::remove_file(&unfinished) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => out
                .pending
                .push(format!("removing {}: {e}; the next install restarts every service again", unfinished.display())),
            _ => {}
        }
    }

    if cfg!(target_os = "macos") {
        println!("== the memory meter");
        out.changes.extend(meter::replace(&docker, &pins.meter_image)?);
        say(format!("a fresh {} runs on your Docker Desktop", meter::NAME));
    }

    // What install wrote in the shared /etc folders, by the sha256 of the bytes it wrote: the adapter's copy of the
    // baseline (the root step above wrote it, or found it already exactly so), and the system desk backend file once
    // this installation's registration is in force (the same check root made before it rendered the gateway's
    // configuration). Purge removes such a file only while it still holds those bytes.
    #[cfg(target_os = "linux")]
    {
        let baseline = l.top.join(os::ADAPTER_BASELINE_DIR).join(crate::records::BASELINE);
        let mut written = vec![(baseline, crate::util::sha256_hex(&crate::records::baseline_bytes()?))];
        if let Some(gateway) = registration.as_ref().and_then(|r| r.verify(&binding).ok()) {
            // The registration's audience is its gateway id (`Registration::verify`).
            let subject = crate::service_setup::enclave_subject(&l, owners.root, &binding, &gateway.audience);
            let published = subject.and_then(|subject| {
                publish_system_backend(&l, &l.person_backend(), owners.root, &gateway, subject.as_deref())
            });
            match published {
                Ok((sha, change)) => {
                    written.push((l.person_backend(), sha));
                    out.changes.extend(change);
                }
                Err(e) => out.pending.push(format!("the desk backend file for people on this server: {}", e.reason)),
            }
        }
        match publish_enclave_id(&l, &want.env, &want.org) {
            Ok(Some((sha, change))) => {
                written.push((l.enclave_id_file(), sha));
                out.changes.extend(change);
            }
            Ok(None) => {}
            Err(e) => out.pending.push(format!("this server's Enclave id for people on it: {}", e.reason)),
        }
        match crate::logs::limit(&l, owners.root) {
            Ok((file, change)) => {
                written.push(file);
                out.changes.extend(change);
            }
            Err(e) => out.pending.push(format!("the size limit of the logs: {}", e.reason)),
        }
        match crate::logs::cut(&l.logs()) {
            Ok(cut) => out.changes.extend(cut),
            Err(e) => out.pending.push(format!("the size limit of the logs: {}", e.reason)),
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

/// Whether the services must restart onto the release. An install that was cut off after it switched `current` left old
/// programs running, and the next one finds the release already there: comparing the link alone says "no change".
fn release_changed(cut_off: bool, before: Option<&Path>, now: Option<&Path>) -> bool {
    cut_off || before != now
}

/// Says that an install began. A first install has no folder for it yet, and no old program that could keep running.
fn mark_unfinished(path: &Path) -> Result<()> {
    if !is_there(path.parent().unwrap_or(path))? {
        return Ok(());
    }
    write_record(path, "install did not finish", 0o600)
        .map_err(|e| failed(format!("writing {} before anything changes: {e}", path.display())))
}

/// Only "not there" is absence: a marker that cannot be looked at stops install while nothing changed.
fn is_there(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(failed(format!("looking for {}: {e}", path.display()))),
    }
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

/// What this install does with the gateway's step hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hook {
    /// Not in the settings, before or after, and no gateway may still run with it.
    Never,
    /// In the settings when this install ends.
    There,
    /// Taken out now, or by an earlier install that did not get to a gateway without it.
    Removed,
    /// Asked to be taken out, which must wait.
    KeptForNow,
}

/// `asked` is the option, `there` whether the settings have the hook, and `owed` an earlier removal that is not over
/// (`desks::HookOff`): a later install without the option goes on with that one under the same rule.
fn hook_plan(asked: Option<bool>, there: bool, owed: bool, may_remove: impl FnOnce() -> bool) -> Hook {
    match (asked.unwrap_or(there), there || owed) {
        (true, _) => Hook::There,
        (false, false) => Hook::Never,
        (false, true) if there && !may_remove() => Hook::KeptForNow,
        (false, true) => Hook::Removed,
    }
}

/// Refuses an install that would leave an Enclave that enforces step grants without the hook it does that in: the
/// Enclave does not start then, and neither the gateway nor any desk without it.
fn hook_not_needed(hook: Hook, enclave: Option<&adapter::ExecutorSettings>, file: &Path) -> Result<()> {
    if hook == Hook::There || !enclave.is_some_and(|e| e.enforces_steps) {
        return Ok(());
    }
    Err(refused(format!(
        "the Enclave enforces step grants (EKKA_OPENSHELL_EXECUTOR_STEP_GRANTS=enforce in {}) and does not start without \
         the step hook. Run install --step-hook on to keep the hook. To remove it, turn enforcement off first: take \
         that line out and restart the Enclave. The hook and its settings were not changed",
        file.display()
    )))
}

/// The last word before the first change, on a gateway that keeps its registration: an error here leaves everything
/// as it was.
pub(crate) fn before_root_step(
    hook: Hook,
    restart_ahead: bool,
    m: &dyn desks::Machine,
    note: &mut desks::Note,
    path: &Path,
) -> Result<()> {
    if hook == Hook::Removed {
        desks::before_hook_removal(m, note, path)?;
        say("the gateway is stopped, and no desk runs, while its step hook is removed: this install starts it again. If \
             install ends before that, run it again");
    } else if restart_ahead && m.gateway_runs() {
        desks::check_before_changes(m)?;
    }
    Ok(())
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
    write_record(path, digest, mode)
}

/// `write_digest_record`, for a record of any one line.
pub(crate) fn write_record(path: &Path, line: &str, mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    // The mode exactly, whatever the umask: the Enclave's user reads the adapter's record.
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.write_all(format!("{line}\n").as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An install cut off between the switch of `current` and the restarts: the next one sees the same release before
    /// and after, and must restart all the same.
    #[test]
    fn an_install_after_one_that_was_cut_off_restarts_every_service() {
        let t = tempfile::tempdir().unwrap();
        let (marker, old, new) =
            (t.path().join("install-unfinished"), Path::new("releases/a"), Path::new("releases/b"));
        assert!(!is_there(&marker).unwrap());
        assert!(release_changed(false, Some(old), Some(new)), "an upgrade");
        assert!(!release_changed(false, Some(new), Some(new)), "nothing new and nothing unfinished: no restart");
        mark_unfinished(&t.path().join("first install/install-unfinished")).unwrap();
        mark_unfinished(&marker).unwrap();
        assert!(release_changed(is_there(&marker).unwrap(), Some(new), Some(new)), "the cut off one");
        assert!(release_changed(true, Some(old), Some(old)), "also when it went back to the old release");
        assert!(is_there(&marker.join("x")).is_err(), "what cannot be looked at is not absent");
    }

    // Install publishes the enrolled Enclave's id for people, readable by anyone, refreshed on
    // a new enrollment, and never for an Enclave of another organization.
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

    /// `ekka`'s strict desk backend parser, field for field: its `Backend`, `Oidc` and `DeskDefaults` (each refuses a
    /// field it does not know), what each requires, and the rules `Backend::check` applies before a sign-in.
    fn ekka_takes(v: &serde_json::Value) -> std::result::Result<(), String> {
        use serde_json::Value;
        fn fields(v: &Value, what: &str, known: &[&str], required: &[&str]) -> std::result::Result<(), String> {
            let o = v.as_object().ok_or(format!("{what} is not an object"))?;
            if let Some(k) = o.keys().find(|k| !known.contains(&k.as_str())) {
                return Err(format!("unknown field {k} in {what}"));
            }
            match required.iter().find(|k| !o.contains_key(**k)) {
                Some(k) => Err(format!("missing field {k} in {what}")),
                None => Ok(()),
            }
        }
        let text = |v: &Value, k: &str| v[k].as_str().map(str::to_string).ok_or(format!("{k} is not text"));
        let name_ok = |s: &str| {
            (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        let https = |s: &str| {
            let authority = s.strip_prefix("https://").map(|r| r.split('/').next().unwrap_or(""));
            authority.is_some_and(|a| !a.is_empty() && !a.contains('@') && !a.starts_with(':'))
        };
        fields(
            v,
            "the backend",
            &["gateway", "url", "ca_pem_path", "tls_domain", "workspace", "oidc", "desk", "enclave_subject", "sign_in"],
            &["gateway", "url", "workspace", "oidc"],
        )?;
        fields(&v["oidc"], "oidc", &["issuer", "client_id", "audience", "scopes"], &["issuer"])?;
        if !v["desk"].is_null() {
            fields(&v["desk"], "desk", &["image", "policy_file", "providers", "environment", "cpus", "memory"], &[])?;
        }
        for k in ["ca_pem_path", "tls_domain", "enclave_subject"] {
            if !v[k].is_null() && !v[k].is_string() {
                return Err(format!("{k} is not text"));
            }
        }
        if v["enclave_subject"].as_str().is_some_and(|s| s.is_empty() || s.len() > 256 || s.contains(char::is_control))
        {
            return Err("enclave_subject: 1 to 256 characters, no control characters".into());
        }
        if !name_ok(&text(v, "gateway")?) || !name_ok(&text(v, "workspace")?) {
            return Err("gateway or workspace is not a plain name".into());
        }
        if !https(&text(v, "url")?) || !https(&text(&v["oidc"], "issuer")?) {
            return Err("url or oidc.issuer is not https:// with a host and no user".into());
        }
        let client = if v["oidc"]["client_id"].is_null() { "ekka-cli".into() } else { text(&v["oidc"], "client_id")? };
        if !name_ok(&client) || v["ca_pem_path"].as_str().is_some_and(|p| !p.starts_with('/')) {
            return Err("oidc.client_id or ca_pem_path is not as ekka takes it".into());
        }
        match &v["sign_in"] {
            Value::Null => {}
            s if s == "oidc" => {}
            s if s == "ekka_pass" => {
                let audience = v["oidc"]["audience"].as_str().unwrap_or("");
                let gateway = audience.strip_prefix("urn:ekka:desk-gateway:").and_then(|r| r.split_once(':'));
                let class_ok = |c: &str| (1..=32).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_lowercase());
                if !gateway.is_some_and(|(c, id)| class_ok(c) && crate::util::is_uuid(id)) {
                    return Err("oidc.audience names no desk backend id".into());
                }
                if !text(&v["oidc"], "issuer")?.contains("/oidc/orgs/") {
                    return Err("oidc.issuer is not an organization's EKKA issuer".into());
                }
            }
            other => return Err(format!("sign_in {other} is not a sign-in ekka knows")),
        }
        Ok(())
    }

    /// The system backend file is rendered from this host's own gateway configuration in exactly the shape `ekka`'s
    /// strict parser takes, checked here against that parser's field set, which first takes and refuses `ekka`'s own
    /// backend fixtures as `ekka` does. It names this gateway as `gateway.toml` does, and the registration's issuer
    /// and audience, for a desk pass.
    #[test]
    fn the_system_backend_file_is_the_shape_ekka_takes_from_the_gateway_configuration() {
        use crate::apply::tests::{owners, registered, rig};
        use serde_json::{json, Value};
        let accepted = [
            r#"{"gateway":"kit","url":"https://g.example","workspace":"desks","oidc":{"issuer":"https://id.example"}}"#,
            r#"{"gateway":"kit","url":"https://gateway.example:8443","workspace":"desks","oidc":{"issuer":"https://govern.dev.ekka.ai/oidc/orgs/0f6c1a52-3a3e-4f43-9a1e-5a9c8b7d6e01","client_id":"ekka-cli","audience":"urn:ekka:desk-gateway:development:0b6f4a52-1c3d-4e5f-8a9b-0c1d2e3f4a5b"},"sign_in":"ekka_pass"}"#,
        ];
        for text in accepted {
            ekka_takes(&serde_json::from_str(text).unwrap()).unwrap();
        }
        let refused = [
            r#"{"gateway":"kit","url":"https://g.example","workspace":"desks","oidc":{"issuer":"https://id.example","client_secret":"x"}}"#,
            r#"{"gateway":"kit","url":"http://gateway.example","workspace":"desks","oidc":{"issuer":"https://id.example"}}"#,
            r#"{"gateway":"../etc","url":"https://g.example","workspace":"desks","oidc":{"issuer":"https://id.example"}}"#,
        ];
        for text in refused {
            assert!(ekka_takes(&serde_json::from_str(text).unwrap()).is_err(), "{text}");
        }

        let mut r = rig();
        let b = registered(&mut r, owners());
        let l = &r.layout;
        let gateway = Registration::from_answer(&crate::registration::tests::answer(&b)).unwrap().verify(&b).unwrap();
        let bytes = system_backend(l, &gateway, None).unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        ekka_takes(&v).unwrap();
        assert_eq!(
            v,
            json!({
                "gateway": os::GATEWAY_NAME,
                "url": format!("https://127.0.0.1:{}", os::GATEWAY_PORT),
                "ca_pem_path": l.tls_dir().join(os::CA_CERT),
                "tls_domain": crate::registration::GATEWAY_TLS_DOMAIN,
                "workspace": "desks",
                "oidc": {"issuer": identity::issuer(&b.env, &b.org).unwrap(), "client_id": "ekka-cli",
                         "audience": crate::registration::tests::GATEWAY},
                "sign_in": "ekka_pass",
            })
        );
        // The address and CA are the gateway's own, as its configuration names them.
        let toml: toml::Table = std::fs::read_to_string(l.gateway_toml()).unwrap().parse().unwrap();
        let g = &toml["openshell"]["gateway"];
        assert_eq!(format!("https://{}", g["bind_address"].as_str().unwrap()), v["url"]);
        assert_eq!(g["guest_tls_ca"].as_str(), v["ca_pem_path"].as_str());
        assert_eq!(g["oidc"]["issuer"].as_str(), v["oidc"]["issuer"].as_str());
        assert_eq!(g["oidc"]["audience"].as_str(), v["oidc"]["audience"].as_str());
        // A field ekka does not know, or a token sent in the clear, is what its parser refuses.
        let mut extra = v.clone();
        extra["oidc"]["client_secret"] = json!("x");
        assert!(ekka_takes(&extra).is_err());
        let mut clear = v;
        clear["url"] = json!(format!("http://127.0.0.1:{}", os::GATEWAY_PORT));
        assert!(ekka_takes(&clear).is_err());
    }

    /// Once root's record of the enrolled node is this installation's for this gateway, the system backend file
    /// names the Enclave's subject, in the form `ekka` gives its executor, so `ekka desk access` from any admin can
    /// mark and keep the Enclave. The file still parses with `ekka`'s strict field set. A record for another
    /// gateway, or none yet, names no subject.
    #[test]
    fn the_system_backend_file_names_the_enrolled_enclave() {
        use crate::apply::tests::{owners, registered, rig};
        use serde_json::{json, Value};
        let mut r = rig();
        let own = owners();
        let b = registered(&mut r, own);
        let l = &r.layout;
        let gateway = Registration::from_answer(&crate::registration::tests::answer(&b)).unwrap().verify(&b).unwrap();
        let subject = || crate::service_setup::enclave_subject(l, own.root, &b, &gateway.audience).unwrap();
        assert_eq!(subject(), None, "no node is known before enrollment");
        let node = "00000000-0000-4000-8000-000000000001";
        let settings = json!({"node_id":node,"tenant_id":b.org,"tier":b.env,"installation_id":b.installation_id,
            "gateway_id":gateway.audience});
        let machine = crate::fsx::open_trusted_dir(&l.ekka_dev(), &l.top, own.root.uid, None).unwrap();
        let record = |v: &Value| {
            crate::service_setup::write_json(&machine, crate::service_setup::SETTINGS, v, 0o644, own.root).unwrap()
        };
        let mut elsewhere = settings.clone();
        elsewhere["gateway_id"] = json!(gateway.audience.replace("0b6f4a52", "1c7f5b63"));
        assert_ne!(elsewhere, settings);
        record(&elsewhere);
        assert_eq!(subject(), None, "a record for another gateway names no subject");
        record(&settings);
        let named = subject().unwrap();
        assert_eq!(named, format!("user:oidc:enclave/{node}"));

        let v: Value = serde_json::from_slice(&system_backend(l, &gateway, Some(&named)).unwrap()).unwrap();
        ekka_takes(&v).unwrap();
        assert_eq!(v["enclave_subject"], named);
        let mut without = v.clone();
        without.as_object_mut().unwrap().remove("enclave_subject");
        assert_eq!(without, serde_json::from_slice::<Value>(&system_backend(l, &gateway, None).unwrap()).unwrap());
        let dest = l.top.join("etc/ekka-desk-host/backend.json");
        publish_system_backend(l, &dest, own.root, &gateway, Some(&named)).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&std::fs::read(&dest).unwrap()).unwrap()["enclave_subject"], named);
        let mut bad = v;
        bad["enclave_subject"] = json!("");
        assert!(ekka_takes(&bad).is_err(), "ekka refuses an empty subject");
    }

    /// Publishing reads no account's home: with the Enclave's home and the installing account's home both closed, it
    /// publishes the host's own file, root's, 0644, and a second install changes nothing. With them open and a
    /// backend file in the Enclave's home naming another gateway, it still publishes the host's own. A loosened file
    /// is written back, and a link in its place is refused, never followed.
    #[test]
    fn the_system_backend_file_is_published_from_the_gateway_configuration_never_from_a_home() {
        use crate::apply::tests::{me, owners, registered, rig};
        use std::os::unix::fs::MetadataExt;
        let mut r = rig();
        let b = registered(&mut r, owners());
        let l = &r.layout;
        let gateway = Registration::from_answer(&crate::registration::tests::answer(&b)).unwrap().verify(&b).unwrap();
        let decoy = l.enclave_home().join("openshell");
        std::fs::create_dir_all(&decoy).unwrap();
        std::fs::write(decoy.join("backend.json"), br#"{"url":"https://elsewhere.example:8443"}"#).unwrap();
        let homes = [l.enclave_home(), l.home.clone()];
        let set = |mode| {
            for h in &homes {
                std::fs::set_permissions(h, std::fs::Permissions::from_mode(mode)).unwrap();
            }
        };
        let dest = l.top.join("etc/ekka-desk-host/backend.json");
        set(0o000);
        let first = publish_system_backend(l, &dest, me(), &gateway, None);
        let second = publish_system_backend(l, &dest, me(), &gateway, None);
        set(0o700);
        let (sha, change) = first.unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert_eq!(bytes, system_backend(l, &gateway, None).unwrap());
        assert_eq!(sha, crate::util::sha256_hex(&bytes));
        assert!(!String::from_utf8_lossy(&bytes).contains("elsewhere"));
        assert!(change.is_some_and(|c| c.contains(&dest.display().to_string())));
        assert_eq!(second.unwrap(), (sha.clone(), None), "a second install changes nothing");
        let mode = || std::fs::symlink_metadata(&dest).unwrap().mode() & 0o7777;
        let m = std::fs::symlink_metadata(&dest).unwrap();
        assert!(m.is_file() && m.uid() == me().uid && mode() == 0o644);
        let folder = std::fs::symlink_metadata(dest.parent().unwrap()).unwrap();
        assert!(folder.uid() == me().uid && folder.mode() & 0o7777 == 0o755);
        std::fs::remove_file(&dest).unwrap();
        publish_system_backend(l, &dest, me(), &gateway, None).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), bytes, "the Enclave's file, readable now, is not what is published");
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(publish_system_backend(l, &dest, me(), &gateway, None).unwrap().1.is_some());
        assert_eq!(mode(), 0o644, "a loosened file is written back root's alone");
        std::fs::remove_file(&dest).unwrap();
        std::os::unix::fs::symlink(decoy.join("backend.json"), &dest).unwrap();
        assert!(publish_system_backend(l, &dest, me(), &gateway, None).is_err(), "a link is refused, never followed");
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
            step_hook: vec![],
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

    #[test]
    fn an_enclave_that_enforces_never_ends_an_install_without_the_hook() {
        let enforces = adapter::executor_settings(
            "EKKA_OPENSHELL_EXECUTOR_STEP_GRANTS=off\n EKKA_OPENSHELL_EXECUTOR_STEP_GRANTS = enforce \n",
        );
        let file = Path::new("/x/enclave.env");
        // Removed now or by an install that did not finish, asked for and put off, or missing already.
        for hook in [Hook::Removed, Hook::KeptForNow, Hook::Never] {
            let e = hook_not_needed(hook, Some(&enforces), file).unwrap_err().to_string();
            assert!(e.contains("--step-hook on") && e.contains("/x/enclave.env"), "{hook:?}: {e}");
            for text in
                ["", "EKKA_OPENSHELL_EXECUTOR_STEP_GRANTS=off\n", "#EKKA_OPENSHELL_EXECUTOR_STEP_GRANTS=enforce\n"]
            {
                hook_not_needed(hook, Some(&adapter::executor_settings(text)), file).unwrap();
            }
            hook_not_needed(hook, None, file).unwrap();
        }
        hook_not_needed(Hook::There, Some(&enforces), file).unwrap();
    }

    #[test]
    fn a_hook_removal_is_kept_through_installs_that_do_not_ask_for_it() {
        let no = || false;
        let yes = || true;
        assert_eq!(hook_plan(None, false, false, no), Hook::Never);
        assert_eq!(hook_plan(Some(false), false, false, no), Hook::Never);
        assert_eq!(hook_plan(Some(false), true, false, yes), Hook::Removed);
        // The settings lost the hook in an install that did not finish: a plain one goes on under the same rule.
        assert_eq!(hook_plan(None, false, true, no), Hook::Removed);
        // It stopped before the settings changed: they still have the hook, and nothing is removed.
        assert_eq!(hook_plan(None, true, true, no), Hook::There);
        assert_eq!(hook_plan(Some(true), false, true, no), Hook::There);
        // No registration, and desks that need the hook when there is one again.
        assert_eq!(hook_plan(Some(false), true, false, no), Hook::KeptForNow);
    }
}
