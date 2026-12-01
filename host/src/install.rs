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
use crate::registration::{finish, gateway_action, GatewayAction, Launchd, Registration, RestartPending};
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
    fn start(&self) -> Result<()> {
        os::bootstrap(self.uid, LABEL_GATEWAY, &self.plist, false)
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

    let adapter_inputs = match (&adapter_staged, &enclave) {
        (Some(_), Some(e)) => {
            Some(AdapterInputs { node_id: e.node_id.clone(), govern_keys: adapter::fetch_govern_keys(origin)? })
        }
        (Some(_), None) => {
            out.pending.push("the backend adapter's configuration: it needs the enrolled Enclave's node id".into());
            None
        }
        _ => None,
    };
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

    println!("== what root owns");
    let dev = Owner { uid: user.uid, gid: user.gid };
    #[cfg(target_os = "linux")]
    let gateway = os::gateway_user().map(|g| Owner { uid: g.uid, gid: g.gid })?;
    #[cfg(target_os = "macos")]
    let gateway = dev;
    let owners = Owners { root: Owner { uid: 0, gid: 0 }, dev, gateway };
    // A Linux server's `ekka` is installed with the release, for every person and the Enclave alike.
    let ekka_program = cfg!(target_os = "linux").then(|| apply::EkkaProgram {
        path: ekka.clone(),
        sha256: ekka_sha256.clone(),
        owner_uid: if local.as_ref().is_some_and(|build| build.ekka.is_some()) { local_owner(&user) } else { 0 },
        bytes: None,
    });
    let plan = RootPlan {
        schema: PLAN_SCHEMA.into(),
        want: want.clone(),
        gateway_staged,
        adapter_staged: adapter_staged.filter(|_| adapter_inputs.is_some()),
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
    if check.changes.is_empty() {
        say("nothing root owns needs to change");
    } else {
        for c in &check.changes {
            say(format!("to do as root: {c}"));
        }
        out.changes.extend(root_step(&plan, &l, owners, &pins, &roots, server.map(|(lock, _)| lock))?);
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
    if let Some((held, _)) = server {
        crate::service_setup::publish_status(
            &held.dir,
            owners.root,
            &binding,
            &key.state,
            crate::gateway_setup::check(&l, owners).ok(),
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
    };
    // A restart (or stop) the root step asked for, now or in an earlier install that did not finish it.
    let marker = l.run_dir().join(crate::registration::RESTART_PENDING);
    let mut pending: Option<RestartPending> = read_pending(&marker, user.uid)?;
    let mut agents = vec![os::enclave_agent(&l, &inputs)];
    if registered {
        agents.push(os::gateway_agent(&l));
    } else {
        // Not registered, or not this installation's: never leave a gateway running on an old configuration.
        let launchd = GatewayLaunchd { uid: user.uid, plist: l.plist(LABEL_GATEWAY) };
        let stop = RestartPending::new(true, String::new());
        if os::service_state(user.uid, LABEL_GATEWAY).loaded || pending.is_some() {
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
    if plan.adapter.is_some() {
        agents.push(os::backend_agent(&l));
    }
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
        let started_with = read_executor_record(&record);
        let now = executor.as_ref().map(|e| e.digest.as_str());
        let loaded = os::service_state(user.uid, LABEL_ENCLAVE).loaded;
        let settings =
            server.map(|(held, _)| crate::service_setup::restart_needed(&held.dir, owners.root)).transpose()?.flatten();
        let restart_unit = changed[LABEL_ENCLAVE] || settings.is_some();
        match enclave_action(loaded, restart_unit, started_with.as_deref(), now) {
            EnclaveAction::Start => os::bootstrap(user.uid, LABEL_ENCLAVE, &l.plist(LABEL_ENCLAVE), restart_unit)?,
            EnclaveAction::Restart => {
                os::kickstart(user.uid, LABEL_ENCLAVE)?;
                out.changes.push("restarted the Enclave: its executor settings in enclave.env changed".into());
            }
            EnclaveAction::Keep => {}
        }
        let answers = wait_for_interceptor(&l.interceptor_socket(), Duration::from_secs(60));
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
            if let Err(e) = write_executor_record(&record, now) {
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
            let loaded = os::service_state(user.uid, LABEL_GATEWAY).loaded;
            match gateway_action(true, loaded, changed[LABEL_GATEWAY], pending.is_some()) {
                GatewayAction::Start => {
                    os::bootstrap(user.uid, LABEL_GATEWAY, &l.plist(LABEL_GATEWAY), changed[LABEL_GATEWAY])?;
                    if pending.is_some()
                        && wait_for("the gateway", Duration::from_secs(30), |_| {
                            os::service_state(user.uid, LABEL_GATEWAY).running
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
                    let again = changed[LABEL_BACKEND] || adapter_config_changed;
                    os::bootstrap(user.uid, LABEL_BACKEND, &l.plist(LABEL_BACKEND), again)?;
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
        os::record_installed_files(&written)?;
    }

    println!("== the gateway's one-time setup");
    match crate::gateway_setup::check(&l, owners) {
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
fn enclave_action(loaded: bool, plist_changed: bool, started_with: Option<&str>, now: Option<&str>) -> EnclaveAction {
    if !loaded || plist_changed {
        return EnclaveAction::Start;
    }
    match now {
        Some(n) if started_with != Some(n) => EnclaveAction::Restart,
        _ => EnclaveAction::Keep,
    }
}

/// The recorded digest, or `None` when there is none or it is not a digest.
fn read_executor_record(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let d = text.trim();
    crate::util::is_sha256_hex(d).then(|| d.to_string())
}

/// Writes the record whole: a new file beside it, 0600, renamed over it, so a link in its place is replaced rather
/// than followed.
fn write_executor_record(path: &Path, digest: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("sha256.new");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(format!("{digest}\n").as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(enclave_action(false, false, a, a), EnclaveAction::Start);
        assert_eq!(enclave_action(false, false, None, b), EnclaveAction::Start);
        assert_eq!(enclave_action(true, true, a, b), EnclaveAction::Start);
        // Running with what it started with: left alone.
        assert_eq!(enclave_action(true, false, a, a), EnclaveAction::Keep);
        // Running, and setup wrote new executor settings since: restarted.
        assert_eq!(enclave_action(true, false, a, b), EnclaveAction::Restart);
        // Running, started by an install that kept no record: restarted once.
        assert_eq!(enclave_action(true, false, None, a), EnclaveAction::Restart);
        // No enclave.env to read: nothing to compare, left alone.
        assert_eq!(enclave_action(true, false, a, None), EnclaveAction::Keep);
    }

    #[test]
    fn the_executor_record_round_trips_and_a_bad_one_is_no_record() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("enclave-executor.sha256");
        assert_eq!(read_executor_record(&p), None);
        let d = "c".repeat(64);
        write_executor_record(&p, &d).unwrap();
        assert_eq!(read_executor_record(&p).as_deref(), Some(d.as_str()));
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // A link in its place is replaced, never written through.
        let elsewhere = t.path().join("elsewhere");
        std::fs::write(&elsewhere, "keep").unwrap();
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &p).unwrap();
        write_executor_record(&p, &d).unwrap();
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "keep");
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_file());
        std::fs::write(&p, "not a digest\n").unwrap();
        assert_eq!(read_executor_record(&p), None);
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
}
