//! `status` and `doctor`: what this host observes, as versioned, secret-free JSON with a reason for each failure.
//!
//! `status` reads state: the binding, the release, the records, the folders, the certificates' files, the
//! services, the meter, the adapter's signing key (its public JWK and thumbprint, never the key), whether the
//! adapter's desk-pass sign-in is written (or why not), and whether the gateway's one-time setup read back what this
//! installation needs. `doctor` adds live probes that change nothing: the interceptor and the adapter answer
//! on their sockets, the gateway completes verified TLS for both its names and refuses a wrong one, the gateway
//! cannot be reached on this Mac's network address, its configuration has no unsafe setting, and the developer's
//! own XDG folders hold no gateway state. No value printed is a key, a token or a password: only paths, owners,
//! modes, public hashes, booleans and reasons.

use std::collections::HashSet;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::adapter;
use crate::adapter_key::{self, KeyState, PublicJwk};
use crate::apply::Owners;
use crate::binding::Binding;
use crate::fsx;
use crate::gateway_config;
use crate::local_build::{self, LocalBuild};
use crate::meter;
use crate::platform::os::{
    self, Layout, BUNDLE, CA_CERT, CA_KEY, GATEWAY_PORT, HEALTH_PORT, LABEL_BACKEND, LABEL_ENCLAVE, LABEL_GATEWAY,
    LEAF_KEY, LEAF_META,
};
use crate::records::{self, Ceiling};
use crate::release::{verify_binary, Pins};
use crate::runtime::docker::Docker;
use crate::tls::{self, LeafMeta, GATEWAY_DNS, GATEWAY_IP};

pub const STATUS_SCHEMA: &str = "ekka-desk-host.status/v1";
pub const DOCTOR_SCHEMA: &str = "ekka-desk-host.doctor/v1";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Check {
    pub id: &'static str,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<&'static str>,
}

fn pass(id: &'static str) -> Check {
    Check { id, ok: true, reason: None, warning: None }
}

fn fail(id: &'static str, reason: impl Into<String>) -> Check {
    Check { id, ok: false, reason: Some(reason.into()), warning: None }
}

fn from(id: &'static str, r: Result<(), String>) -> Check {
    match r {
        Ok(()) => pass(id),
        Err(e) => fail(id, e),
    }
}

#[derive(Debug, Serialize)]
pub struct Service {
    pub label: &'static str,
    pub loaded: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// A developer's local build in place of releases (dev only), as root recorded it: said loudly, never mistaken for
/// a release.
#[derive(Debug, Clone, Serialize)]
pub struct LocalBuildShown {
    pub notice: &'static str,
    pub source: &'static str,
    #[serde(flatten)]
    pub parts: LocalBuild,
}

impl LocalBuildShown {
    fn of(parts: LocalBuild) -> Self {
        LocalBuildShown { notice: local_build::LOUD, source: local_build::SOURCE, parts }
    }
    /// One loud line per replaced part, for people.
    pub fn lines(&self) -> Vec<String> {
        self.parts.lines()
    }
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub schema: &'static str,
    pub host_version: &'static str,
    pub ok: bool,
    /// Present only while a local build is installed (`install --local-build`, dev only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_build: Option<LocalBuildShown>,
    pub binding: Option<Binding>,
    pub release: String,
    pub adapter_pinned: bool,
    pub enclave_enrolled: bool,
    /// The adapter's signing key's public half, for registering the gateway (`adapter_public_jwk`); `None` unless
    /// the key is there and safe to use.
    pub adapter_public_jwk: Option<PublicJwk>,
    /// Its RFC 7638 thumbprint, as Govern names the registered key (`adapter_kid`).
    pub adapter_kid: Option<String>,
    /// The gateway's address as desks reach it and as a registration must name it (`gateway_endpoint`).
    pub gateway_endpoint: String,
    /// The gateway workspace desks live in (`gateway_workspace`).
    pub gateway_workspace: &'static str,
    /// The name clients verify the gateway's certificate by (`gateway_tls_domain`).
    pub gateway_tls_domain: &'static str,
    /// The class a registration of this machine must have (`gateway_class`): a Mac's is development, a server's
    /// production.
    pub gateway_class: &'static str,
    pub services: Vec<Service>,
    /// The gateway's one-time setup (`gateway-setup`): ok when the last setup read back what this installation needs.
    pub bootstrap: Check,
    /// The people the gateway's workspace last read back as members (`person/{user}`, sorted): Govern's grants when
    /// setup ran, or when `gateway-access` last applied them; empty until setup finished.
    pub gateway_people: Vec<String>,
    /// The revision of Govern's access the gateway last read back exactly (`gateway-access`), for this installation;
    /// none before the first. After a restart the Enclave compares it with Govern's current revision.
    pub gateway_access_revision: Option<u64>,
    /// The organization's own provider profiles (from `profiles::ORG_DIR`), whatever the last setup came to: by name,
    /// the SHA-256 of each file, and where each stands at the gateway (loaded, differs, waiting, leaving).
    pub organization_profiles: Vec<crate::profiles::OrgRecord>,
    /// Said plainly: a developer's Mac gives a desk no CPU or memory limit of its own in this release.
    pub desk_limits: String,
    pub checks: Vec<Check>,
}

#[derive(Debug, Serialize)]
pub struct Doctor {
    pub schema: &'static str,
    pub host_version: &'static str,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_build: Option<LocalBuildShown>,
    pub desk_limits: String,
    pub checks: Vec<Check>,
}

fn mode_of(p: &Path) -> Result<(u32, u32), String> {
    let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok((m.uid(), m.permissions().mode() & 0o7777))
}

fn expect(p: &Path, uid: u32, mode: u32) -> Result<(), String> {
    let (u, m) = mode_of(p)?;
    if u != uid || m != mode {
        return Err(format!("{} is uid {u} mode {m:o}; it must be uid {uid} mode {mode:o}", p.display()));
    }
    Ok(())
}

fn check_binding(l: &Layout) -> (Check, Option<Binding>) {
    match Binding::read(&l.binding()) {
        Ok(Some(b)) => match expect(&l.binding(), 0, 0o644) {
            Ok(()) if b.uid == l.uid => (pass("binding"), Some(b)),
            Ok(()) => (
                fail(
                    "binding",
                    format!(
                        "this {m}'s desk host is installed for uid {}, not {} (one per {m})",
                        b.uid,
                        l.uid,
                        m = crate::platform::os::MACHINE
                    ),
                ),
                Some(b),
            ),
            Err(e) => (fail("binding", e), Some(b)),
        },
        Ok(None) => (fail("binding", "not installed: run ekka-desk-host install"), None),
        Err(e) => (fail("binding", e.reason), None),
    }
}

/// The current release: this host's, root's, with every program it is named for (`Pins::release_id`) in its `bin`,
/// each matching its pin.
fn check_release(l: &Layout, pins: &Pins, root: u32) -> Check {
    let want = format!("releases/{}", pins.release_id());
    // A Linux server's release also names its `ekka` (`<release>-<ekka sha256 prefix>`).
    let release = match std::fs::read_link(l.opt().join("current")) {
        Ok(t) if t == Path::new(&want) => pins.release_id(),
        Ok(t) if cfg!(target_os = "linux") && t.to_string_lossy().starts_with(&format!("{want}-")) => {
            t.to_string_lossy().trim_start_matches("releases/").to_string()
        }
        Ok(t) => return fail("release", format!("current is {}, not {want}", t.display())),
        Err(_) => return fail("release", "no current release"),
    };
    if let Err(e) = expect(&l.opt(), root, 0o755) {
        return fail("release", e);
    }
    let mut programs = vec![&pins.gateway];
    programs.extend(pins.adapter.as_ref());
    for p in programs {
        let path = l.release_dir(&release).join("bin").join(&p.binary);
        if let Err(e) = expect(&path, root, 0o755) {
            return fail("release", e);
        }
        match std::fs::read(&path) {
            Ok(b) => {
                if let Err(e) = verify_binary(p, &b) {
                    return fail("release", e.reason);
                }
            }
            Err(e) => return fail("release", format!("{}: {e}", path.display())),
        }
    }
    pass("release")
}

/// The local build root recorded beside the records, if any.
fn local_marker(l: &Layout, root_uid: u32) -> std::result::Result<Option<LocalBuild>, String> {
    let dir = match fsx::walk_trusted(&l.records(), &l.top, root_uid, None).map_err(|e| e.reason)? {
        fsx::Walk::Found(fd, _) => fd,
        fsx::Walk::Missing(_) => return Ok(None),
    };
    local_build::read_marker(fsx::read_at(&dir, local_build::MARKER, 64 * 1024).map_err(|e| e.reason)?)
}

/// The records as the runner reads them: a walk from `/` that refuses links, root-owned, nobody else may write.
fn check_records(l: &Layout, pins: &Pins, local: Option<&LocalBuild>, root: u32) -> Check {
    from(
        "records",
        (|| {
            let dir = fsx::open_trusted_dir(&l.records(), &l.top, 0, None).map_err(|e| e.reason)?;
            for name in [records::BASELINE, records::CEILING] {
                expect(&l.records().join(name), 0, 0o644)?;
            }
            let baseline = fsx::read_at(&dir, records::BASELINE, 1 << 20).map_err(|e| e.reason)?.unwrap_or_default();
            if baseline != records::baseline_bytes().map_err(|e| e.reason)? {
                return Err("baseline-policy.json is not this release's reviewed baseline".into());
            }
            let ceiling = fsx::read_at(&dir, records::CEILING, 64 * 1024).map_err(|e| e.reason)?.unwrap_or_default();
            let c: Ceiling = serde_json::from_slice(&ceiling).map_err(|e| format!("provider-ceiling.json: {e}"))?;
            c.check().map_err(|e| e.reason)?;
            let org = crate::profiles::read_org(&l.top, &l.org_profiles(), root).map_err(|e| e.reason)?;
            if c != records::ceiling(&org, c.resources).map_err(|e| e.reason)? {
                return Err(format!(
                    "provider-ceiling.json does not name exactly this release's profiles and the organization's own \
                     in {}: run install again",
                    crate::profiles::ORG_DIR
                ));
            }
            // The desk image only by a published, pinned digest, under either id Docker reports for it (or a dev
            // local build's id); without one, desks wait.
            let allowed = records::allowed_images(pins.desk_image.as_ref(), local).map_err(|e| e.reason)?;
            match (fsx::read_at(&dir, records::IMAGE, 4096).map_err(|e| e.reason)?, allowed.is_empty()) {
                (None, true) => return Err(no_image_pinned()),
                (Some(_), true) => return Err("desk-image.json names an image this release did not pin".into()),
                (None, false) => return Err("desk-image.json is missing: run install again".into()),
                (Some(have), false) => {
                    expect(&l.records().join(records::IMAGE), 0, 0o644)?;
                    if !allowed.contains(&have) {
                        return Err(
                            "desk-image.json is not the pinned published desk image, nor the local build's".into()
                        );
                    }
                }
            }
            Ok(())
        })(),
    )
}

fn check_folders(l: &Layout, owners: Owners) -> Check {
    from(
        "folders",
        (|| {
            expect(&l.d(), 0, 0o755)?;
            for p in [l.enclave_home(), l.backend_dir(), l.run_dir(), l.backend_socket_dir(), l.permits_dir()] {
                expect(&p, l.uid, 0o700)?;
            }
            expect(&l.gateway_dir(), owners.gateway.uid, 0o700)?;
            if l.interceptor_dir() != l.run_dir() {
                expect(&l.interceptor_dir(), l.uid, 0o750)?;
                let g = std::fs::symlink_metadata(l.interceptor_dir()).map_err(|e| e.to_string())?.gid();
                if g != owners.gateway.gid {
                    return Err(format!("{} must have the gateway's group", l.interceptor_dir().display()));
                }
            }
            Ok(())
        })(),
    )
}

fn check_tls(l: &Layout, owners: Owners) -> Check {
    from(
        "certificates",
        (|| {
            let t = l.tls_dir();
            expect(&t.join(CA_KEY), 0, 0o600)?;
            if let Some(why) = crate::acl::unsafe_grant_path(&t.join(CA_KEY), crate::acl::Guard::ReadsAndWrites)
                .map_err(|e| e.reason)?
            {
                return Err(format!("{}: {why}; run install --rotate-ca", t.join(CA_KEY).display()));
            }
            expect(&t.join(CA_CERT), 0, 0o644)?;
            expect(&t.join(LEAF_KEY), owners.gateway.uid, 0o600)?;
            expect(&t.join(BUNDLE), 0, 0o644)?;
            let ca = std::fs::read(t.join(CA_CERT)).map_err(|e| e.to_string())?;
            let meta: Option<LeafMeta> =
                std::fs::read(t.join(LEAF_META)).ok().and_then(|m| serde_json::from_slice(&m).ok());
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
            if LeafMeta::needs_renewal(meta.as_ref(), &ca, now) {
                return Err(
                    "the gateway certificate is missing, near its end, or not from this CA: run install again".into()
                );
            }
            // The step hook's, when it is on.
            if std::fs::symlink_metadata(t.join(tls::STEP_HOOK_META)).is_ok() {
                expect(&t.join(tls::STEP_HOOK_META), 0, 0o644)?;
                expect(&t.join(tls::STEP_HOOK_KEY), owners.dev.uid, 0o600)?;
                expect(&t.join(tls::STEP_HOOK_CERT), 0, 0o644)?;
                let meta: Option<LeafMeta> =
                    std::fs::read(t.join(tls::STEP_HOOK_META)).ok().and_then(|m| serde_json::from_slice(&m).ok());
                if LeafMeta::needs_renewal(meta.as_ref(), &ca, now) {
                    return Err(
                        "the step hook's certificate is near its end or not from this CA: run install again".into()
                    );
                }
            }
            Ok(())
        })(),
    )
}

fn check_gateway_config(l: &Layout, binding: Option<&Binding>) -> Check {
    from(
        "gateway_config",
        (|| {
            if std::fs::symlink_metadata(l.gateway_toml()).is_err() {
                return Err("waiting: the gateway is not registered for this installation yet".into());
            }
            expect(&l.gateway_toml(), 0, 0o644)?;
            let record = l.d().join(crate::registration::RECORD);
            expect(&record, 0, 0o644)?;
            let r: crate::registration::Record =
                serde_json::from_slice(&std::fs::read(&record).map_err(|e| e.to_string())?)
                    .map_err(|_| "the gateway's registration record is unreadable".to_string())?;
            let ours = binding.is_some_and(|b| {
                r.installation_id == b.installation_id
                    && crate::identity::issuer(&b.env, &b.org).is_ok_and(|i| i == r.issuer)
            });
            if !ours {
                return Err("the gateway's registration is not this installation's".into());
            }
            let text = std::fs::read_to_string(l.gateway_toml()).map_err(|e| e.to_string())?;
            let found = gateway_config::findings_of_text(&text);
            if found.is_empty() {
                Ok(())
            } else {
                Err(found.join("; "))
            }
        })(),
    )
}

fn services(l: &Layout, pins: &Pins, server: bool) -> Vec<Service> {
    let mut labels = vec![LABEL_ENCLAVE, LABEL_GATEWAY];
    if server || pins.adapter.is_some() {
        labels.push(LABEL_BACKEND);
    }
    labels
        .into_iter()
        .map(|label| {
            let s = os::service_state(l.uid, label);
            Service { label, loaded: s.loaded, running: s.running && (!server || s.pid.is_some()), pid: s.pid }
        })
        .collect()
}

fn check_socket(id: &'static str, p: &Path, uid: u32, gid: Option<u32>, mode: u32) -> Check {
    from(
        id,
        (|| {
            let m = std::fs::symlink_metadata(p)
                .map_err(|_| format!("{} does not exist (is its service running?)", p.display()))?;
            if !m.file_type().is_socket() {
                return Err(format!("{} is not a socket", p.display()));
            }
            if let Some(gid) = gid {
                if m.gid() != gid {
                    return Err(format!("{} must have group {gid}. Restart its service.", p.display()));
                }
            }
            if m.uid() != uid || m.permissions().mode() & 0o777 != mode {
                return Err(format!("{} must be owned by uid {uid} with mode {mode:o}", p.display()));
            }
            Ok(())
        })(),
    )
}

pub(crate) fn socket_answers(path: &Path, limit: Duration) -> Result<(), String> {
    let connect = || -> std::io::Result<()> {
        let address = socket2::SockAddr::unix(path)?;
        let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
        socket.connect_timeout(&address, limit.min(Duration::from_secs(1)))?;
        socket.peer_addr()?;
        Ok(())
    };
    connect().map_err(|e| format!("{} does not accept connections: {e}. Check its service.", path.display()))
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The meter: running, sealed as this release makes it, no TTY, and its newest sample fresh and complete.
pub fn check_meter(docker: &Docker, pins: &Pins) -> Check {
    from(
        "meter",
        (|| {
            let c =
                docker.container(meter::NAME).map_err(|e| e.reason)?.ok_or("the meter is not there: run install")?;
            if c["State"]["Running"].as_bool() != Some(true) {
                return Err("the meter is not running".into());
            }
            let diff = meter::differences(&c, &pins.meter_image);
            if !diff.is_empty() {
                return Err(format!("the meter is not this release's: {}", diff.join(", ")));
            }
            let lines = docker.stdout_tail(meter::NAME, meter::READER_LINES).map_err(|e| e.reason)?;
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            let s = meter::newest_sample(&refs)?;
            if !s.errors.is_empty() {
                return Err(format!("the meter cannot read {}", s.errors.join(", ")));
            }
            meter::fresh(s.unix_seconds, now_secs())
        })(),
    )
}

fn docker_access(result: crate::error::Result<Option<&'static str>>) -> Check {
    match result {
        Ok(warning) => Check { warning, ..pass("docker_socket") },
        Err(e) => fail("docker_socket", e.reason),
    }
}

fn check_docker(docker: &Docker) -> Check {
    from(
        "docker",
        (|| {
            // On a server only root and the gateway's own user may reach Docker. The Enclave's user (the only other
            // one status runs as there) cannot, by design: say so, rather than tell it to start a running Docker.
            #[cfg(target_os = "linux")]
            if rustix::process::geteuid().as_raw() != 0 {
                return Err(
                    "not checked: only root and the gateway's user may reach Docker on this server; sudo ekka-desk-host \
                     status checks it"
                        .to_string(),
                );
            }
            let i = docker.info().map_err(|e| e.reason)?;
            let arch = crate::runtime::docker::ENGINE_ARCH;
            if i.os_type != "linux" || i.arch != arch {
                return Err(format!("Docker is {}/{}, not linux/{arch}", i.os_type, i.arch));
            }
            Ok(())
        })(),
    )
}

/// The program itself: the root-owned copy at its fixed path, the only one that may ask for root.
fn check_host_binary() -> Check {
    from(
        "host_binary",
        std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| {
            os::trusted_self(&exe, Path::new(os::HOST_BINARY), Path::new("/"), 0).map_err(|e| e.reason)
        }),
    )
}

/// The adapter's signing key: there, the developer's alone (0600), and an ES256 key.
fn check_adapter_key(state: &KeyState) -> Check {
    match state {
        KeyState::Usable { .. } => pass("adapter_key"),
        KeyState::NoFolder => fail("adapter_key", "not installed: run ekka-desk-host install"),
        KeyState::Absent => fail("adapter_key", "missing: run ekka-desk-host install, which makes it"),
        KeyState::NotUsed(why) => fail("adapter_key", format!("{why}; run install --rotate-adapter-key")),
    }
}

/// Whether the adapter's configuration carries the desk-pass sign-in for this installation, or why not.
fn check_adapter_signin(l: &Layout, pins: &Pins, binding: &Binding, key: &KeyState) -> Check {
    from(
        "adapter_signin",
        (|| {
            let text = match std::fs::read(l.adapter_config()) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(if pins.adapter.is_none() {
                        no_adapter_pinned_no_config()
                    } else {
                        "waiting: the adapter's configuration is not written; it needs the enrolled Enclave".to_string()
                    })
                }
                Err(e) => return Err(format!("{}: {e}", l.adapter_config().display())),
            };
            let cfg: serde_json::Value =
                serde_json::from_slice(&text).map_err(|_| format!("{} is not JSON", l.adapter_config().display()))?;
            let signin = &cfg["backend_gateway"]["signin"];
            if signin.is_null() {
                // Why root left it out, from what this side can see; install says it exactly.
                crate::release::adapter_signin(pins)?;
                if key.kid().is_none() {
                    return Err(
                        "this installation's adapter key is missing or not safe to use (see adapter_key)".into()
                    );
                }
                if std::fs::symlink_metadata(l.d().join(crate::registration::RECORD)).is_err() {
                    return Err("waiting: the gateway is not registered for this installation yet".into());
                }
                return Err("not written: Govern registered another adapter key than this one, or install has not run                             since the registration; run install again, it says which"
                    .into());
            }
            let want_key = l.backend_dir().join(adapter_key::KEY_FILE).display().to_string();
            let ours = signin["mode"] == adapter::SIGNIN_MODE
                && signin["installation_id"] == binding.installation_id.as_str()
                && signin["key_path"] == want_key.as_str();
            if !ours {
                return Err("the adapter's sign-in is not this installation's; run install again".into());
            }
            if key.kid().is_none() {
                return Err(
                    "the adapter's sign-in names a key that is missing or not safe to use (see adapter_key)".into()
                );
            }
            Ok(())
        })(),
    )
}

/// The status of this Mac's desk host for the developer `l.uid`.
pub fn status(l: &Layout, pins: &Pins, env: Option<&str>) -> Status {
    let dev = crate::fsx::Owner { uid: l.uid, gid: os::user_by_uid(l.uid).map(|u| u.gid).unwrap_or(u32::MAX) };
    // On a Linux server the gateway is its own user's; on a Mac it is the developer's.
    #[cfg(target_os = "linux")]
    let gateway = os::gateway_user()
        .map(|u| crate::fsx::Owner { uid: u.uid, gid: u.gid })
        .unwrap_or(crate::fsx::Owner { uid: u32::MAX, gid: u32::MAX });
    #[cfg(target_os = "macos")]
    let gateway = dev;
    let owners = Owners { root: crate::fsx::Owner { uid: 0, gid: 0 }, dev, gateway };
    status_with(l, pins, env, owners)
}

/// `status`, with who owns what given (root is uid 0 on a real install; tests own everything themselves).
pub fn status_with(l: &Layout, pins: &Pins, env: Option<&str>, owners: Owners) -> Status {
    status_for(l, pins, env, owners, cfg!(target_os = "linux"))
}

fn status_for(l: &Layout, pins: &Pins, env: Option<&str>, owners: Owners, server: bool) -> Status {
    let (b, binding) = check_binding(l);
    let mut checks = vec![check_host_binary(), b];
    let local = match local_marker(l, owners.root.uid) {
        Ok(local) => local,
        Err(why) => {
            checks.push(fail("local_build", why));
            None
        }
    };
    let pins = &pins.with_local(local.as_ref());
    if binding.is_some() {
        checks.extend([
            check_release(l, pins, owners.root.uid),
            check_records(l, pins, local.as_ref(), owners.root.uid),
            check_folders(l, owners),
            check_tls(l, owners),
            check_gateway_config(l, binding.as_ref()),
        ]);
    }
    let docker = Docker::new(&l.docker_socket());
    let vm = if server {
        let access = docker_access(crate::docker_install::socket_access(&l.docker_socket()));
        // Only connect after verifying the socket that would receive the request.
        let engine = if access.ok { check_docker(&docker) } else { fail("docker", "Check the Docker socket first.") };
        checks.extend([access, engine]);
        None
    } else {
        let vm = docker.info().ok().map(|i| (i.cpus, i.memory_bytes >> 20));
        checks.push(check_docker(&docker));
        checks.push(check_meter(&docker, pins));
        vm
    };
    let env = env.or(binding.as_ref().map(|b| b.env.as_str())).unwrap_or("prod");
    let enrolled = adapter::read_enclave_values(&adapter::enclave_env_path(l, env)).ok().flatten();
    if let (Some(e), Some(b)) = (&enrolled, &binding) {
        if e.tenant_id != b.org {
            checks.push(fail("enclave", "the Enclave is enrolled in another organization than this host is bound to"));
        }
    }
    if server {
        checks.push(from(
            "server_setup",
            crate::server_ready::check(l, owners.root, binding.as_ref(), enrolled.as_ref()).map_err(|e| e.reason),
        ));
    }
    let services = services(l, pins, server);
    let stopped: Vec<&str> = services.iter().filter(|s| !s.running).map(|s| s.label).collect();
    checks.push(if stopped.is_empty() {
        pass("services")
    } else {
        fail(
            "services",
            format!("not running: {}. Inspect the service logs and restart the stopped services.", stopped.join(", ")),
        )
    });
    if server {
        checks.extend(live_checks(l, true, true, Some((owners.gateway.gid, owners.dev.gid))));
        let pid = services.iter().find(|s| s.label == LABEL_GATEWAY && s.running).and_then(|s| s.pid);
        checks.push(from("gateway_loopback_only", server_listeners(pid)));
    }
    let key = adapter_key::inspect(l, owners);
    if let Some(b) = &binding {
        checks.push(check_adapter_key(&key));
        checks.push(check_adapter_signin(l, pins, b, &key));
    }
    // An adapter with a configuration runs as a service, on a server and on a Mac alike: current only on its files
    // as they are now. Install's start records are root's on a server and the developer's on a Mac.
    // Whether or not this release pins one: a local build's adapter left behind still runs on its configuration.
    if std::fs::symlink_metadata(l.adapter_config()).is_ok() {
        let owner = if server { owners.root.uid } else { owners.dev.uid };
        checks.push(from("adapter_current", adapter_current(l, key.kid(), owner)));
    }
    let setup = crate::gateway_setup::check(l, owners);
    let bootstrap = from("bootstrap", setup.as_ref().map(|_| ()).map_err(Clone::clone));
    let gateway_people = setup.map(|r| r.people).unwrap_or_default();
    let gateway_access_revision = crate::gateway_access::applied(l, owners)
        .ok()
        .flatten()
        .filter(|r| !r.needs_apply && binding.as_ref().is_some_and(|b| b.installation_id == r.installation_id))
        .map(|r| r.revision);
    let organization_profiles = crate::gateway_setup::organization(l, owners);
    let ok = checks.iter().all(|c| c.ok) && bootstrap.ok;
    Status {
        schema: STATUS_SCHEMA,
        host_version: env!("CARGO_PKG_VERSION"),
        ok,
        local_build: local.map(LocalBuildShown::of),
        binding,
        release: pins.release_id(),
        adapter_pinned: pins.adapter.is_some(),
        enclave_enrolled: enrolled.is_some(),
        adapter_public_jwk: key.jwk().cloned(),
        adapter_kid: key.kid().map(str::to_string),
        gateway_endpoint: crate::registration::gateway_endpoint(),
        gateway_workspace: crate::registration::GATEWAY_WORKSPACE,
        gateway_tls_domain: crate::registration::GATEWAY_TLS_DOMAIN,
        gateway_class: crate::registration::GATEWAY_CLASS,
        services,
        bootstrap,
        gateway_people,
        gateway_access_revision,
        organization_profiles,
        desk_limits: desk_limits_line(l, vm),
        checks,
    }
}

/// What bounds one desk: on a Mac, Docker Desktop's VM (no limit of its own in this release); on a server, the
/// ceiling install wrote into the records.
fn desk_limits_line(l: &Layout, vm: Option<(u64, u64)>) -> String {
    if cfg!(target_os = "macos") {
        return crate::install::no_desk_limits(vm);
    }
    let ceiling = std::fs::read(l.records().join(crate::records::CEILING))
        .ok()
        .and_then(|b| serde_json::from_slice::<crate::records::Ceiling>(&b).ok());
    match ceiling.and_then(|c| c.resources) {
        Some(r) => {
            format!("each desk may use at most {} millicores and {} MiB", r.max_cpu_millicores, r.max_memory_mib)
        }
        None => "no desk limit is written yet: run sudo ekka-desk-host install".into(),
    }
}

/// This Mac's address on its network, if it has one (no packet is sent).
fn lan_ipv4() -> Option<std::net::IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Everything `status` checks, and the live probes.
pub fn doctor(l: &Layout, pins: &Pins) -> Doctor {
    doctor_from(l, pins, status(l, pins, None), cfg!(target_os = "linux"))
}

fn doctor_from(l: &Layout, pins: &Pins, s: Status, server: bool) -> Doctor {
    let desk_limits = s.desk_limits.clone();
    let local_build = s.local_build.clone();
    let mut checks = s.checks;
    if server {
        checks.push(s.bootstrap);
    } else {
        let pins = pins.with_local(local_build.as_ref().map(|lb| &lb.parts));
        checks.extend(live_checks(l, pins.adapter.is_some(), false, None));
    }
    checks.push(from("gateway_state_in_d", {
        let found: Vec<String> = l
            .default_xdg_gateway_dirs()
            .into_iter()
            .flat_map(|d| std::fs::read_dir(&d).into_iter().flatten().flatten().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "db" || x == "sqlite"))
            .map(|p| p.display().to_string())
            .collect();
        if found.is_empty() {
            Ok(())
        } else {
            Err(format!("gateway state outside D: {}", found.join(", ")))
        }
    }));
    let ok = checks.iter().all(|c| c.ok);
    Doctor { schema: DOCTOR_SCHEMA, host_version: env!("CARGO_PKG_VERSION"), ok, local_build, desk_limits, checks }
}

/// Whether the running adapter started on what it reads only at start, as it is now (`adapter::started_digest`:
/// its service file, configuration, release, CA, trust bundle and signing key), so an answering socket alone says
/// nothing about which ones it runs on. Install records them once a new adapter runs; `owner` wrote the record.
pub(crate) fn adapter_current(l: &Layout, key_kid: Option<&str>, owner: u32) -> std::result::Result<(), String> {
    let now = crate::adapter::started_digest(l, key_kid)
        .ok_or("cannot read the adapter's service file, configuration, release, CA or trust bundle")?;
    match crate::install::read_digest_record(&l.adapter_started_record(), owner) {
        Some(started) if started == now => Ok(()),
        _ => Err("the adapter has not been restarted since what it reads at start changed. Run install again: it \
                  restarts the adapter"
            .into()),
    }
}

fn live_checks(l: &Layout, adapter: bool, server: bool, groups: Option<(u32, u32)>) -> Vec<Check> {
    let mut checks = Vec::new();
    // The interceptor's socket is shared with the gateway's group on a Linux server (0660); every other is 0600.
    let interceptor_mode = if l.interceptor_dir() == l.run_dir() { 0o600 } else { 0o660 };
    checks.push(check_socket(
        "interceptor_socket",
        &l.interceptor_socket(),
        l.uid,
        groups.map(|g| g.0),
        interceptor_mode,
    ));
    checks.push(from("interceptor_answers", socket_answers(&l.interceptor_socket(), Duration::from_secs(1))));
    if adapter {
        for (id, path) in [("adapter_socket", l.adapter_socket()), ("claim_socket", l.claim_socket())] {
            let metadata = check_socket(id, &path, l.uid, groups.map(|g| g.1), 0o600);
            checks.push(if metadata.ok { from(id, socket_answers(&path, Duration::from_secs(1))) } else { metadata });
        }
    }
    let gw = SocketAddr::from((GATEWAY_IP, GATEWAY_PORT));
    let ca = std::fs::read(l.tls_dir().join(CA_CERT))
        .map_err(|e| format!("Cannot read the gateway CA: {e}. Restore the installation CA."));
    let mut names = Vec::new();
    for (id, name) in [
        ("gateway_tls_name", GATEWAY_DNS),
        ("gateway_tls_ip", "127.0.0.1"),
        ("gateway_tls_wrong_name", "wrong-name.invalid"),
    ] {
        let result = ca.as_ref().map_err(Clone::clone).and_then(|ca| {
            let probe =
                if id == "gateway_tls_wrong_name" { tls::probe_wrong_name(gw, ca) } else { tls::probe(gw, name, ca) };
            probe.map_err(|e| format!("{}. Check the gateway service and its certificate.", e.reason))
        });
        names.push(from(id, result));
    }
    // The step hook, when it is on: it answers with this installation's certificate. Whether a desk's requests reach
    // it is the Enclave's to say, from the calls it has seen.
    if std::fs::symlink_metadata(l.tls_dir().join(tls::STEP_HOOK_META)).is_ok() {
        let at = SocketAddr::from((GATEWAY_IP, tls::STEP_HOOK_PORT));
        let answers = ca.as_ref().map_err(Clone::clone).and_then(|ca| {
            tls::probe(at, "127.0.0.1", ca)
                .map_err(|e| format!("{}. Check the Enclave: it serves the step hook.", e.reason))
        });
        checks.push(from("step_hook", answers));
    }
    checks.push(from("gateway_tls", names.iter().find_map(|c| c.reason.clone()).map_or(Ok(()), Err)));
    if server {
        checks.extend(names);
    }
    if !server {
        let result = match lan_ipv4() {
            None => Ok(()),
            Some(ip) => match TcpStream::connect_timeout(&SocketAddr::new(ip, GATEWAY_PORT), Duration::from_secs(1)) {
                Ok(_) => Err(gateway_on_network(&ip.to_string())),
                Err(_) => Ok(()),
            },
        };
        checks.push(from("gateway_loopback_only", result));
    }
    checks
}

fn server_listeners(pid: Option<u32>) -> Result<(), String> {
    let pid = pid.ok_or("Cannot identify the gateway process. Check and start the gateway service.")?;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map_err(listener_owner_error)?;
    let mut owned = HashSet::new();
    for entry in fds {
        let path = entry.map_err(listener_owner_error)?.path();
        let link = match std::fs::read_link(path) {
            Ok(link) => link,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue, // descriptor closed
            Err(e) => return Err(listener_owner_error(e)),
        };
        if let Some(inode) = link.to_str().and_then(|s| s.strip_prefix("socket:[")).and_then(|s| s.strip_suffix(']')) {
            owned.insert(inode.parse::<u64>().map_err(|_| "Cannot read the gateway socket inode. Check /proc.")?);
        }
    }
    let out = crate::platform::system_command("/usr/bin/ss")
        .args(["-H", "-O", "-lnte"])
        .output()
        .map_err(|e| format!("Cannot inspect TCP listeners: {e}. Install iproute2."))?;
    if !out.status.success() {
        return Err("Cannot inspect TCP listeners. Check ss -lnte on the server.".into());
    }
    loopback_listeners(&String::from_utf8_lossy(&out.stdout), &owned)
}

fn listener_owner_error(e: std::io::Error) -> String {
    format!("Cannot inspect the gateway's socket ownership: {e}. Check the gateway service and run the check as root.")
}

fn loopback_listeners(rows: &str, owned: &HashSet<u64>) -> Result<(), String> {
    let mut seen = Vec::new();
    for row in rows.lines() {
        let mut fields = row.split_whitespace();
        let address = fields.nth(3).unwrap_or("");
        let inode = fields
            .find_map(|f| f.strip_prefix("ino:"))
            .and_then(|n| n.parse().ok())
            .ok_or("Cannot identify a TCP listener. Check ss -lnte on the server.")?;
        let port = address
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .ok_or("Cannot read a TCP listener address. Check ss -lnte on the server.")?;
        let expected = [GATEWAY_PORT, HEALTH_PORT].contains(&port);
        if !owned.contains(&inode) && !expected {
            continue;
        }
        if !address.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_loopback()) {
            return Err(format!("Unexpected TCP listener {address}. Bind the gateway only to loopback and check other services on its ports."));
        }
        if owned.contains(&inode) && expected {
            seen.push(port);
        }
    }
    for port in [GATEWAY_PORT, HEALTH_PORT] {
        if !seen.contains(&port) {
            return Err(format!(
                "The gateway does not own a loopback listener on port {port}. Check and restart the gateway service."
            ));
        }
    }
    Ok(())
}

/// What doctor says when the gateway answers on this machine's network address instead of only on 127.0.0.1.
pub(crate) fn gateway_on_network(ip: &str) -> String {
    format!("the gateway answers on this {}'s network address {ip}", crate::platform::os::MACHINE)
}

/// What status says while no desk image is pinned for this kind of machine.
pub(crate) fn no_image_pinned() -> String {
    format!("waiting: no published desk image is pinned for a {} yet; desks wait, closed", crate::platform::os::MACHINE)
}

/// What status says while no adapter is pinned for this kind of machine, so it has no configuration.
pub(crate) fn no_adapter_pinned_no_config() -> String {
    format!(
        "waiting: no backend adapter is pinned for a {} in this release, so it has no configuration",
        crate::platform::os::MACHINE
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::{root_apply, tests as apply_tests, Ctx};

    #[test]
    fn gateway_owns_both_expected_listeners_and_only_binds_loopback() {
        let listener = |addr: &str, inode| format!("LISTEN 0 128 {addr} *:* uid:999 ino:{inode} sk:1\n");
        let owned = HashSet::from([42, 43, 44]);
        let check = |s: &str| loopback_listeners(s, &owned);
        let api = listener("127.0.0.1:8080", 42);
        let local = api.clone() + &listener("[::1]:8081", 43);
        assert!(check(&(local.clone() + &listener("127.0.0.1:9000", 44) + &listener("*:22", 123))).is_ok());
        assert!(check(&(api + &listener("[::1]:8081", 420))).is_err());
        for port in [8080, 8081, 9000] {
            for ip in ["0.0.0.0", "*", "[::]", "10.0.0.9", "[2001:db8::3]"] {
                assert!(check(&(local.clone() + &listener(&format!("{ip}:{port}"), 44))).is_err());
            }
        }
        assert!(check(&(local.clone() + &listener("0.0.0.0:8080", 123))).is_err());
        assert!(check(&(local + &listener("bad", 42))).is_err());
        assert!(check("").is_err());
        assert!(server_listeners(None).is_err());
    }

    /// The adapter reads its unit file, configuration and release only when it starts. Status calls it current only
    /// while install's record of what it last started on matches them, so an answering socket alone is not enough.
    #[test]
    fn an_adapter_is_current_only_while_it_runs_on_its_files_as_they_are() {
        let mut r = apply_tests::rig();
        apply_tests::with_adapter(&mut r, "0.3.0");
        let owners = apply_tests::owners();
        root_apply(&r.plan, &r.layout, owners, &r.pins, &r.roots, &mut Ctx::apply()).unwrap();
        let l = &r.layout;
        let me = owners.root.uid;
        // No signing key in this rig, so status reads none: the record is made the same way.
        let kid: Option<String> = None;
        let current = |kid: &Option<String>| adapter_current(l, kid.as_deref(), me);
        let unit = l.plist(LABEL_BACKEND);
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(&unit, "the adapter's unit").unwrap();
        std::fs::create_dir_all(l.run_dir()).unwrap();
        assert!(current(&kid).unwrap_err().contains("Run install again"), "no record yet");
        let started_on = crate::adapter::started_digest(l, kid.as_deref()).unwrap();
        crate::install::write_digest_record(&l.adapter_started_record(), &started_on, 0o644).unwrap();
        assert_eq!(current(&kid), Ok(()));
        assert!(adapter_current(l, kid.as_deref(), me + 1).is_err(), "a record someone else wrote is none");
        // Plain status says the same, on a server and on a Mac.
        let s = status_for(l, &r.pins, None, owners, true);
        assert!(s.checks.iter().any(|c| c.id == "adapter_current" && c.ok), "{:?}", s.checks);

        // An install wrote a new file (a desk-pass sign-in, a rotated CA, ...), then stopped before restarting it.
        for (path, what) in [
            (l.adapter_config(), "a new configuration"),
            (unit.clone(), "a new unit file"),
            (l.tls_dir().join(CA_CERT), "a rotated CA"),
            (l.tls_dir().join(BUNDLE), "a new trust bundle"),
        ] {
            let was = std::fs::read(&path).unwrap();
            std::fs::write(&path, [&was[..], b" "].concat()).unwrap();
            assert!(current(&kid).is_err(), "{what}");
            let s = status_for(l, &r.pins, None, owners, true);
            assert!(s.checks.iter().any(|c| c.id == "adapter_current" && !c.ok), "{what}");
            std::fs::write(&path, &was).unwrap();
            assert_eq!(current(&kid), Ok(()), "{what} put back");
        }
        assert!(current(&Some("j".repeat(43))).is_err(), "a signing key it did not start with");
        let link = l.opt().join("current");
        let release = std::fs::read_link(&link).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("releases/another", &link).unwrap();
        assert!(current(&kid).is_err(), "a new release");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&release, &link).unwrap();
        assert_eq!(current(&kid), Ok(()));
        // A configured adapter is checked even when this release pins none (a local build's, left behind).
        r.pins.adapter = None;
        let s = status_for(l, &r.pins, None, owners, false);
        assert!(s.checks.iter().any(|c| c.id == "adapter_current"), "{:?}", s.checks);
    }

    #[test]
    fn server_commands_share_all_required_findings_even_without_an_adapter_pin() {
        let mut r = apply_tests::rig();
        r.pins.adapter = None;
        let s = status_for(&r.layout, &r.pins, None, apply_tests::owners(), true);
        assert_eq!(
            s.services.iter().map(|s| s.label).collect::<Vec<_>>(),
            [LABEL_ENCLAVE, LABEL_GATEWAY, LABEL_BACKEND]
        );
        for id in [
            "server_setup",
            "docker_socket",
            "services",
            "adapter_socket",
            "claim_socket",
            "interceptor_socket",
            "gateway_tls",
            "gateway_tls_ip",
            "gateway_tls_wrong_name",
            "gateway_loopback_only",
        ] {
            assert!(s.checks.iter().any(|c| c.id == id && !c.ok), "{id}");
        }
        let mut findings = s.checks.clone();
        findings.push(s.bootstrap.clone());
        let d = doctor_from(&r.layout, &r.pins, s, true);
        assert!(!d.ok);
        assert!(findings.iter().all(|c| d.checks.contains(c)));
        let json = serde_json::to_value(&d).unwrap();
        assert_eq!(json["checks"].as_array().unwrap().len(), d.checks.len());
    }

    #[test]
    fn other_docker_logins_warn_in_status_and_doctor_and_leave_install_ready() {
        let r = apply_tests::rig();
        let mut s = status_with(&r.layout, &r.pins, None, apply_tests::owners());
        s.bootstrap = pass("bootstrap");
        s.checks = vec![docker_access(Ok(Some(crate::docker_install::GROUP_WARNING)))];
        crate::install_ready(&s, &[]).unwrap();
        let status = serde_json::to_value(&s).unwrap();
        let d = doctor_from(&r.layout, &r.pins, s, true);
        assert!(d.ok);
        for report in [status, serde_json::to_value(d).unwrap()] {
            let check = &report["checks"][0];
            assert_eq!(check["ok"], true);
            assert_eq!(check["warning"], "other logins can control Docker on this server, including desks");
        }
    }

    #[test]
    fn install_shows_the_first_failure_and_requires_bootstrap_and_no_pending_work() {
        let r = apply_tests::rig();
        let mut s = status_with(&r.layout, &r.pins, None, apply_tests::owners());
        s.checks = vec![fail("first", "first remedy"), fail("second", "second remedy")];
        assert!(crate::install_ready(&s, &[]).unwrap_err().reason.contains("first remedy"));
        s.checks.clear();
        assert!(crate::install_ready(&s, &[]).unwrap_err().reason.contains("bootstrap"));
        s.bootstrap = pass("bootstrap");
        assert!(crate::install_ready(&s, &["waiting for setup".into()]).is_err());
        assert!(crate::install_ready(&s, &[]).is_ok());
        assert_eq!(crate::check_exit(false), std::process::ExitCode::FAILURE);
        assert_eq!(crate::check_exit(true), std::process::ExitCode::SUCCESS);
    }

    // The real check, not only its message: with no adapter pinned, a server is told about a server.
    #[test]
    fn the_adapter_check_names_the_machine_it_runs_on() {
        let t = tempfile::tempdir().unwrap();
        let l = Layout { top: t.path().to_path_buf(), uid: 501, home: t.path().join("home") };
        let mut pins = Pins::embedded().unwrap();
        pins.adapter = None;
        let b = Binding {
            schema: "ekka-desk-host.binding/v1".into(),
            installation_id: "00000000-0000-4000-8000-000000000000".into(),
            org: "00000000-0000-4000-8000-000000000001".into(),
            uid: 501,
            env: "dev".into(),
            profile: "server".into(),
            runtime: "docker-engine".into(),
        };
        let c = check_adapter_signin(&l, &pins, &b, &KeyState::Absent);
        let why = c.reason.unwrap();
        assert!(why.contains(&format!("for a {} in this release", os::MACHINE)), "{why}");
        #[cfg(target_os = "linux")]
        assert!(!why.contains("Mac"), "{why}");
    }

    #[test]
    fn status_of_a_mac_with_nothing_installed_says_so_with_a_reason() {
        let t = tempfile::tempdir().unwrap();
        let l = Layout { top: t.path().to_path_buf(), uid: 501, home: t.path().join("home") };
        let s = status(&l, &Pins::embedded().unwrap(), None);
        assert!(!s.ok);
        assert_eq!(s.schema, STATUS_SCHEMA);
        assert!(s.checks.iter().all(|c| c.ok || c.reason.is_some()), "every failure has a reason");
        let by_id = |id: &str| s.checks.iter().find(|c| c.id == id).unwrap();
        assert_eq!(by_id("binding").reason.as_deref(), Some("not installed: run ekka-desk-host install"));
        assert!(by_id("host_binary").reason.as_deref().unwrap().contains(os::HOST_BINARY));
        assert!(!s.bootstrap.ok && s.bootstrap.reason.as_deref().unwrap().starts_with("not done"), "{:?}", s.bootstrap);
        #[cfg(target_os = "macos")]
        {
            assert!(s.desk_limits.starts_with("desks on this Mac have no CPU or memory limit of their own"));
            assert!(s.desk_limits.contains("the room check still holds jobs when the VM is short of memory"));
        }
        #[cfg(target_os = "linux")]
        assert_eq!(s.desk_limits, "no desk limit is written yet: run sudo ekka-desk-host install");
    }

    #[test]
    fn the_status_of_an_installed_tree_names_each_failure_and_holds_no_secret() {
        let r = apply_tests::rig();
        root_apply(&r.plan, &r.layout, apply_tests::owners(), &r.pins, &r.roots, &mut Ctx::apply()).unwrap();
        let s = status(&r.layout, &r.pins, None);
        let json = serde_json::to_string(&s).unwrap();
        for secret in ["PRIVATE KEY", "BEGIN", "client_secret", "setup-pass"] {
            assert!(!json.contains(secret), "status must hold no secret ({secret})");
        }
        // Not root here, so every root-owned part is reported as not root's: each with a reason.
        let records = s.checks.iter().find(|c| c.id == "records").unwrap();
        assert!(!records.ok && records.reason.as_deref().unwrap().contains("uid 0"), "{records:?}");
        assert!(s.checks.iter().all(|c| c.ok || c.reason.as_deref().is_some_and(|r| !r.is_empty())));
    }

    #[test]
    fn status_shows_the_adapter_keys_public_half_and_why_the_sign_in_is_not_written() {
        let r = apply_tests::rig();
        root_apply(&r.plan, &r.layout, apply_tests::owners(), &r.pins, &r.roots, &mut Ctx::apply()).unwrap();
        let before = status_with(&r.layout, &r.pins, None, apply_tests::owners());
        let check = |s: &Status, id: &str| s.checks.iter().find(|c| c.id == id).cloned().unwrap();
        assert_eq!(
            check(&before, "adapter_key").reason.as_deref(),
            Some("missing: run ekka-desk-host install, which makes it")
        );
        assert_eq!(before.adapter_kid, None);
        let made = adapter_key::ensure(&r.layout, apply_tests::owners(), false, None).unwrap();
        let s = status_with(&r.layout, &r.pins, None, apply_tests::owners());
        assert!(check(&s, "adapter_key").ok);
        assert_eq!(s.adapter_kid.as_deref(), made.state.kid());
        let json: serde_json::Value = serde_json::to_value(&s).unwrap();
        let jwk = &json["adapter_public_jwk"];
        assert_eq!((jwk["kty"].as_str(), jwk["crv"].as_str()), (Some("EC"), Some("P-256")));
        assert_eq!(jwk.as_object().unwrap().len(), 4, "only kty, crv, x and y: never d");
        assert_eq!(json["adapter_kid"].as_str(), made.state.kid());
        // What `ekka desk setup` registers: the same values a registration is checked against.
        #[cfg(target_os = "macos")]
        let want = ("https://host.docker.internal:8080", "host.docker.internal", "development");
        #[cfg(target_os = "linux")]
        let want = ("https://127.0.0.1:8080", "localhost", "production");
        assert_eq!(json["gateway_endpoint"].as_str(), Some(want.0));
        assert_eq!(json["gateway_tls_domain"].as_str(), Some(want.1));
        assert_eq!(json["gateway_class"].as_str(), Some(want.2));
        assert_eq!(json["gateway_workspace"].as_str(), Some("desks"));
        let pem = std::fs::read_to_string(r.layout.backend_dir().join(adapter_key::KEY_FILE)).unwrap();
        let text = json.to_string();
        assert!(!text.contains("PRIVATE") && !text.contains(pem.lines().nth(1).unwrap()));
        let signin = check(&s, "adapter_signin");
        assert!(!signin.ok && signin.reason.as_deref().unwrap().starts_with("waiting"), "{signin:?}");
    }

    #[test]
    fn adapter_and_claim_checks_require_a_listener_even_when_the_socket_file_survives() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let layout = Layout { top: dir.path().into(), home: dir.path().into(), uid: apply_tests::me().uid };
        let listen = |path: &Path| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            listener
        };
        let check = |adapter_ok, claim_ok| {
            let checks = live_checks(&layout, true, true, None);
            for (id, ok) in [("adapter_socket", adapter_ok), ("claim_socket", claim_ok)] {
                assert_eq!(checks.iter().find(|c| c.id == id).unwrap().ok, ok, "{id}");
            }
        };
        let adapter = layout.adapter_socket();
        let claim = layout.claim_socket();
        drop(listen(&adapter));
        drop(listen(&claim));
        check(false, false);
        std::fs::remove_file(&adapter).unwrap();
        let _adapter = listen(&adapter);
        check(true, false);
        std::fs::remove_file(&claim).unwrap();
        let _claim = listen(&claim);
        check(true, true);
    }

    #[test]
    fn a_full_socket_queue_cannot_hold_up_readiness() {
        use socket2::{Domain, SockAddr, Socket, Type};
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("waiting.sock");
        let addr = SockAddr::unix(&path).unwrap();
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&addr).unwrap();
        listener.listen(1).unwrap();
        let mut queued = Vec::new();
        for _ in 0..8 {
            let client = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            client.set_nonblocking(true).unwrap();
            if client.connect(&addr).is_err() {
                break;
            }
            queued.push(client);
        }
        assert!(!queued.is_empty() && queued.len() < 8);
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let ready = crate::install::wait_for_interceptor(&path, Duration::from_millis(100));
                let _ = send.send(ready);
            });
            let result = receive.recv_timeout(Duration::from_millis(450));
            drop(listener);
            drop(queued);
            assert!(!result.expect("install must return when its interceptor deadline expires"));
        });
    }

    #[test]
    fn a_socket_must_be_owner_only() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("s.sock");
        let _l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let me = rustix::process::getuid().as_raw();
        assert!(check_socket("s", &p, me, None, 0o600).ok);
        let gid = p.symlink_metadata().unwrap().gid();
        assert!(check_socket("s", &p, me, Some(gid), 0o600).ok);
        assert!(!check_socket("s", &p, me, Some(gid + 1), 0o600).ok);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!check_socket("s", &p, me, None, 0o600).ok);
        assert!(!check_socket("s", &t.path().join("none.sock"), me, None, 0o600).ok);
    }
}
