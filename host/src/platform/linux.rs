//! Linux server: where everything lives, the two service users, the three systemd services, and root.
//!
//! The operator runs `sudo ekka-desk-host install`: this program runs as root throughout and writes every file with
//! its owner named. Nothing EKKA runs is root:
//! - `ekka` runs the Enclave and the backend adapter. It has no Docker access.
//! - `ekka-gateway` runs NVIDIA's gateway and is the only member of `docker` among them (OpenShell's Docker driver
//!   starts desks through the Docker socket, which is root's power: it is kept to the one program that needs it).
//!
//! Let `D` be `/var/lib/ekka-desk-host`. Root owns `D`, the machine folder (binding, lock), the gateway
//! configuration, the certificates and the records. `ekka` owns `D/enclave`, `D/backend` and `D/run`, each 0700;
//! `ekka-gateway` owns `D/gateway`, 0700. The Enclave's interceptor socket is in `D/interceptor`, `ekka`'s with group
//! `ekka-gateway`, 0750, so the gateway, and only it, can reach it. The gateway binds 127.0.0.1 only: nothing EKKA
//! runs listens on a public address. Desk supervisors use OpenShell's host network mode and reach it there; a desk's
//! workload itself always runs with no network of its own. Programs are under `/opt/ekka-desk-host/releases/<release>/`
//! with a root-managed `current` link; `ekka` is `/usr/local/bin/ekka`, a link to the current release's.

use std::ffi::{CStr, CString};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{failed, refused, usage, Result};
use crate::util::is_plain_absolute_path;

pub const LABEL_ENCLAVE: &str = "ekka-enclave";
pub const LABEL_GATEWAY: &str = "ekka-gateway";
pub const LABEL_BACKEND: &str = "ekka-backend";
/// The gateway's name, as the Enclave and the gateway's own config call it.
pub const GATEWAY_NAME: &str = "ekka-desks";
/// The gateway workspace that holds this organization's desks.
pub const WORKSPACE: &str = "desks";
/// What this machine is called in what the host says.
pub const MACHINE: &str = "server";
/// The command that registers, enrolls and sets up this machine's desks, run by an owner or admin of the org.
pub const SETUP_COMMAND: &str = "ekka desk setup --this-server";
pub const GATEWAY_PORT: u16 = 8080;
pub const HEALTH_PORT: u16 = 8081;
pub const INTERCEPTOR_AUDIENCE: &str = "urn:ekka:openshell:interceptor";
/// The name clients verify the gateway's certificate by. Its address is 127.0.0.1 (`tls::GATEWAY_IP`).
pub const GATEWAY_DNS: &str = "localhost";
/// What a desk supervisor dials: the loopback address itself. In host network mode OpenShell uses an IPv4 endpoint
/// as is (v0.1.9 `docker_supervisor_host_address`), and the certificate carries 127.0.0.1.
pub const GATEWAY_HOST: &str = "127.0.0.1";
/// OpenShell's supervisor network mode: host, its default on Linux. Workloads always run with `network=none`.
pub const SUPERVISOR_NETWORK_MODE: &str = "host";
/// An org-controlled server takes production work (Govern's default class); a developer's Mac never does.
pub const GATEWAY_CLASS: &str = "production";
/// The binding's profile and runtime for this platform.
pub const PROFILE: &str = "server";
pub const RUNTIME: &str = "docker-engine";
/// The service users.
pub const SERVICE_USER: &str = "ekka";
pub use super::GATEWAY_USER;
/// Where `ekka` is for everyone on this machine: a root-owned link to the current release's program.
pub const EKKA_LINK: &str = "/usr/local/bin/ekka";
/// Where the adapter reads the installation's baseline policy (`/etc/ekka-backend/baseline-policy.json`, compiled
/// into ekka-backend), relative to `/` and without a link on the way.
pub const ADAPTER_BASELINE_DIR: &str = "etc/ekka-backend";
/// `ekka-desk-host` on root's PATH (`sudo ekka-desk-host ...`): a root-owned link to the placed program.
pub const HOST_LINK: &str = "/usr/local/sbin/ekka-desk-host";

pub const CA_KEY: &str = "ca.key";
pub const CA_CERT: &str = "ca.crt";
pub const BUNDLE: &str = "ca-bundle.crt";
pub const LEAF_CERT: &str = "gateway.crt";
pub const LEAF_KEY: &str = "gateway.key";
pub const LEAF_META: &str = "gateway.json";
pub const JWT_SIGNING: &str = "signing.pem";
pub const JWT_PUBLIC: &str = "public.pem";
pub const JWT_KID: &str = "kid";

/// Where one installation's files are. `top` is `/` on a real install; tests use a folder of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    pub top: PathBuf,
    /// The `ekka` service user's uid.
    pub uid: u32,
    /// Kept for the same shape as the Mac's; a server's paths never depend on a home folder.
    pub home: PathBuf,
}

impl Layout {
    pub fn system(uid: u32, home: PathBuf) -> Self {
        Layout { top: PathBuf::from("/"), uid, home }
    }
    /// The machine-wide folder: the installation binding, the install lock and the ceiling log, root's.
    pub fn ekka_dev(&self) -> PathBuf {
        self.d().join(super::MACHINE_FOLDER)
    }
    pub fn d(&self) -> PathBuf {
        self.top.join(super::SERVER_STATE.trim_start_matches('/'))
    }
    /// The machine-wide installation binding (one installation per server).
    pub fn binding(&self) -> PathBuf {
        self.ekka_dev().join("binding.json")
    }
    pub fn enclave_home(&self) -> PathBuf {
        self.d().join("enclave")
    }
    pub fn gateway_dir(&self) -> PathBuf {
        self.d().join("gateway")
    }
    pub fn gateway_db_url(&self) -> String {
        format!("sqlite:{}?mode=rwc", self.gateway_dir().join("state/gateway.db").display())
    }
    pub fn backend_dir(&self) -> PathBuf {
        self.d().join("backend")
    }
    pub fn permits_dir(&self) -> PathBuf {
        self.backend_dir().join("permits")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.d().join("run")
    }
    /// Where the gateway setup's record and the access follower's are kept: `ekka`'s run folder, since `ekka` cannot
    /// write the gateway's own. An administrator's `gateway-setup` (from `ekka desk setup`, as the person who ran the
    /// install) cannot open it and does not: it writes its record to its own setup folder, and root collects it.
    pub fn gateway_setup_dir(&self) -> PathBuf {
        self.run_dir()
    }
    /// The digest of the executor settings the Enclave was last started with (`adapter::ExecutorSettings`).
    pub fn enclave_executor_record(&self) -> PathBuf {
        self.run_dir().join("enclave-executor.sha256")
    }
    /// The digest of what the backend adapter was last started on (`adapter::started_digest`), recorded by install.
    /// In D, which only root may write and everyone may read: not in `ekka`'s run folder, where the adapter's own user
    /// could put back an old one.
    pub fn adapter_started_record(&self) -> PathBuf {
        self.d().join("adapter-started.sha256")
    }
    /// What a gateway restart still owes the desks (`desks::Note`), root's alone, beside the adapter's record.
    pub fn desks_note(&self) -> PathBuf {
        self.d().join("desks-restart.json")
    }
    /// There from before install changes what root owns until every service was seen on it (`install::release_changed`).
    pub fn unfinished_install(&self) -> PathBuf {
        self.d().join("install-unfinished")
    }
    pub fn backend_socket_dir(&self) -> PathBuf {
        self.run_dir().join("backend")
    }
    pub fn adapter_socket(&self) -> PathBuf {
        self.backend_socket_dir().join("backend.sock")
    }
    pub fn claim_socket(&self) -> PathBuf {
        self.backend_socket_dir().join("enclave.sock")
    }
    /// The folder the gateway reaches the Enclave's interceptor through: `ekka`'s, group `ekka-gateway`, 0750.
    pub fn interceptor_dir(&self) -> PathBuf {
        self.d().join("interceptor")
    }
    pub fn interceptor_socket(&self) -> PathBuf {
        self.interceptor_dir().join("openshell-interceptor.sock")
    }
    pub fn tls_dir(&self) -> PathBuf {
        self.d().join("tls")
    }
    pub fn jwt_dir(&self) -> PathBuf {
        self.tls_dir().join("jwt")
    }
    pub fn gateway_toml(&self) -> PathBuf {
        self.d().join("gateway.toml")
    }
    pub fn adapter_config(&self) -> PathBuf {
        self.d().join("backend-config.json")
    }
    /// What a person on this server gives `ekka desk backend set`: the gateway's address, its CA and EKKA's
    /// sign-in. Public: no secret in it.
    pub fn person_backend(&self) -> PathBuf {
        self.top.join("etc/ekka-desk-host/backend.json")
    }
    /// Which Enclave is this server's: its node id, and nothing else, so a person's `ekka` can ask Govern to place a
    /// desk change here without opening the Enclave's private socket. Public: an id is no secret.
    pub fn enclave_id_file(&self) -> PathBuf {
        self.top.join("etc/ekka-desk-host/enclave-id")
    }
    pub fn opt(&self) -> PathBuf {
        self.top.join("opt/ekka-desk-host")
    }
    pub fn release_dir(&self, release: &str) -> PathBuf {
        self.opt().join("releases").join(release)
    }
    pub fn current_bin(&self, name: &str) -> PathBuf {
        self.opt().join("current/bin").join(name)
    }
    /// The public `ekka` link every person runs (`EKKA_LINK`), under this layout's root.
    pub fn ekka_link(&self) -> PathBuf {
        self.top.join(EKKA_LINK.trim_start_matches('/'))
    }
    /// `ekka-desk-host` on root's PATH (`HOST_LINK`), under this layout's root.
    pub fn host_link(&self) -> PathBuf {
        self.top.join(HOST_LINK.trim_start_matches('/'))
    }
    pub fn records(&self) -> PathBuf {
        self.top.join(crate::records::RECORDS_DIR.trim_start_matches('/'))
    }
    /// The organization's own provider profiles (`profiles::ORG_DIR`), under this layout's root.
    pub fn org_profiles(&self) -> PathBuf {
        self.top.join(crate::profiles::ORG_DIR.trim_start_matches('/'))
    }
    /// systemd's folder for units an administrator installs.
    pub fn launch_agents(&self) -> PathBuf {
        self.top.join("etc/systemd/system")
    }
    pub fn plist(&self, label: &str) -> PathBuf {
        self.launch_agents().join(format!("{label}.service"))
    }
    /// Each service appends its output here (systemd opens the file as root); `journalctl -u <service>` too.
    pub fn logs(&self) -> PathBuf {
        self.top.join("var/log/ekka-desk-host")
    }
    pub fn staging(&self, release: &str) -> PathBuf {
        self.top.join("var/cache/ekka-desk-host").join(release)
    }
    /// Docker Engine's socket.
    pub fn docker_socket(&self) -> PathBuf {
        self.top.join("var/run/docker.sock")
    }
    /// The gateway never runs with a home of its own outside `D/gateway`, so there is nothing to guard here.
    pub fn default_xdg_gateway_dirs(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

/// A system account, from the account database (never from the environment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub shell: PathBuf,
    pub home: PathBuf,
}

fn from_passwd(pwd: &libc::passwd) -> Result<User> {
    // SAFETY: the caller got `pwd` from a successful getpw*_r, so these are NUL-terminated strings in its buffer.
    let (name, home) = unsafe { (CStr::from_ptr(pwd.pw_name), CStr::from_ptr(pwd.pw_dir)) };
    let user = User {
        // SAFETY: the account record and its strings are live in the caller.
        shell: PathBuf::from(unsafe { CStr::from_ptr(pwd.pw_shell) }.to_string_lossy().into_owned()),
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        name: name.to_string_lossy().into_owned(),
        home: PathBuf::from(home.to_string_lossy().into_owned()),
    };
    if !is_plain_absolute_path(&user.home.to_string_lossy()) {
        return Err(refused(format!("the account {}'s home folder is not a plain absolute path", user.name)));
    }
    Ok(user)
}

pub fn user_by_uid(uid: u32) -> Result<User> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is to memory owned here and sized as passed; `out` is checked before use.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 {
        return Err(failed(format!("looking up uid {uid} failed (error {rc})")));
    }
    if out.is_null() {
        return Err(refused(format!("uid {uid} has no account on this server")));
    }
    from_passwd(&pwd)
}

pub fn user_by_name(name: &str) -> Result<Option<User>> {
    let c = CString::new(name).map_err(|_| usage("an account name has a NUL in it"))?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: as in `user_by_uid`.
    let rc = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 {
        return Err(failed(format!("looking up the account {name} failed (error {rc})")));
    }
    if out.is_null() {
        return Ok(None);
    }
    from_passwd(&pwd).map(Some)
}

/// A group's id and its members, from the group database.
pub fn group_by_name(name: &str) -> Result<Option<(u32, Vec<String>)>> {
    let c = CString::new(name).map_err(|_| usage("a group name has a NUL in it"))?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 64 * 1024];
    let mut out: *mut libc::group = std::ptr::null_mut();
    // SAFETY: every pointer is to memory owned here and sized as passed; `out` is checked before use.
    let rc = unsafe { libc::getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 {
        return Err(failed(format!("looking up the group {name} failed (error {rc})")));
    }
    if out.is_null() {
        return Ok(None);
    }
    let mut members = Vec::new();
    // SAFETY: gr_mem is a NULL-terminated array of NUL-terminated strings inside `buf`.
    unsafe {
        let mut p = grp.gr_mem;
        while !p.is_null() && !(*p).is_null() {
            members.push(CStr::from_ptr(*p).to_string_lossy().into_owned());
            p = p.add(1);
        }
    }
    Ok(Some((grp.gr_gid, members)))
}

fn run_root(program: &str, args: &[&str], what: &str) -> Result<()> {
    let o = super::system_command(program)
        .args(args)
        .output()
        .map_err(|e| failed(format!("{what}: {program} could not run: {e}")))?;
    if !o.status.success() {
        return Err(failed(format!("{what}: {program} said: {}", String::from_utf8_lossy(&o.stderr).trim())));
    }
    Ok(())
}

/// A root fallback CLI must not finish a login after the next install has removed its session.
pub fn stop_with_installer(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    // SAFETY: only prctl and getppid are used between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
}

pub fn require_root() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(usage("run this with sudo: ekka-desk-host installs and manages system services"));
    }
    Ok(())
}

/// The home install gives a service user (under `D`).
pub fn service_home(name: &str) -> PathBuf {
    let d = Path::new("/var/lib/ekka-desk-host");
    if name == GATEWAY_USER {
        d.join("gateway")
    } else {
        d.join("enclave")
    }
}

/// Who may be in a service user's own group besides it: only the Enclave's user, in the gateway's group (to hand it
/// the interceptor socket).
fn may_hold(name: &str) -> &'static [&'static str] {
    if name == GATEWAY_USER {
        &[SERVICE_USER]
    } else {
        &[]
    }
}

/// Who is listed in the group named like a service user and may not be: a member there reaches what that group
/// guards (the Enclave's files, or its interceptor socket).
pub fn group_strangers(name: &str, members: &[String]) -> Vec<String> {
    members.iter().filter(|m| m.as_str() != name && !may_hold(name).contains(&m.as_str())).cloned().collect()
}

const NO_LOGIN: [&str; 4] = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];

/// Whether `name`'s own row in the shadow file's text holds a locked password (`!` or `*` first). No row is not a
/// locked password: install's own accounts always have one, written by `useradd`.
pub fn password_locked(shadow: &str, name: &str) -> bool {
    let prefix = format!("{name}:");
    shadow
        .lines()
        .find(|l| l.starts_with(&prefix))
        .and_then(|l| l.split(':').nth(1))
        .is_some_and(|field| field.starts_with('!') || field.starts_with('*'))
}

/// Why the service account `a` could be logged in to, if it could: install makes each with no login shell and a
/// locked password, and gives one Docker. One changed since is refused, never given a membership. Root only.
fn login_possible(name: &str, a: &Seen) -> Result<Option<String>> {
    if !NO_LOGIN.contains(&a.shell.as_str()) {
        return Ok(Some(format!("its shell is {}", a.shell)));
    }
    let shadow = std::fs::read_to_string("/etc/shadow").map_err(|e| failed(format!("reading /etc/shadow: {e}")))?;
    Ok((!password_locked(&shadow, name)).then(|| "its password is not locked".to_string()))
}

/// Install's own record of what it made outside its own folders: the service accounts it created, by uid and gid,
/// and the sha256 of the bytes it wrote to each file in a shared folder. Just before it makes an account it records
/// the account's name with a random mark, and gives the account that mark as its comment, so a stop between
/// `useradd` and the record is known next time and no other account is ever taken for it. Root's, exactly 0600, in
/// the machine folder. It is the ONLY proof that an account, a group or a shared file is install's: never a name or
/// a look. An account install has no record of is never reused, given Docker or removed.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Installed {
    #[serde(default)]
    pub accounts: std::collections::BTreeMap<String, Made>,
    /// The accounts install was about to make when it wrote this record, each with the mark it gives it.
    #[serde(default)]
    pub making: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub files: std::collections::BTreeMap<String, String>,
}

/// An account install made: its uid and gid, and the mark it gave the account as its comment. All three must still
/// match for the account to be install's.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Made {
    pub uid: u32,
    pub gid: u32,
    pub mark: String,
}

fn lower_hex(h: &str, len: usize) -> bool {
    h.len() == len && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Installed {
    /// Why this is not a record install could have written, if it is not: it names only install's two accounts,
    /// never uid or gid 0, each mark 32 hex digits, and only absolute paths, each with a sha256.
    fn wrong(&self) -> Option<String> {
        let ours = |n: &str| n == SERVICE_USER || n == GATEWAY_USER;
        if let Some((n, _)) =
            self.accounts.iter().find(|(n, m)| !ours(n) || m.uid == 0 || m.gid == 0 || !lower_hex(&m.mark, 32))
        {
            return Some(format!("its entry for the account {n} is not one install makes"));
        }
        if let Some((n, _)) = self.making.iter().find(|(n, mark)| !ours(n) || !lower_hex(mark, 32)) {
            return Some(format!("its entry for making the account {n} is not one install writes"));
        }
        if let Some((p, _)) = self.files.iter().find(|(p, h)| !p.starts_with('/') || !lower_hex(h, 64)) {
            return Some(format!("its entry for {p} is not an absolute path with a sha256"));
        }
        None
    }
}

/// The comment install gives an account it makes: its mark, from the record.
pub fn account_comment(mark: &str) -> String {
    format!("ekka-desk-host {mark}")
}

const MACHINE_DIR: &str = "/var/lib/ekka-desk-host/machine";
const INSTALLED: &str = "installed.json";

/// Install's record, or an empty one when there is none yet. Root only.
pub fn read_installed() -> Result<Installed> {
    Ok(read_installed_if_any()?.unwrap_or_default())
}

/// Install's record, or `None` when there is none (never installed, or installed by 0.1.0, which kept none).
pub fn read_installed_if_any() -> Result<Option<Installed>> {
    read_installed_in(Path::new(MACHINE_DIR), Path::new("/"), 0)
}

/// The record in `dir`, read only through folders `owner` owns that nobody else can write, and only when the record
/// itself is `owner`'s, exactly 0600, and no ACL lets anyone else in: a record anyone else could have written proves
/// nothing, so it is refused, never trusted. So is one that names anything install never makes.
fn read_installed_in(dir: &Path, top: &Path, owner: u32) -> Result<Option<Installed>> {
    let what = dir.join(INSTALLED).display().to_string();
    let dfd = match crate::fsx::walk_trusted(dir, top, owner, None)? {
        crate::fsx::Walk::Found(fd, _) => fd,
        crate::fsx::Walk::Missing(_) => return Ok(None),
    };
    let Some(fd) = crate::fsx::open_file_at(&dfd, INSTALLED)? else { return Ok(None) };
    crate::fsx::check_secret(&fd, &what, owner, 0o600)?;
    let bytes = crate::fsx::read_regular(fd, &what, 64 * 1024)?;
    let rec: Installed = serde_json::from_slice(&bytes)
        .map_err(|e| refused(format!("{what} is not install's record ({e}); nothing was changed")))?;
    if let Some(why) = rec.wrong() {
        return Err(refused(format!("{what} is not install's record: {why}; nothing was changed")));
    }
    Ok(Some(rec))
}

/// Writes install's record, root's and 0600, replacing it atomically.
pub fn write_installed(rec: &Installed) -> Result<()> {
    if let Some(why) = rec.wrong() {
        return Err(failed(format!("install's record would be wrong ({why}); it was not written")));
    }
    let dir = crate::fsx::open_trusted_dir(Path::new(MACHINE_DIR), Path::new("/"), 0, Some(0o755))?;
    let mut bytes = serde_json::to_vec_pretty(rec).map_err(|e| failed(e.to_string()))?;
    bytes.push(b'\n');
    crate::fsx::write_at(&dir, INSTALLED, &bytes, 0o600, crate::fsx::Owner { uid: 0, gid: 0 })?;
    Ok(())
}

/// Records what install has just written in a shared folder, by the sha256 of the bytes it wrote, never of whatever
/// is at the path: purge removes such a file only while it still holds exactly those bytes.
pub fn record_installed_files(written: &[(PathBuf, String)]) -> Result<()> {
    let mut rec = read_installed()?;
    for (p, sha) in written {
        rec.files.insert(p.display().to_string(), sha.clone());
    }
    write_installed(&rec)
}

/// An existing account as the account database has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub uid: u32,
    pub gid: u32,
    pub comment: String,
    pub shell: String,
}

/// The account named `name`, or `None` when there is none. A lookup that fails is an error, never "none".
pub fn seen(name: &str) -> Result<Option<Seen>> {
    let c = CString::new(name).map_err(|_| usage("an account name has a NUL in it"))?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is to memory owned here and sized as passed; `out` is checked before use.
    let rc = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 {
        return Err(failed(format!("looking up the account {name} failed (error {rc})")));
    }
    if out.is_null() {
        return Ok(None);
    }
    // SAFETY: from a successful getpwnam_r, these are NUL-terminated strings in `buf`.
    let (comment, shell) = unsafe {
        (
            CStr::from_ptr(pwd.pw_gecos).to_string_lossy().into_owned(),
            CStr::from_ptr(pwd.pw_shell).to_string_lossy().into_owned(),
        )
    };
    Ok(Some(Seen { uid: pwd.pw_uid, gid: pwd.pw_gid, comment, shell }))
}

/// Whether a service account is there and this installer's, by install's record alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    Missing,
    /// In install's record, with the uid and gid it has now.
    Installers,
    /// Not yet recorded, but made by an install that stopped between `useradd` and writing the record: the record
    /// says install was making it, and the account carries that install's mark. Recorded on the next install.
    Unrecorded,
    Stranger(String),
}

impl Account {
    /// Whether purge may delete it: only an account install made.
    pub fn purgeable(&self) -> bool {
        matches!(self, Account::Installers | Account::Unrecorded)
    }
}

/// What install's record says about the account `name`, as the account database has it now.
pub fn classify(name: &str, found: Option<&Seen>, rec: &Installed) -> Account {
    let Some(a) = found else { return Account::Missing };
    match rec.accounts.get(name) {
        Some(m) if (m.uid, m.gid) == (a.uid, a.gid) && a.comment == account_comment(&m.mark) => Account::Installers,
        Some(m) if (m.uid, m.gid) == (a.uid, a.gid) => {
            Account::Stranger("it has install's uid and gid but not the mark install gave it".into())
        }
        Some(m) => Account::Stranger(format!(
            "it is uid {} gid {}, not the uid {} gid {} install made",
            a.uid, a.gid, m.uid, m.gid
        )),
        None => match rec.making.get(name) {
            Some(mark) if a.comment == account_comment(mark) => Account::Unrecorded,
            Some(_) => Account::Stranger("install was making one by this name, and this is not it".into()),
            None => Account::Stranger("install has no record of making it".into()),
        },
    }
}

/// Checks the account named `name` against install's record. Read only.
pub fn check_ours(name: &str, rec: &Installed) -> Result<Account> {
    Ok(classify(name, seen(name)?.as_ref(), rec))
}

/// What install will do to the two service users, decided before anything changes.
#[derive(Debug, Default)]
pub struct UsersPlan {
    make: Vec<(&'static str, PathBuf)>,
    record: Vec<&'static str>,
}

/// Read only: every service user that exists must be install's by its record, unable to log in, and its group may
/// hold nobody listed who may not hold it; an account by the same name install did not make is refused and never
/// given Docker or a socket. Every missing one has a safe group. Nothing changes.
pub fn plan_service_users() -> Result<UsersPlan> {
    require_root()?;
    let rec = read_installed()?;
    let mut plan = UsersPlan::default();
    for name in [SERVICE_USER, GATEWAY_USER] {
        let account = check_ours(name, &rec)?;
        match &account {
            Account::Stranger(why) => {
                return Err(refused(format!(
                    "an account named {name} already exists and install did not make it: {why}. If it is an earlier \
                     install's (ekka-desk-host 0.1.0 kept no record), remove that install and both its accounts, \
                     {SERVICE_USER} first so no group is left behind: sudo ekka-desk-host uninstall --purge; sudo \
                     userdel {SERVICE_USER}; sudo userdel {GATEWAY_USER}. Otherwise rename the other account. Then run \
                     install again; nothing was changed"
                )))
            }
            Account::Missing => match group_for(name, group_by_name(name)?, &rec) {
                GroupFor::Refuse(why) => return Err(refused(why)),
                GroupFor::New => plan.make.push((name, service_home(name))),
            },
            Account::Installers | Account::Unrecorded => {
                check_still_as_made(name)?;
                if account == Account::Unrecorded {
                    plan.record.push(name);
                }
            }
        }
    }
    Ok(plan)
}

/// Refused unless install's own account `name` still cannot be logged in to and its group lists nobody who may not
/// be in it. Read only.
fn check_still_as_made(name: &str) -> Result<()> {
    let a = seen(name)?.ok_or_else(|| failed(format!("the service user {name} cannot be found")))?;
    if let Some(why) = login_possible(name, &a)? {
        return Err(refused(format!(
            "the service user {name} can be logged in to ({why}); install made it so nobody can, and gives it no \
             membership while it can. Lock it again (sudo usermod --lock --shell /usr/sbin/nologin {name}), then \
             run install again; nothing was changed"
        )));
    }
    if let Some((_, members)) = group_by_name(name)? {
        let strangers = group_strangers(name, &members);
        if !strangers.is_empty() {
            return Err(refused(format!(
                "the group {name} holds {}, who may not: it gives the desk services' access. Remove them (sudo \
                 gpasswd --delete <user> {name}), then run install again; nothing was changed",
                strangers.join(", ")
            )));
        }
    }
    Ok(())
}

/// Records the service user `name` as install's, by the uid and gid it has now and the mark install gave it, which
/// the record keeps for as long as the account is install's.
fn record_account(rec: &mut Installed, name: &str) -> Result<()> {
    let a = seen(name)?.ok_or_else(|| failed(format!("the service user {name} cannot be found")))?;
    let mark = rec.making.remove(name).ok_or_else(|| failed(format!("install was not making {name}")))?;
    if a.comment != account_comment(&mark) {
        return Err(refused(format!("the account {name} does not carry the mark install gave it")));
    }
    rec.accounts.insert(name.to_string(), Made { uid: a.uid, gid: a.gid, mark });
    write_installed(rec)
}

/// A fresh random mark: 32 hex digits.
fn new_mark() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| failed(format!("no randomness for the account mark: {e}")))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// The two service users and their groups, made once (system accounts, no login, no password, homes under `D`
/// that the install makes), with exactly the memberships they need: `ekka-gateway` in `docker`, `ekka` in
/// `ekka-gateway` (so the Enclave can give its interceptor socket that group), and `ekka` never in `docker`.
/// Install writes that it is making an account, with its mark, BEFORE `useradd`, and its uid and gid right after,
/// before any membership is given. Run only with the plan `plan_service_users` made. Returns what changed.
pub fn apply_service_users(plan: UsersPlan) -> Result<Vec<String>> {
    require_root()?;
    let mut changes = Vec::new();
    let mut rec = read_installed()?;
    for (name, home) in plan.make {
        // The intent, in one write that also retires any earlier account install made by this name: from here on
        // only the new mark can make an account by this name install's.
        let mark = new_mark()?;
        rec.accounts.remove(name);
        rec.making.insert(name.to_string(), mark.clone());
        write_installed(&rec)?;
        let home = home.display().to_string();
        let comment = account_comment(&mark);
        let args = [
            "--system",
            "--no-create-home",
            "--home-dir",
            &home,
            "--shell",
            "/usr/sbin/nologin",
            "--comment",
            &comment,
            "--user-group",
            name,
        ];
        if let Err(e) = run_root("useradd", &args, &format!("making the service user {name}")) {
            // Nothing was made: the intent goes. Failing that too, the useradd error is still the one to report;
            // a mark left behind never matches an account install did not make.
            rec.making.remove(name);
            let _ = write_installed(&rec);
            return Err(e);
        }
        record_account(&mut rec, name)?;
        changes.push(format!("made the service user {name}"));
    }
    for name in plan.record {
        record_account(&mut rec, name)?;
        changes.push(format!("recorded the service user {name}, made by an install that stopped early"));
    }
    // Each account is checked again now: the memberships below go only to install's accounts, as install made them.
    for name in [SERVICE_USER, GATEWAY_USER] {
        match check_ours(name, &rec)? {
            Account::Installers => check_still_as_made(name)?,
            other => return Err(refused(format!("the service account {name} is not as install made it: {other:?}"))),
        }
    }
    let member = |group: &str, user: &str| -> Result<bool> {
        Ok(group_by_name(group)?.is_some_and(|(_, m)| m.iter().any(|u| u == user)))
    };
    if !member("docker", GATEWAY_USER)? {
        run_root("usermod", &["--append", "--groups", "docker", GATEWAY_USER], "letting the gateway use Docker")?;
        changes.push(format!("{GATEWAY_USER} may use Docker (group docker)"));
    }
    if !member(GATEWAY_USER, SERVICE_USER)? {
        run_root("usermod", &["--append", "--groups", GATEWAY_USER, SERVICE_USER], "sharing the interceptor socket")?;
        changes.push(format!("{SERVICE_USER} may hand its interceptor socket to {GATEWAY_USER}"));
    }
    if member("docker", SERVICE_USER)? {
        run_root("gpasswd", &["--delete", SERVICE_USER, "docker"], "taking Docker away from the Enclave's user")?;
        changes.push(format!("{SERVICE_USER} may no longer use Docker: only the gateway may"));
    }
    Ok(changes)
}

/// How a missing service user gets its group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupFor {
    /// No group of that name: `useradd --user-group` makes it.
    New,
    /// A group of that name is already there: refused, nothing changed.
    Refuse(String),
}

/// What install does about an existing group named like a missing service user. It is the group that may reach the
/// Enclave's interceptor socket (`ekka-gateway`) or own the Enclave's files (`ekka`), so it is never reused, and
/// install changes nothing to get rid of it: an earlier install's (its gid in the record) is left by a stopped purge
/// or a `userdel` by hand, and the refusal names the command that removes it; anyone else's is refused as theirs.
pub fn group_for(name: &str, existing: Option<(u32, Vec<String>)>, rec: &Installed) -> GroupFor {
    let Some((gid, _)) = existing else {
        return GroupFor::New;
    };
    if rec.accounts.get(name).map(|m| m.gid) == Some(gid) {
        return GroupFor::Refuse(format!(
            "the group {name} (gid {gid}) an earlier install made is still here without its account. Finish \
             removing that install (sudo ekka-desk-host uninstall --purge), or remove the group (sudo groupdel \
             {name}), then run install again; nothing was changed"
        ));
    }
    GroupFor::Refuse(format!(
        "a group {name} exists (gid {gid}) that install has no record of making; it would give the desk services' \
         access, so it is not used. Remove or rename it (sudo groupdel {name}), then run install again; nothing was \
         changed"
    ))
}

/// The `ekka` service user: the "developer" of the Mac's design, whose services these are. Root runs install; the
/// user must already exist (install makes it first).
pub fn developer() -> Result<User> {
    require_root()?;
    service_user()
}

/// The `ekka` service user when it exists (root only): install reads with it before it makes anything.
pub fn existing_developer() -> Result<Option<User>> {
    require_root()?;
    user_by_name(SERVICE_USER)
}

/// The `ekka` service user a first install is about to make: its paths only, for the read-only checks before it
/// exists. Its uid and gid are never used to own anything.
pub fn future_developer() -> User {
    User {
        shell: "/usr/sbin/nologin".into(),
        uid: u32::MAX,
        gid: u32::MAX,
        name: SERVICE_USER.to_string(),
        home: service_home(SERVICE_USER),
    }
}

/// The `ekka` service user, for any caller (status, doctor): read only.
pub fn service_user() -> Result<User> {
    user_by_name(SERVICE_USER)?
        .ok_or_else(|| refused(format!("there is no {SERVICE_USER} user: run sudo ekka-desk-host install first")))
}

/// The gateway's service user.
pub fn gateway_user() -> Result<User> {
    user_by_name(GATEWAY_USER)?
        .ok_or_else(|| refused(format!("there is no {GATEWAY_USER} user: run sudo ekka-desk-host install first")))
}

/// One systemd service's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub label: &'static str,
    pub program: Vec<String>,
    pub env: Vec<(String, String)>,
    pub working_dir: PathBuf,
    pub log: PathBuf,
    /// The account it runs as, and its extra groups.
    pub user: &'static str,
    pub groups: Vec<&'static str>,
    /// The only places it may write (the rest of the system is read-only to it).
    pub writes: Vec<PathBuf>,
    /// Units it needs running first.
    pub after: Vec<&'static str>,
    /// A folder under `/run` systemd makes for it, its own, mode 0755, gone when it stops: the Enclave serves the
    /// people's create socket there (`/run/ekka-desk-host/create.sock`), which its confinement could not make.
    pub runtime_dir: Option<&'static str>,
}

/// The Enclave's folder under `/run`: `/run/ekka-desk-host`, where people's `ekka` finds the create socket.
pub const RUNTIME_DIR: &str = "ekka-desk-host";

/// What the services are given.
pub struct ServiceInputs<'a> {
    pub ekka: &'a Path,
    pub env: &'a str,
    pub gateway_key_b64: &'a str,
    /// This installation's id: the adapter's subject is `adapter/<installation id>`, as Govern issues it.
    pub installation_id: &'a str,
    /// The step hook's settings (`tls::step_hook_env`): none when it is off.
    pub step_hook: Vec<(String, String)>,
}

fn s(p: impl AsRef<Path>) -> String {
    p.as_ref().display().to_string()
}

/// The Enclave: `ekka enclave start`, with every desk setting explicit.
pub fn enclave_agent(l: &Layout, i: &ServiceInputs) -> Agent {
    let mut env = vec![
        ("EKKA_HOME".into(), s(l.enclave_home())),
        ("EKKA_ENV".into(), i.env.to_string()),
        // The system's public roots plus this installation's CA: Govern and the gateway both verify.
        ("SSL_CERT_FILE".into(), s(l.tls_dir().join(BUNDLE))),
        ("EKKA_BACKEND_SOCKET_DIR".into(), s(l.backend_socket_dir())),
        ("EKKA_OPENSHELL_GATEWAY".into(), GATEWAY_NAME.into()),
        ("EKKA_OPENSHELL_GATEWAY_KEY_B64".into(), i.gateway_key_b64.into()),
        ("EKKA_OPENSHELL_INTERCEPTOR_SOCKET".into(), s(l.interceptor_socket())),
        ("EKKA_OPENSHELL_INTERCEPTOR_SOCKET_MODE".into(), "0660".into()),
        ("EKKA_OPENSHELL_INTERCEPTOR_GROUP".into(), GATEWAY_USER.into()),
        ("EKKA_OPENSHELL_INTERCEPTOR_AUDIENCE".into(), INTERCEPTOR_AUDIENCE.into()),
        ("EKKA_OPENSHELL_DISCOVERY_PERMITS_DIR".into(), s(l.permits_dir())),
    ];
    // The one caller the interceptor lets create a desk: the adapter, by the subject Govern gives this
    // installation's adapter. Derived, never configured.
    env.push(("EKKA_OPENSHELL_BACKEND_SUBJECT".into(), format!("user:oidc:adapter/{}", i.installation_id)));
    env.extend(i.step_hook.iter().cloned());
    // No executor keys here: `ekka desk setup --this-server` writes them into the Enclave's own enclave.env.
    Agent {
        label: LABEL_ENCLAVE,
        program: vec![s(i.ekka), "enclave".into(), "start".into()],
        env,
        working_dir: l.enclave_home(),
        log: l.logs().join("enclave.log"),
        user: SERVICE_USER,
        groups: vec![GATEWAY_USER],
        writes: super::ENCLAVE_WRITES.iter().map(|w| l.d().join(w)).collect(),
        after: vec!["network-online.target"],
        runtime_dir: Some(RUNTIME_DIR),
    }
}

/// NVIDIA's gateway: loopback only, its state and every XDG folder under `D/gateway`, and Docker.
pub fn gateway_agent(l: &Layout) -> Agent {
    let g = l.gateway_dir();
    Agent {
        label: LABEL_GATEWAY,
        program: vec![s(l.current_bin("openshell-gateway"))],
        env: vec![
            ("OPENSHELL_GATEWAY_CONFIG".into(), s(l.gateway_toml())),
            ("OPENSHELL_TELEMETRY_ENABLED".into(), "false".into()),
            // Not one line for each request: the Enclave asks for the state of its desks all day, and these lines were
            // almost the whole log. Sign-ins, refusals, warnings and errors are written elsewhere and stay.
            ("RUST_LOG".into(), "info,openshell_server::multiplex=warn".into()),
            ("OPENSHELL_DB_URL".into(), l.gateway_db_url()),
            ("HOME".into(), s(&g)),
            ("XDG_CONFIG_HOME".into(), s(g.join("config"))),
            ("XDG_DATA_HOME".into(), s(g.join("data"))),
            ("XDG_STATE_HOME".into(), s(g.join("state"))),
            ("XDG_CACHE_HOME".into(), s(g.join("cache"))),
            ("SSL_CERT_FILE".into(), s(l.tls_dir().join(BUNDLE))),
        ],
        working_dir: g.clone(),
        log: l.logs().join("gateway.log"),
        user: GATEWAY_USER,
        groups: vec!["docker"],
        writes: vec![g],
        after: vec!["docker.service", "ekka-enclave.service"],
        runtime_dir: None,
    }
}

/// EKKA's backend adapter: `serve --config`, its socket beside the Enclave's backend folder.
pub fn backend_agent(l: &Layout) -> Agent {
    Agent {
        label: LABEL_BACKEND,
        program: vec![s(l.current_bin("ekka-backend")), "serve".into(), "--config".into(), s(l.adapter_config())],
        env: vec![("HOME".into(), s(l.backend_dir())), ("SSL_CERT_FILE".into(), s(l.tls_dir().join(BUNDLE)))],
        working_dir: l.backend_dir(),
        log: l.logs().join("backend.log"),
        user: SERVICE_USER,
        groups: vec![],
        writes: vec![l.backend_dir(), l.backend_socket_dir()],
        after: vec!["ekka-gateway.service"],
        runtime_dir: None,
    }
}

/// systemd's quoting for one word on an `ExecStart=` or `Environment=` line.
fn quote(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$"))
}

/// The unit file: the service as its own user, restarted when it stops, and confined (no new privileges, the
/// system read-only except its own folders, a private /tmp, no access to home folders or kernel settings).
pub fn render_plist(a: &Agent) -> String {
    let mut u = String::new();
    u.push_str("# Written by ekka-desk-host; it is replaced on every install. Do not edit.\n[Unit]\n");
    u.push_str(&format!("Description=EKKA desk host: {}\n", a.label));
    let after: Vec<&str> = a.after.to_vec();
    u.push_str(&format!("After={}\nWants=network-online.target\n", after.join(" ")));
    if a.groups.contains(&"docker") {
        u.push_str("Requires=docker.service\n");
    }
    u.push_str("StartLimitIntervalSec=300\nStartLimitBurst=10\n\n[Service]\nType=simple\n");
    u.push_str(&format!("User={}\nGroup={}\n", a.user, a.user));
    if !a.groups.is_empty() {
        u.push_str(&format!("SupplementaryGroups={}\n", a.groups.join(" ")));
    }
    let exec: Vec<String> = a.program.iter().map(|p| quote(p)).collect();
    u.push_str(&format!("ExecStart={}\n", exec.join(" ")));
    // A path setting takes the path itself: systemd reads quotes only on ExecStart= and Environment= lines, and a
    // quoted WorkingDirectory= is "a bad unit file setting". Every path here is the host's own constant.
    u.push_str(&format!("WorkingDirectory={}\n", s(&a.working_dir)));
    for (k, v) in &a.env {
        u.push_str(&format!("Environment={}\n", quote(&format!("{k}={v}"))));
    }
    u.push_str("UMask=0077\nRestart=always\nRestartSec=5\n");
    u.push_str(&format!("StandardOutput=append:{}\nStandardError=inherit\n", s(&a.log)));
    u.push_str(
        "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\nProtectKernelLogs=yes\nProtectControlGroups=yes\nProtectClock=yes\n\
         ProtectHostname=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\nRestrictNamespaces=yes\n\
         LockPersonality=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n",
    );
    for w in &a.writes {
        u.push_str(&format!("ReadWritePaths={}\n", s(w)));
    }
    if let Some(dir) = a.runtime_dir {
        u.push_str(&format!("RuntimeDirectory={dir}\nRuntimeDirectoryMode=0755\n"));
    }
    u.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    u
}

/// What systemd says about one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    pub loaded: bool,
    pub running: bool,
    pub pid: Option<u32>,
    /// systemd stopped it as failed (`ActiveState=failed`), for example at its start limit: nothing starts it again
    /// until its failed state is cleared.
    pub failed: bool,
}

impl ServiceState {
    /// Whether install may leave the service as it is: enabled, and running. Any other is started (`bootstrap`),
    /// rather than waited on: nothing else would start it. One systemd left failed has its failed state cleared first.
    pub fn kept(&self) -> bool {
        self.loaded && self.running
    }
}

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `loaded` means systemd has the unit enabled (it starts at boot); `running` that it runs now.
pub fn service_state(_uid: u32, label: &str) -> ServiceState {
    let out = super::show_service(SYSTEMCTL, label);
    match out {
        Ok(o) if o.status.success() => parse_show(&String::from_utf8_lossy(&o.stdout)),
        _ => ServiceState { loaded: false, running: false, pid: None, failed: false },
    }
}

/// `systemctl show` output.
pub fn parse_show(text: &str) -> ServiceState {
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{k}=")).map(str::trim));
    let running = get("ActiveState") == Some("active");
    ServiceState {
        loaded: get("UnitFileState") == Some("enabled"),
        running,
        pid: get("MainPID").and_then(|p| p.parse().ok()).filter(|p| *p != 0 && running),
        failed: get("ActiveState") == Some("failed"),
    }
}

fn systemctl(args: &[&str], what: &str) -> Result<()> {
    run_root(SYSTEMCTL, args, what)
}

/// What starting a service asks of systemd: its state, and one `systemctl` command.
trait Systemd {
    fn state(&self, label: &str) -> ServiceState;
    fn run(&self, args: &[&str], what: &str) -> Result<()>;
}

struct SystemctlAsRoot;

impl Systemd for SystemctlAsRoot {
    fn state(&self, label: &str) -> ServiceState {
        service_state(0, label)
    }
    fn run(&self, args: &[&str], what: &str) -> Result<()> {
        systemctl(args, what)
    }
}

/// Starts one service (and enables it at boot), restarting it when `changed`: its unit file changed, or a restart is
/// asked for. One systemd left failed,
/// for example at its start limit, has its failed state cleared first.
pub fn bootstrap(_uid: u32, label: &str, _unit: &Path, changed: bool) -> Result<()> {
    start_with(&SystemctlAsRoot, label, changed)
}

fn start_with(sd: &dyn Systemd, label: &str, changed: bool) -> Result<()> {
    let unit = format!("{label}.service");
    if changed {
        sd.run(&["daemon-reload"], "reloading systemd's units")?;
    }
    let state = sd.state(label);
    if state.loaded && state.running && !changed {
        return Ok(());
    }
    // systemd refuses to start a unit it stopped at its start limit until its failed state is cleared.
    if state.failed {
        sd.run(&["reset-failed", "--", &unit], &format!("clearing {label}'s failed state"))?;
    }
    sd.run(&["enable", "--", &unit], &format!("enabling {label}"))?;
    // A changed unit, or a restart asked for, is a `restart`: it starts a stopped unit too, and a running one is never
    // left as it is because a state query said it was not running.
    if changed {
        sd.run(&["restart", "--", &unit], &format!("restarting {label}"))
    } else {
        sd.run(&["start", "--", &unit], &format!("starting {label}"))
    }
}

/// The command an operator runs to restart a service by hand, as this machine's service manager takes it.
pub fn restart_hint(_uid: u32, label: &str) -> String {
    format!("sudo systemctl restart {label}.service")
}

/// Stops one service and disables it at boot.
pub fn bootout(_uid: u32, label: &str) -> Result<()> {
    systemctl(&["disable", "--now", "--", &format!("{label}.service")], &format!("stopping {label}"))
}

/// Restarts a running service, so it reads its configuration again. One systemd left failed since install looked has
/// its failed state cleared first, as `bootstrap` does.
pub fn kickstart(_uid: u32, label: &str) -> Result<()> {
    restart_with(&SystemctlAsRoot, label)
}

fn restart_with(sd: &dyn Systemd, label: &str) -> Result<()> {
    let unit = format!("{label}.service");
    if sd.state(label).failed {
        sd.run(&["reset-failed", "--", &unit], &format!("clearing {label}'s failed state"))?;
    }
    sd.run(&["restart", "--", &unit], &format!("restarting {label}"))
}

/// Writes one unit file, root's, 0644, replacing it whole; a link in its place is refused. Returns whether it
/// changed.
pub fn write_plist(path: &Path, text: &str) -> Result<bool> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().ok_or_else(|| failed("a unit path has no folder"))?;
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(refused(format!("{} is a link or not a file; it was not replaced", path.display())))
        }
        Ok(m) => {
            if std::fs::read(path).ok().as_deref() == Some(text.as_bytes()) && m.permissions().mode() & 0o7777 == 0o644
            {
                return Ok(false);
            }
        }
        Err(_) => {}
    }
    let tmp = dir.join(format!(".{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("unit")));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .map_err(|e| failed(format!("writing {}: {e}", path.display())))?;
    f.write_all(text.as_bytes()).map_err(|e| failed(format!("writing {}: {e}", path.display())))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o644)).ok();
    f.sync_all().map_err(|e| failed(format!("writing {}: {e}", path.display())))?;
    std::fs::rename(&tmp, path).map_err(|e| failed(format!("writing {}: {e}", path.display())))?;
    Ok(true)
}

/// Removes one unit file and tells systemd. Missing is fine.
pub fn remove_unit(path: &Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            systemctl(&["daemon-reload"], "reloading systemd's units")?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(failed(format!("removing {}: {e}", path.display()))),
    }
}

/// Where `ekka-desk-host` must be, root's, before it may act as root.
pub const HOST_BINARY: &str = "/usr/local/libexec/ekka-desk-host/ekka-desk-host";

/// The one root command that places this program: word for word the command in host/README.md ("Place it, once",
/// "On a Linux server"), with this release's version, so what the program prints never checks less than what the
/// guide teaches (a test holds the two equal). As root, from an empty environment: every folder down to the
/// program's own is a real folder only root can change, with no access list; the build for this machine and the
/// cosign for it, fetched into a folder root makes and checked against its pinned sha256; the release archive
/// checked against its sha256 file and its keyless signature by this kit's release workflow for exactly that tag;
/// the program installed from those very bytes; then `ekka-desk-host`'s short name linked in `/usr/local/sbin`, on
/// sudo's path, only where nothing else is.
pub fn bootstrap_command(version: &str) -> String {
    format!(
        r#"/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root /bin/sh -euc '
v={version}
case "$(/usr/bin/uname -m)" in
  x86_64) t=x86_64-unknown-linux-musl; c=cosign-linux-amd64; s={COSIGN_SHA256_AMD64} ;;
  aarch64) t=aarch64-unknown-linux-musl; c=cosign-linux-arm64; s={COSIGN_SHA256_ARM64} ;;
  *) echo "there is no ekka-desk-host for $(/usr/bin/uname -m)" >&2; exit 1 ;;
esac
L=/usr/local/libexec/ekka-desk-host; S=/usr/local/sbin
for p in /usr /usr/local /usr/local/libexec "$L" "$S"; do
  [ -e "$p" ] || /usr/bin/mkdir -m 0755 "$p"
  if [ -L "$p" ] || [ ! -d "$p" ]; then echo "$p is a link or not a folder; make it a real folder" >&2; exit 1; fi
  m=$(/usr/bin/stat -c %a "$p")
  if [ "$(/usr/bin/stat -c %u "$p")" != 0 ] || [ $((0$m & 022)) != 0 ]; then
    echo "$p must be root-owned and writable only by root: chown root:root $p; chmod go-w $p" >&2; exit 1; fi
  if [ "$(/usr/bin/ls -ld "$p" | /usr/bin/cut -c11)" = + ]; then echo "$p has an access control list; remove it: setfacl -b $p" >&2; exit 1; fi
done
d=$(/usr/bin/mktemp -d /tmp/ekka-desk-host.XXXXXXXX); cd "$d"
r=https://github.com/ekka-labs/ekka-agent-desks/releases/download/host-v$v
f=ekka-desk-host-$v-$t.tar.gz
for x in "$f" "$f.sha256" "$f.sig" "$f.crt"; do /usr/bin/curl -q --proto =https -fsSLo "$x" "$r/$x"; done
/usr/bin/curl -q --proto =https -fsSLo cosign "https://github.com/sigstore/cosign/releases/download/{COSIGN_VERSION}/$c"
echo "$s  cosign" | /usr/bin/sha256sum -c -
/usr/bin/chmod 0700 cosign
/usr/bin/sha256sum -c "$f.sha256"
./cosign verify-blob --certificate "$f.crt" --signature "$f.sig" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "{HOST_SIGNER}$v" "$f"
/usr/bin/tar -xzf "$f" ekka-desk-host
/usr/bin/install -o root -g root -m 0755 ekka-desk-host "$L/.ekka-desk-host.new"
/usr/bin/mv -f "$L/.ekka-desk-host.new" "$L/ekka-desk-host"
# short name: a link on the sudo PATH, made only where nothing else is
k="$S/ekka-desk-host"
if [ -L "$k" ] && [ "$(/usr/bin/readlink "$k")" = "$L/ekka-desk-host" ]; then :
elif [ -e "$k" ] || [ -L "$k" ]; then echo "$k is not a link to this installer; move it aside" >&2; exit 1
else /usr/bin/ln -s "$L/ekka-desk-host" "$k"; fi
# end short name
cd /; /usr/bin/rm -rf "$d"'"#
    )
}

/// The identity that signs this kit's ekka-desk-host releases; the version tag follows.
pub const HOST_SIGNER: &str =
    "https://github.com/ekka-labs/ekka-agent-desks/.github/workflows/release-host.yml@refs/tags/host-v";
/// The cosign the bootstrap command fetches, by version and by its published sha256 (cosign_checksums.txt of
/// v2.6.5; its darwin-arm64 line is the one the Mac pins).
const COSIGN_VERSION: &str = "v2.6.5";
const COSIGN_SHA256_AMD64: &str = "c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644";
const COSIGN_SHA256_ARM64: &str = "426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7";

fn place_it(why: &str) -> String {
    format!(
        "ekka-desk-host acts as root only when it runs from {HOST_BINARY}, a root-owned copy nobody else can change \
         ({why}). Nothing was changed. Place it with this one root command (it checks the signed release itself, \
         inside a folder only root can write), then run it from there:\n\n{}\n\n    sudo {HOST_BINARY} install ...",
        bootstrap_command(env!("CARGO_PKG_VERSION"))
    )
}

/// The running program is `fixed` (after resolving links), a regular file owned by `owner` in folders that only
/// `owner` can change, from `top` down: no link, no group or other write.
pub fn trusted_self(exe: &Path, fixed: &Path, top: &Path, owner: u32) -> Result<()> {
    let real = exe.canonicalize().map_err(|e| refused(place_it(&format!("this program cannot be found: {e}"))))?;
    if real != fixed {
        return Err(refused(place_it(&format!("this program is {}", real.display()))));
    }
    let (Some(parent), Some(name)) = (fixed.parent(), fixed.file_name().and_then(|n| n.to_str())) else {
        return Err(refused(place_it("its path has no folder")));
    };
    let dir = crate::fsx::open_trusted_dir(parent, top, owner, None).map_err(|e| refused(place_it(&e.reason)))?;
    let fd = crate::fsx::open_file_at(&dir, name)?.ok_or_else(|| refused(place_it("it is not there")))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| refused(place_it(&e.to_string())))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile
        || st.st_uid != owner
        || crate::fsx::mode_bits(st.st_mode) & 0o022 != 0
    {
        return Err(refused(place_it("it is not a regular file that only root can change")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    /// A leftover group is never reused and never removed by install: an earlier install's is named as such, with
    /// the command that removes it, and anyone else's is refused as theirs. Only no group at all lets install make
    /// one.
    #[test]
    fn install_makes_a_service_group_only_where_there_is_none() {
        let mut rec = Installed::default();
        rec.accounts.insert("ekka-gateway".into(), Made { uid: 987, gid: 987, mark: "c".repeat(32) });
        assert_eq!(group_for("ekka-gateway", None, &rec), GroupFor::New);
        let GroupFor::Refuse(why) = group_for("ekka-gateway", Some((987, vec![])), &rec) else {
            panic!("install's own leftover group is not reused")
        };
        assert!(why.contains("earlier install made") && why.contains("uninstall --purge"), "{why}");
        assert!(why.contains("nothing was changed"), "{why}");
        let GroupFor::Refuse(why) = group_for("ekka", Some((986, vec![])), &rec) else {
            panic!("a group install has no record of is refused")
        };
        assert!(why.contains("gid 986") && why.contains("no record") && why.contains("nothing was changed"), "{why}");
        assert!(matches!(group_for("ekka-gateway", Some((988, vec![])), &rec), GroupFor::Refuse(_)), "another gid");
    }

    /// Only the Enclave's user may be listed in the gateway's group, and nobody in the Enclave's.
    #[test]
    fn a_service_group_lists_nobody_who_may_not_be_in_it() {
        assert!(group_strangers("ekka-gateway", &["ekka".into(), "ekka-gateway".into()]).is_empty());
        assert_eq!(group_strangers("ekka-gateway", &["ekka".into(), "mallory".into()]), ["mallory"]);
        assert_eq!(group_strangers("ekka", &["ekka-gateway".into()]), ["ekka-gateway"]);
    }

    /// A password is locked only by the account's own shadow row; no row is not a locked one.
    #[test]
    fn a_password_is_locked_only_by_its_own_shadow_row() {
        let shadow = "root:$6$abc:1::::::\nekka:!:20000::::::\nekka-gateway:*:20000::::::\nmallory:$6$x:1::::::\n";
        assert!(password_locked(shadow, "ekka") && password_locked(shadow, "ekka-gateway"));
        assert!(!password_locked(shadow, "mallory"), "a password hash is not locked");
        assert!(!password_locked(shadow, "ekk"), "a prefix of another name is not its row");
        assert!(!password_locked(shadow, "nobody-here"), "no row is not locked");
    }

    use super::*;

    pub(crate) fn sample_layout() -> Layout {
        Layout::system(997, PathBuf::from("/var/lib/ekka-desk-host/enclave"))
    }

    fn inputs() -> ServiceInputs<'static> {
        ServiceInputs {
            ekka: Path::new("/opt/ekka-desk-host/current/bin/ekka"),
            env: "dev",
            gateway_key_b64: "AAAA",
            installation_id: "5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
            step_hook: vec![],
        }
    }

    #[test]
    fn the_layout_is_one_root_owned_folder_with_the_machine_record_apart_from_legacy_names() {
        let l = sample_layout();
        assert_eq!(l.d(), PathBuf::from("/var/lib/ekka-desk-host"));
        assert_eq!(l.enclave_home(), PathBuf::from("/var/lib/ekka-desk-host/enclave"));
        assert_eq!(l.tls_dir().join(CA_CERT), PathBuf::from("/var/lib/ekka-desk-host/tls/ca.crt"));
        // The binding is never `D/binding.json`: the root step removes that name as the first release's leftover.
        assert_eq!(l.binding(), PathBuf::from("/var/lib/ekka-desk-host/machine/binding.json"));
        // What `ekka` reads on a server: the tenant reservation before it enrolls, the Enclave's grant facts.
        assert_eq!(
            l.ekka_dev().join(crate::binding::Tenant::FILE),
            PathBuf::from("/var/lib/ekka-desk-host/machine/tenant-reservation.json")
        );
        assert_eq!(l.d().join(crate::platform::PUBLIC_DIR), PathBuf::from("/var/lib/ekka-desk-host/public"));
        assert_eq!(l.plist(LABEL_GATEWAY), PathBuf::from("/etc/systemd/system/ekka-gateway.service"));
        assert_eq!(l.docker_socket(), PathBuf::from("/var/run/docker.sock"));
        assert_eq!(l.records(), PathBuf::from("/var/lib/ekka-agent-desks/backend"));
    }

    #[test]
    fn only_the_gateway_may_use_docker_and_the_interceptor_socket_is_shared_by_group_only() {
        let l = sample_layout();
        let e = enclave_agent(&l, &inputs());
        let g = gateway_agent(&l);
        let b = backend_agent(&l);
        assert_eq!((e.user, b.user, g.user), (SERVICE_USER, SERVICE_USER, GATEWAY_USER));
        assert!(g.groups.contains(&"docker"));
        assert!(!e.groups.contains(&"docker") && !b.groups.contains(&"docker"), "the Enclave never gets Docker");
        let env = |k: &str| e.env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        assert_eq!(env("EKKA_OPENSHELL_INTERCEPTOR_SOCKET_MODE").as_deref(), Some("0660"));
        assert_eq!(env("EKKA_OPENSHELL_INTERCEPTOR_GROUP").as_deref(), Some(GATEWAY_USER));
        assert!(env("EKKA_OPENSHELL_INTERCEPTOR_SOCKET").unwrap().starts_with(&s(l.interceptor_dir())));
        assert!(e.env.iter().all(|(k, _)| !k.starts_with("EKKA_OPENSHELL_EXECUTOR_")), "setup writes those");
    }

    #[test]
    fn a_unit_runs_its_program_as_its_own_user_confined_to_its_own_folders() {
        let l = sample_layout();
        let u = render_plist(&gateway_agent(&l));
        assert!(u.contains("User=ekka-gateway\nGroup=ekka-gateway\nSupplementaryGroups=docker\n"), "{u}");
        assert!(u.contains("ExecStart=\"/opt/ekka-desk-host/current/bin/openshell-gateway\"\n"), "{u}");
        assert!(u.contains("NoNewPrivileges=yes") && u.contains("ProtectSystem=strict"), "{u}");
        assert!(u.contains("CapabilityBoundingSet=\n"), "no capability at all: {u}");
        assert!(u.contains("ReadWritePaths=/var/lib/ekka-desk-host/gateway\n"), "{u}");
        // Quotes only where systemd reads them: ExecStart= and Environment=. A path setting is the bare path.
        for line in u.lines().filter(|l| l.contains('"')) {
            assert!(line.starts_with("ExecStart=") || line.starts_with("Environment="), "{line}");
        }
        for line in u.lines().filter(|l| l.starts_with("WorkingDirectory=") || l.starts_with("ReadWritePaths=")) {
            let path = line.split_once('=').unwrap().1;
            assert!(path.starts_with('/') && !path.contains([' ', '"', '%', '$']), "{line}");
        }
        assert!(u.contains("Requires=docker.service"), "{u}");
        let enclave = enclave_agent(&l, &inputs());
        // Its own folders, and the public folder it publishes its grant facts in; nothing else.
        let public = l.d().join(crate::platform::PUBLIC_DIR);
        assert_eq!(enclave.writes, [l.enclave_home(), l.run_dir(), l.interceptor_dir(), l.permits_dir(), public]);
        let e = render_plist(&enclave);
        assert!(e.contains("ReadWritePaths=/var/lib/ekka-desk-host/public\n"), "{e}");
        assert!(!e.contains("Requires=docker.service") && !e.contains("docker"), "{e}");
        // Only the Enclave gets a folder under /run, its own and readable by all: people's ekka reaches the create
        // socket there. The gateway and the adapter get none.
        assert!(e.contains("RuntimeDirectory=ekka-desk-host\nRuntimeDirectoryMode=0755\n"), "{e}");
        assert!(!u.contains("RuntimeDirectory=") && !render_plist(&backend_agent(&l)).contains("RuntimeDirectory="));
        // An environment value is one quoted word: a `$` or `%` in it is never expanded by systemd.
        assert_eq!(quote("a$b%c\"d"), "\"a$$b%%c\\\"d\"");
    }

    #[test]
    fn systemctl_show_says_enabled_and_running_and_the_pid_only_while_running() {
        let st = parse_show("UnitFileState=enabled\nActiveState=active\nMainPID=4242\n");
        assert_eq!(st, ServiceState { loaded: true, running: true, pid: Some(4242), failed: false });
        let st = parse_show("UnitFileState=disabled\nActiveState=inactive\nMainPID=0\n");
        assert_eq!(st, ServiceState { loaded: false, running: false, pid: None, failed: false });
    }

    /// systemd as install meets it for one unit: what `systemctl show` says, and every command, in order. Like
    /// systemd within a unit's start limit interval (as measured: ten exits in 300 s), it refuses to start or
    /// restart a unit it left failed until that is cleared (`reset-failed`). After the interval systemd would start
    /// it without; clearing it first is right either way.
    struct FakeSystemd {
        state: std::cell::RefCell<ServiceState>,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl Systemd for FakeSystemd {
        fn state(&self, _label: &str) -> ServiceState {
            self.state.borrow().clone()
        }
        fn run(&self, args: &[&str], what: &str) -> Result<()> {
            self.calls.borrow_mut().push(args.join(" "));
            let mut s = self.state.borrow_mut();
            match args[0] {
                "reset-failed" => s.failed = false,
                "enable" => s.loaded = true,
                "start" | "restart" if s.failed => {
                    return Err(failed(format!("{what}: Start request repeated too quickly.")))
                }
                "start" | "restart" => (s.running, s.pid) = (true, Some(4242)),
                _ => {}
            }
            Ok(())
        }
    }

    /// Measured on a server: the gateway exited ten times, systemd stopped it at its start limit, and the next
    /// install waited on it for 60 s and left it so. A unit systemd left failed is not one install keeps: install
    /// clears its failed state and starts it. A running unit is left alone, and one that is only stopped is started.
    #[test]
    fn a_unit_systemd_left_failed_at_its_start_limit_is_cleared_and_started() {
        let fake = |st: ServiceState| FakeSystemd { state: std::cell::RefCell::new(st), calls: Default::default() };
        let st = parse_show("UnitFileState=enabled\nActiveState=failed\nMainPID=0\n");
        assert!(st.loaded && !st.running && st.failed, "{st:?}");
        assert!(!st.kept(), "a failed unit is started again, never waited on as it is");
        let sd = fake(st);
        start_with(&sd, "ekka-gateway", false).unwrap();
        assert!(sd.state.borrow().running);
        assert_eq!(
            *sd.calls.borrow(),
            ["reset-failed -- ekka-gateway.service", "enable -- ekka-gateway.service", "start -- ekka-gateway.service"]
        );

        let running = parse_show("UnitFileState=enabled\nActiveState=active\nMainPID=7\n");
        assert!(running.kept());
        let sd = fake(running);
        start_with(&sd, "ekka-gateway", false).unwrap();
        assert!(sd.calls.borrow().is_empty(), "{:?}", sd.calls.borrow());

        let stopped = parse_show("UnitFileState=enabled\nActiveState=inactive\nMainPID=0\n");
        assert!(!stopped.kept(), "enabled but not running: started, never waited on");
        let sd = fake(stopped);
        start_with(&sd, "ekka-backend", false).unwrap();
        assert_eq!(*sd.calls.borrow(), ["enable -- ekka-backend.service", "start -- ekka-backend.service"]);

        // A forced restart (the Enclave's new settings, the gateway's new trust) of a unit that failed since.
        let failed = parse_show("UnitFileState=enabled\nActiveState=failed\nMainPID=0\n");
        let sd = fake(failed);
        restart_with(&sd, "ekka-enclave").unwrap();
        assert!(sd.state.borrow().running);
        assert_eq!(*sd.calls.borrow(), ["reset-failed -- ekka-enclave.service", "restart -- ekka-enclave.service"]);
        let sd = fake(parse_show("UnitFileState=enabled\nActiveState=active\nMainPID=7\n"));
        restart_with(&sd, "ekka-enclave").unwrap();
        assert_eq!(*sd.calls.borrow(), ["restart -- ekka-enclave.service"]);
    }

    /// A restart asked for is a `restart` whatever `systemctl show` said: a query that failed reads as "not
    /// enabled, not running", and a `start` would then leave the running gateway on its old trust.
    #[test]
    fn a_restart_asked_for_is_a_restart_even_when_the_state_query_said_not_running() {
        let fake = |st: ServiceState| FakeSystemd { state: std::cell::RefCell::new(st), calls: Default::default() };
        let query_failed = ServiceState { loaded: false, running: false, pid: None, failed: false };
        let sd = fake(query_failed);
        start_with(&sd, "ekka-gateway", true).unwrap();
        assert_eq!(
            *sd.calls.borrow(),
            ["daemon-reload", "enable -- ekka-gateway.service", "restart -- ekka-gateway.service"]
        );
        // Not asked for: a stopped unit is started, as before.
        let sd = fake(ServiceState { loaded: false, running: false, pid: None, failed: false });
        start_with(&sd, "ekka-gateway", false).unwrap();
        assert_eq!(*sd.calls.borrow(), ["enable -- ekka-gateway.service", "start -- ekka-gateway.service"]);
    }

    #[test]
    fn the_placement_command_verifies_and_installs_only_bytes_root_fetched_into_its_own_folder() {
        let c = bootstrap_command("1.2.3");
        assert!(c.starts_with("/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root"), "{c}");
        assert!(c.contains("v=1.2.3") && c.contains("ekka-desk-host-$v-$t.tar.gz"), "{c}");
        assert!(c.contains("x86_64-unknown-linux-musl") && c.contains("aarch64-unknown-linux-musl"), "{c}");
        // Every folder down to the program's: root's, writable by root only, no access list, never a link.
        assert!(c.contains("stat -c %u") && c.contains("$((0$m & 022))") && c.contains("cut -c11"), "{c}");
        assert!(c.contains("[ -L \"$p\" ]"), "{c}");
        assert!(c.contains("sha256sum -c \"$f.sha256\"") && c.contains("cosign verify-blob"), "{c}");
        assert!(c.contains(&format!("--certificate-identity \"{HOST_SIGNER}$v\"")), "{c}");
    }

    /// An account by a service user's name is install's only by install's record: the uid and gid it recorded, or,
    /// for an install that stopped between `useradd` and the record, the mark it wrote first and gave the account.
    /// Anything else is a stranger, never reused, given Docker or purged.
    #[test]
    fn an_account_is_install_s_only_by_install_s_record() {
        let seen =
            |uid, gid, comment: &str| Seen { uid, gid, comment: comment.into(), shell: "/usr/sbin/nologin".into() };
        let mut rec = Installed::default();
        assert_eq!(classify("ekka", None, &rec), Account::Missing);
        let Account::Stranger(why) = classify("ekka", Some(&seen(997, 997, "")), &rec) else { panic!("no record") };
        assert!(why.contains("no record"), "{why}");
        let ekka_mark = "c".repeat(32);
        rec.accounts.insert("ekka".into(), Made { uid: 997, gid: 997, mark: ekka_mark.clone() });
        assert_eq!(classify("ekka", Some(&seen(997, 997, &account_comment(&ekka_mark))), &rec), Account::Installers);
        let Account::Stranger(why) = classify("ekka", Some(&seen(997, 997, "")), &rec) else {
            panic!("the same ids without install's mark: a recycled uid and gid, not install's account")
        };
        assert!(why.contains("not the mark"), "{why}");
        let Account::Stranger(why) = classify("ekka", Some(&seen(997, 1000, "")), &rec) else { panic!("another gid") };
        assert!(why.contains("gid 1000") && why.contains("gid 997 install made"), "{why}");
        assert!(matches!(classify("ekka", Some(&seen(2000, 997, "")), &rec), Account::Stranger(_)), "another uid");
        let mark = "0123456789abcdef0123456789abcdef";
        rec.making.insert("ekka-gateway".into(), mark.into());
        let ours = seen(998, 998, &account_comment(mark));
        assert_eq!(classify("ekka-gateway", Some(&ours), &rec), Account::Unrecorded);
        for comment in ["", "ekka-desk-host", "ekka-desk-host 0123456789abcdef0123456789abcdee", "someone's"] {
            let Account::Stranger(why) = classify("ekka-gateway", Some(&seen(998, 998, comment)), &rec) else {
                panic!("an account without install's mark is not install's: {comment:?}")
            };
            assert!(why.contains("not it"), "{why}");
        }
        assert!(Account::Installers.purgeable() && Account::Unrecorded.purgeable());
        assert!(!Account::Missing.purgeable() && !Account::Stranger(String::new()).purgeable());
    }

    /// Install's record is trusted only when nobody but its owner could have written it, and only when it names
    /// nothing install never makes: a record that fails either is refused, never read as empty.
    #[test]
    fn install_s_record_is_trusted_only_when_only_root_could_have_written_it() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let dir = t.path().join("machine");
        assert_eq!(read_installed_in(&dir, t.path(), uid).unwrap(), None, "no folder yet");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(read_installed_in(&dir, t.path(), uid).unwrap(), None, "no record yet");
        let rec_path = dir.join(INSTALLED);
        let put = |body: &str, mode: u32| {
            let _ = std::fs::remove_file(&rec_path);
            std::fs::write(&rec_path, body).unwrap();
            std::fs::set_permissions(&rec_path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let sha = "a".repeat(64);
        let mark = "b".repeat(32);
        let good = format!(
            r#"{{"accounts":{{"ekka":{{"uid":997,"gid":997,"mark":"{mark}"}}}},"making":{{"ekka-gateway":"{mark}"}},"files":{{"/etc/x.json":"{sha}"}}}}"#
        );
        put(&good, 0o600);
        let rec = read_installed_in(&dir, t.path(), uid).unwrap().unwrap();
        assert_eq!(rec.accounts["ekka"], Made { uid: 997, gid: 997, mark: mark.clone() });
        assert!(rec.making["ekka-gateway"] == mark && rec.files["/etc/x.json"] == sha);
        for mode in [0o640, 0o620, 0o604, 0o602, 0o700] {
            put(&good, mode);
            assert!(read_installed_in(&dir, t.path(), uid).is_err(), "mode {mode:o} is refused");
        }
        let wrong = [
            format!(r#"{{"accounts":{{"root":{{"uid":997,"gid":997,"mark":"{mark}"}}}}}}"#),
            format!(r#"{{"accounts":{{"ekka":{{"uid":0,"gid":997,"mark":"{mark}"}}}}}}"#),
            format!(r#"{{"accounts":{{"ekka-gateway":{{"uid":998,"gid":0,"mark":"{mark}"}}}}}}"#),
            r#"{"accounts":{"ekka":{"uid":997,"gid":997,"mark":"short"}}}"#.to_string(),
            r#"{"accounts":{"ekka":[997,997]}}"#.to_string(),
            format!(r#"{{"making":{{"mallory":"{mark}"}}}}"#),
            r#"{"making":{"ekka":"not-a-mark"}}"#.to_string(),
            r#"{"making":["ekka"]}"#.to_string(),
            r#"{"files":{"etc/x.json":"aaaa"}}"#.to_string(),
            format!(r#"{{"files":{{"/etc/x.json":"{}"}}}}"#, "A".repeat(64)),
            r#"{"accounts":{},"trusted":true}"#.to_string(),
            "not json".to_string(),
        ];
        for body in wrong {
            put(&body, 0o600);
            assert!(read_installed_in(&dir, t.path(), uid).is_err(), "refused: {body}");
        }
        std::fs::remove_file(&rec_path).unwrap();
        std::os::unix::fs::symlink(t.path().join("elsewhere.json"), &rec_path).unwrap();
        assert!(read_installed_in(&dir, t.path(), uid).is_err(), "a link is refused");
        std::fs::remove_file(&rec_path).unwrap();
        put(&good, 0o600);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(read_installed_in(&dir, t.path(), uid).is_err(), "a folder anyone can write is refused");
    }

    /// What the program prints when it refuses to run from anywhere but its root-owned copy is the README's command
    /// for placing by hand, character for character: the guide and the program can never teach two different
    /// placements. The README opens that section with the one-line script (`install.sh`), which makes the same
    /// checks; the program prints the by-hand command because it names this exact version and needs no hosted script.
    #[test]
    fn the_printed_placement_command_is_the_readmes_word_for_word() {
        let readme = include_str!("../../README.md");
        let block = readme
            .split("### On a Linux server")
            .nth(1)
            .and_then(|r| r.split("#### By hand").nth(1))
            .and_then(|r| r.split("```sh\n").nth(1))
            .and_then(|r| r.split("\n```").next())
            .expect("host/README.md has the Linux placement block");
        assert_eq!(
            bootstrap_command(env!("CARGO_PKG_VERSION")),
            block,
            "host/README.md and the printed command differ"
        );
    }
}
