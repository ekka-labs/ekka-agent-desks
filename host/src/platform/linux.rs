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
use std::process::{Command, Stdio};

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
pub const GATEWAY_USER: &str = "ekka-gateway";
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
        self.d().join("machine")
    }
    pub fn d(&self) -> PathBuf {
        self.top.join("var/lib/ekka-desk-host")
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
    /// Where `gateway-setup` keeps its record: it runs as `ekka` (from `ekka desk setup`), which cannot write the
    /// gateway's own folder, so its record is in `ekka`'s run folder.
    pub fn gateway_setup_dir(&self) -> PathBuf {
        self.run_dir()
    }
    /// The digest of the executor settings the Enclave was last started with (`adapter::ExecutorSettings`).
    pub fn enclave_executor_record(&self) -> PathBuf {
        self.run_dir().join("enclave-executor.sha256")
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
    pub fn opt(&self) -> PathBuf {
        self.top.join("opt/ekka-desk-host")
    }
    pub fn release_dir(&self, release: &str) -> PathBuf {
        self.opt().join("releases").join(release)
    }
    pub fn current_bin(&self, name: &str) -> PathBuf {
        self.opt().join("current/bin").join(name)
    }
    pub fn records(&self) -> PathBuf {
        self.top.join(crate::records::RECORDS_DIR.trim_start_matches('/'))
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
    pub home: PathBuf,
}

fn from_passwd(pwd: &libc::passwd) -> Result<User> {
    // SAFETY: the caller got `pwd` from a successful getpw*_r, so these are NUL-terminated strings in its buffer.
    let (name, home) = unsafe { (CStr::from_ptr(pwd.pw_name), CStr::from_ptr(pwd.pw_dir)) };
    let user = User {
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
    if rc != 0 || out.is_null() {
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
    if rc != 0 || out.is_null() {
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
    if rc != 0 || out.is_null() {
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
    let o = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .map_err(|e| failed(format!("{what}: {program} could not run: {e}")))?;
    if !o.status.success() {
        return Err(failed(format!("{what}: {program} said: {}", String::from_utf8_lossy(&o.stderr).trim())));
    }
    Ok(())
}

fn require_root() -> Result<()> {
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

/// What the system says about an existing account, read as root: what decides whether it is this installer's own
/// service account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFacts {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: String,
    /// Its password is locked: a shadow entry whose password field starts `!` or `*`. No local shadow entry (an
    /// account from a network directory) is not a locked one.
    pub locked: bool,
    /// Every group it is in, by id: its primary group and each supplementary one.
    pub groups: Vec<u32>,
    /// The id of the group named like the account, when there is one.
    pub own_group: Option<u32>,
    /// Everyone else in that group: its listed members, and every other account whose primary group it is.
    pub group_members: Vec<String>,
}

const NO_LOGIN: [&str; 4] = ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"];

/// Why an existing account does NOT look like this installer's service account, or `None` when it does. Install
/// makes each as a system account (uid 1 to 999) with the home it names, no login shell, a locked password and its
/// own group as its primary group, in no other group but `extra`, with nobody else in its group but `may_hold`. Looking
/// right is necessary, never enough: install also needs its own record of the account (`check_ours`).
pub fn not_our_account(f: &AccountFacts, home: &Path, extra: &[u32], may_hold: &[&str]) -> Option<String> {
    if f.uid == 0 || f.uid >= 1000 {
        return Some(format!("it is not a system account (uid {})", f.uid));
    }
    if f.home != home {
        return Some(format!("its home is {}, not {}", f.home.display(), home.display()));
    }
    if !NO_LOGIN.contains(&f.shell.as_str()) {
        return Some(format!("it can log in (shell {})", f.shell));
    }
    if !f.locked {
        return Some("its password is not locked".into());
    }
    if f.own_group != Some(f.gid) {
        return Some("its primary group is not its own group".into());
    }
    let others: Vec<u32> = f.groups.iter().copied().filter(|g| *g != f.gid && !extra.contains(g)).collect();
    if !others.is_empty() {
        return Some(format!("it is also in other groups (gids {others:?})"));
    }
    let strangers: Vec<&String> = f.group_members.iter().filter(|m| !may_hold.contains(&m.as_str())).collect();
    if !strangers.is_empty() {
        return Some(format!("its group also holds {strangers:?}"));
    }
    None
}

/// The facts about an existing account, or `None` when there is none. Root only (it reads /etc/shadow).
pub fn account_facts(name: &str) -> Result<Option<AccountFacts>> {
    let c = CString::new(name).map_err(|_| usage("an account name has a NUL in it"))?;
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is to memory owned here and sized as passed; `out` is checked before use.
    let rc = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) };
    if rc != 0 || out.is_null() {
        return Ok(None);
    }
    // SAFETY: from a successful getpwnam_r, these are NUL-terminated strings in `buf`.
    let (home, shell) = unsafe {
        (
            CStr::from_ptr(pwd.pw_dir).to_string_lossy().into_owned(),
            CStr::from_ptr(pwd.pw_shell).to_string_lossy().into_owned(),
        )
    };
    let mut groups = vec![0 as libc::gid_t; 256];
    let mut n: libc::c_int = groups.len() as libc::c_int;
    // SAFETY: `groups` holds `n` entries; getgrouplist writes at most `n` and sets `n` to the count, or fails.
    if unsafe { libc::getgrouplist(c.as_ptr(), pwd.pw_gid, groups.as_mut_ptr(), &mut n) } < 0 {
        return Err(refused(format!("the account {name} is in more than 256 groups; it is not install's")));
    }
    groups.truncate(n.max(0) as usize);
    let own = group_by_name(name)?;
    let mut group_members: Vec<String> = Vec::new();
    if let Some((gid, members)) = &own {
        group_members.extend(members.iter().filter(|m| m.as_str() != name).cloned());
        group_members.extend(primary_members(*gid)?.into_iter().filter(|m| m != name));
        group_members.sort();
        group_members.dedup();
    }
    Ok(Some(AccountFacts {
        uid: pwd.pw_uid,
        gid: pwd.pw_gid,
        home: PathBuf::from(home),
        shell,
        locked: shadow_locked(name)?,
        groups,
        own_group: own.map(|(gid, _)| gid),
        group_members,
    }))
}

/// Every account whose primary group is `gid`, from the whole account database (local and network).
fn primary_members(gid: u32) -> Result<Vec<String>> {
    let mut found = Vec::new();
    // SAFETY: setpwent/getpwent/endpwent walk the account database in this one thread; each entry's strings are read
    // before the next call.
    unsafe {
        libc::setpwent();
        loop {
            let p = libc::getpwent();
            if p.is_null() {
                break;
            }
            if (*p).pw_gid == gid {
                found.push(CStr::from_ptr((*p).pw_name).to_string_lossy().into_owned());
            }
        }
        libc::endpwent();
    }
    Ok(found)
}

/// Whether the account's password is locked in /etc/shadow: its password field starts `!` or `*`. An account with no
/// local shadow entry is NOT counted as locked.
fn shadow_locked(name: &str) -> Result<bool> {
    let text = match std::fs::read_to_string("/etc/shadow") {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(failed(format!("reading /etc/shadow: {e}"))),
    };
    Ok(password_locked(&text, name))
}

/// Whether `name`'s entry in the shadow file's text has a locked password field (`!` or `*` first).
fn password_locked(shadow: &str, name: &str) -> bool {
    let prefix = format!("{name}:");
    shadow
        .lines()
        .find(|l| l.starts_with(&prefix))
        .and_then(|l| l.split(':').nth(1))
        .is_some_and(|field| field.starts_with('!') || field.starts_with('*'))
}

/// The groups install gives a service user besides its own: `docker` for the gateway's, `ekka-gateway` for the
/// Enclave's (and `docker` there too, which install then takes away, so an earlier mistake is repaired, not refused).
fn allowed_groups(name: &str) -> Result<Vec<u32>> {
    let docker = group_by_name("docker")?.map(|(g, _)| g);
    Ok(if name == GATEWAY_USER {
        docker.into_iter().collect()
    } else {
        group_by_name(GATEWAY_USER)?.map(|(g, _)| g).into_iter().chain(docker).collect()
    })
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

/// Install's own record of what it made outside its own folders: the service accounts it created, by uid and gid, and
/// the sha256 of each file it wrote in a shared folder. Root's, 0600, in the machine folder. Reuse and purge trust
/// this record, never an account's name or look, nor a file's name, alone.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Installed {
    #[serde(default)]
    pub accounts: std::collections::BTreeMap<String, (u32, u32)>,
    #[serde(default)]
    pub files: std::collections::BTreeMap<String, String>,
}

const MACHINE_DIR: &str = "/var/lib/ekka-desk-host/machine";
const INSTALLED: &str = "installed.json";

/// Install's record, or an empty one when there is none yet.
pub fn read_installed() -> Result<Installed> {
    let dir = match crate::fsx::walk_trusted(Path::new(MACHINE_DIR), Path::new("/"), 0, None)? {
        crate::fsx::Walk::Found(fd, _) => fd,
        crate::fsx::Walk::Missing(_) => return Ok(Installed::default()),
    };
    match crate::fsx::read_at(&dir, INSTALLED, 64 * 1024)? {
        None => Ok(Installed::default()),
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
            refused(format!("{MACHINE_DIR}/{INSTALLED} is not install's record ({e}); nothing was changed"))
        }),
    }
}

/// Writes install's record, root's and 0600, replacing it atomically.
pub fn write_installed(rec: &Installed) -> Result<()> {
    let dir = crate::fsx::open_trusted_dir(Path::new(MACHINE_DIR), Path::new("/"), 0, Some(0o755))?;
    let mut bytes = serde_json::to_vec_pretty(rec).map_err(|e| failed(e.to_string()))?;
    bytes.push(b'\n');
    crate::fsx::write_at(&dir, INSTALLED, &bytes, 0o600, crate::fsx::Owner { uid: 0, gid: 0 })?;
    Ok(())
}

/// Records the sha256 of each shared file install has just written (only those there now).
pub fn record_installed_files(paths: &[&Path]) -> Result<()> {
    let mut rec = read_installed()?;
    for p in paths {
        if let Ok(bytes) = std::fs::read(p) {
            rec.files.insert(p.display().to_string(), crate::util::sha256_hex(&bytes));
        }
    }
    write_installed(&rec)
}

/// Whether a shared file is still exactly what install wrote (by its record): only then may purge remove it.
pub fn file_is_installs(rec: &Installed, path: &Path) -> bool {
    let Some(want) = rec.files.get(&path.display().to_string()) else { return false };
    std::fs::read(path).is_ok_and(|b| &crate::util::sha256_hex(&b) == want)
}

/// Whether a service account is there and this installer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    Missing,
    /// In install's record, by uid and gid, and as install makes it.
    Installers,
    /// As install makes it, with no record yet, on a server this installer already bound: made before install kept
    /// a record. Recorded on the next install.
    Adopt,
    Stranger(String),
}

/// Checks the account named `name` against install's record and what install makes. Root only.
pub fn check_ours(name: &str, rec: &Installed) -> Result<Account> {
    let Some(f) = account_facts(name)? else { return Ok(Account::Missing) };
    if let Some(why) = not_our_account(&f, &service_home(name), &allowed_groups(name)?, may_hold(name)) {
        return Ok(Account::Stranger(why));
    }
    Ok(match rec.accounts.get(name) {
        Some(&(uid, gid)) if uid == f.uid && gid == f.gid => Account::Installers,
        Some(&(uid, gid)) => {
            Account::Stranger(format!("it is uid {} gid {}, not the uid {uid} gid {gid} install made", f.uid, f.gid))
        }
        None if Path::new(MACHINE_DIR).join("binding.json").exists() => Account::Adopt,
        None => Account::Stranger("install has no record of making it".into()),
    })
}

/// What install will do to the two service users, decided before anything changes.
#[derive(Debug, Default)]
pub struct UsersPlan {
    make: Vec<(&'static str, PathBuf, GroupFor)>,
    adopt: Vec<&'static str>,
}

/// Read only: every service user that exists must be this installer's (an account someone else made by the same name
/// is refused by name and never given Docker or a socket), and every missing one has a safe group. Nothing changes.
pub fn plan_service_users() -> Result<UsersPlan> {
    require_root()?;
    if group_by_name("docker")?.is_none() {
        return Err(refused(
            "Docker Engine is not installed (no `docker` group). Install Docker Engine from Docker's own packages \
             (https://docs.docker.com/engine/install/), then run install again; nothing was changed",
        ));
    }
    let rec = read_installed()?;
    let mut plan = UsersPlan::default();
    for name in [SERVICE_USER, GATEWAY_USER] {
        match check_ours(name, &rec)? {
            Account::Installers => {}
            Account::Adopt => plan.adopt.push(name),
            Account::Stranger(why) => {
                return Err(refused(format!(
                    "an account named {name} already exists and is not this installer's service account: {why}. \
                     Remove or rename it, then run install again; nothing was changed"
                )))
            }
            Account::Missing => match group_for(name, group_by_name(name)?, may_hold(name)) {
                GroupFor::Refuse(why) => return Err(refused(why)),
                g => plan.make.push((name, service_home(name), g)),
            },
        }
    }
    Ok(plan)
}

/// The two service users and their groups, made once (system accounts, no login, no password, homes under `D`
/// that the install makes), with exactly the memberships they need: `ekka-gateway` in `docker`, `ekka` in
/// `ekka-gateway` (so the Enclave can give its interceptor socket that group), and `ekka` never in `docker`.
/// Each account made (or adopted) is recorded by uid and gid before any membership is given. Run only with the plan
/// `plan_service_users` made. Returns what changed.
pub fn apply_service_users(plan: UsersPlan) -> Result<Vec<String>> {
    require_root()?;
    let mut changes = Vec::new();
    let mut rec = read_installed()?;
    for (name, home, g) in plan.make {
        let home = home.display().to_string();
        let mut args = vec!["--system", "--no-create-home", "--home-dir", &home, "--shell", "/usr/sbin/nologin"];
        match g {
            GroupFor::Reuse => args.extend(["--gid", name]),
            _ => args.push("--user-group"),
        }
        args.push(name);
        run_root("useradd", &args, &format!("making the service user {name}"))?;
        let f = account_facts(name)?.ok_or_else(|| failed(format!("{name} was made and cannot be found")))?;
        rec.accounts.insert(name.to_string(), (f.uid, f.gid));
        write_installed(&rec)?;
        changes.push(match g {
            GroupFor::Reuse => format!("made the service user {name}, in the group {name} an earlier install left"),
            _ => format!("made the service user {name}"),
        });
    }
    for name in plan.adopt {
        let f = account_facts(name)?.ok_or_else(|| failed(format!("{name} is gone")))?;
        rec.accounts.insert(name.to_string(), (f.uid, f.gid));
        write_installed(&rec)?;
        changes.push(format!("recorded the service user {name} an earlier install made"));
    }
    // Each account is checked again against the record now: the memberships below go only to install's accounts.
    for name in [SERVICE_USER, GATEWAY_USER] {
        match check_ours(name, &rec)? {
            Account::Installers => {}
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
    /// A group of that name an earlier install left (a purge removes the user; the group outlived it while the
    /// other service user was still in it): a system group holding nobody but who may hold it, used again.
    Reuse,
    /// A group of that name nobody may trust: refused, nothing changed.
    Refuse(String),
}

/// Whether a missing service user `name` may use an existing group of the same name. It is the group that may
/// reach the Enclave's interceptor socket (`ekka-gateway`) or own the Enclave's files (`ekka`), so it is used again
/// only when it is a system group (gid below 1000) whose members are all in `may_hold`. A person or account added
/// to it would gain that access silently. An account whose PRIMARY group it is is not seen here; making one takes
/// root, which this host trusts.
pub fn group_for(name: &str, existing: Option<(u32, Vec<String>)>, may_hold: &[&str]) -> GroupFor {
    let Some((gid, members)) = existing else {
        return GroupFor::New;
    };
    if gid >= 1000 {
        return GroupFor::Refuse(format!(
            "a group {name} exists with gid {gid}, which is not a system group, so it is not this host's; rename or \
             remove it (groupdel {name}), then run install again; nothing was changed"
        ));
    }
    let strangers: Vec<&str> = members.iter().map(String::as_str).filter(|m| !may_hold.contains(m)).collect();
    if !strangers.is_empty() {
        return GroupFor::Refuse(format!(
            "the group {name} exists and holds {}, who may not: it gives the desk services' access. Remove them \
             (gpasswd --delete <user> {name}) or the group (groupdel {name}), then run install again; nothing was \
             changed",
            strangers.join(", ")
        ));
    }
    GroupFor::Reuse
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
    User { uid: u32::MAX, gid: u32::MAX, name: SERVICE_USER.to_string(), home: service_home(SERVICE_USER) }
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
}

/// What the services are given.
pub struct ServiceInputs<'a> {
    pub ekka: &'a Path,
    pub env: &'a str,
    pub gateway_key_b64: &'a str,
    /// This installation's id: the adapter's subject is `adapter/<installation id>`, as Govern issues it.
    pub installation_id: &'a str,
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
    // No executor keys here: `ekka desk setup --this-server` writes them into the Enclave's own enclave.env.
    Agent {
        label: LABEL_ENCLAVE,
        program: vec![s(i.ekka), "enclave".into(), "start".into()],
        env,
        working_dir: l.enclave_home(),
        log: l.logs().join("enclave.log"),
        user: SERVICE_USER,
        groups: vec![GATEWAY_USER],
        writes: vec![l.enclave_home(), l.run_dir(), l.interceptor_dir(), l.permits_dir()],
        after: vec!["network-online.target"],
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
    u.push_str("\n[Install]\nWantedBy=multi-user.target\n");
    u
}

/// What systemd says about one service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    pub loaded: bool,
    pub running: bool,
    pub pid: Option<u32>,
}

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `loaded` means systemd has the unit enabled (it starts at boot); `running` that it runs now.
pub fn service_state(_uid: u32, label: &str) -> ServiceState {
    let out = Command::new(SYSTEMCTL)
        .args(["show", "--property=UnitFileState,ActiveState,MainPID", "--", &format!("{label}.service")])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => parse_show(&String::from_utf8_lossy(&o.stdout)),
        _ => ServiceState { loaded: false, running: false, pid: None },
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
    }
}

fn systemctl(args: &[&str], what: &str) -> Result<()> {
    run_root(SYSTEMCTL, args, what)
}

/// Starts one service (and enables it at boot), restarting it when its unit file changed.
pub fn bootstrap(_uid: u32, label: &str, _unit: &Path, changed: bool) -> Result<()> {
    let unit = format!("{label}.service");
    if changed {
        systemctl(&["daemon-reload"], "reloading systemd's units")?;
    }
    let state = service_state(0, label);
    if state.loaded && state.running && !changed {
        return Ok(());
    }
    systemctl(&["enable", "--", &unit], &format!("enabling {label}"))?;
    if state.running && changed {
        systemctl(&["restart", "--", &unit], &format!("restarting {label}"))
    } else {
        systemctl(&["start", "--", &unit], &format!("starting {label}"))
    }
}

/// Stops one service and disables it at boot.
pub fn bootout(_uid: u32, label: &str) -> Result<()> {
    systemctl(&["disable", "--now", "--", &format!("{label}.service")], &format!("stopping {label}"))
}

/// Restarts a running service, so it reads its configuration again.
pub fn kickstart(_uid: u32, label: &str) -> Result<()> {
    systemctl(&["restart", "--", &format!("{label}.service")], &format!("restarting {label}"))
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
/// the program installed from those very bytes.
pub fn bootstrap_command(version: &str) -> String {
    format!(
        r#"/usr/bin/sudo /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root /bin/sh -euc '
v={version}
case "$(/usr/bin/uname -m)" in
  x86_64) t=x86_64-unknown-linux-musl; c=cosign-linux-amd64; s={COSIGN_SHA256_AMD64} ;;
  aarch64) t=aarch64-unknown-linux-musl; c=cosign-linux-arm64; s={COSIGN_SHA256_ARM64} ;;
  *) echo "there is no ekka-desk-host for $(/usr/bin/uname -m)" >&2; exit 1 ;;
esac
L=/usr/local/libexec/ekka-desk-host
for p in /usr /usr/local /usr/local/libexec "$L"; do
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

    /// A purge used to leave `ekka-gateway` behind (measured on a server: `useradd: group ekka-gateway exists`).
    /// The leftover is used again only as a system group holding nobody but the Enclave's user.
    #[test]
    fn a_service_group_is_used_again_only_when_it_is_the_hosts_own() {
        assert_eq!(group_for("ekka-gateway", None, &["ekka"]), GroupFor::New);
        assert_eq!(group_for("ekka-gateway", Some((987, vec![])), &["ekka"]), GroupFor::Reuse);
        assert_eq!(group_for("ekka-gateway", Some((987, vec!["ekka".into()])), &["ekka"]), GroupFor::Reuse);
        let GroupFor::Refuse(why) =
            group_for("ekka-gateway", Some((987, vec!["ekka".into(), "mallory".into()])), &["ekka"])
        else {
            panic!("a stranger in the group is refused")
        };
        assert!(why.contains("mallory") && why.contains("nothing was changed"), "{why}");
        assert!(!why.contains("ekka,"), "only the stranger is named: {why}");
        let GroupFor::Refuse(why) = group_for("ekka", Some((1001, vec![])), &[]) else {
            panic!("a person's group is refused")
        };
        assert!(why.contains("gid 1001") && why.contains("not a system group"), "{why}");
        assert!(matches!(group_for("ekka", Some((986, vec!["ekka-gateway".into()])), &[]), GroupFor::Refuse(_)));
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
        let e = render_plist(&enclave_agent(&l, &inputs()));
        assert!(!e.contains("Requires=docker.service") && !e.contains("docker"), "{e}");
        // An environment value is one quoted word: a `$` or `%` in it is never expanded by systemd.
        assert_eq!(quote("a$b%c\"d"), "\"a$$b%%c\\\"d\"");
    }

    #[test]
    fn systemctl_show_says_enabled_and_running_and_the_pid_only_while_running() {
        let st = parse_show("UnitFileState=enabled\nActiveState=active\nMainPID=4242\n");
        assert_eq!(st, ServiceState { loaded: true, running: true, pid: Some(4242) });
        let st = parse_show("UnitFileState=disabled\nActiveState=inactive\nMainPID=0\n");
        assert_eq!(st, ServiceState { loaded: false, running: false, pid: None });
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

    fn gateway_facts() -> AccountFacts {
        AccountFacts {
            uid: 998,
            gid: 998,
            home: PathBuf::from("/var/lib/ekka-desk-host/gateway"),
            shell: "/usr/sbin/nologin".into(),
            locked: true,
            groups: vec![998, 999],
            own_group: Some(998),
            group_members: vec!["ekka".into()],
        }
    }

    /// An account by a service user's name is this installer's only when it is exactly what install makes; every
    /// difference is named, so install never gives a stranger's account Docker and purge never removes it.
    #[test]
    fn an_existing_account_is_ours_only_when_it_is_what_install_makes() {
        let home = Path::new("/var/lib/ekka-desk-host/gateway");
        assert_eq!(not_our_account(&gateway_facts(), home, &[999], &["ekka"]), None);
        type Change = fn(&mut AccountFacts);
        let cases: [(&str, Change); 8] = [
            ("not a system account", |f| f.uid = 1001),
            ("not a system account", |f| f.uid = 0),
            ("its home is", |f| f.home = PathBuf::from("/home/ekka-gateway")),
            ("it can log in", |f| f.shell = "/bin/bash".into()),
            ("its password is not locked", |f| f.locked = false),
            ("its primary group is not its own", |f| f.own_group = Some(5)),
            ("other groups", |f| f.groups.push(27)),
            ("its group also holds", |f| f.group_members.push("mallory".into())),
        ];
        for (why, change) in cases {
            let mut f = gateway_facts();
            change(&mut f);
            let got = not_our_account(&f, home, &[999], &["ekka"]);
            assert!(got.as_deref().is_some_and(|g| g.contains(why)), "{why}: {got:?}");
        }
    }

    /// A password is locked only by its own shadow entry; an account with no local entry is not a locked one.
    #[test]
    fn a_password_is_locked_only_by_its_own_shadow_entry() {
        let shadow = "root:$6$abc:1::::::\nekka:!:20000::::::\nekka-gateway:*:20000::::::\nmallory:$6$x:1::::::\n";
        assert!(password_locked(shadow, "ekka") && password_locked(shadow, "ekka-gateway"));
        assert!(!password_locked(shadow, "mallory"), "a password hash is not locked");
        assert!(!password_locked(shadow, "ekk"), "a prefix of another name is not its entry");
        assert!(!password_locked(shadow, "nobody-here"), "no local entry is not locked");
    }

    /// What the program prints when it refuses to run from anywhere but its root-owned copy is the README's command,
    /// character for character: the guide and the program can never teach two different placements.
    #[test]
    fn the_printed_placement_command_is_the_readmes_word_for_word() {
        let readme = include_str!("../../README.md");
        let block = readme
            .split("### On a Linux server")
            .nth(1)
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
