//! Decide what to do about the local Docker Engine before changing host accounts.
mod apt;
mod socket_acl;

use socket_acl::SocketAcl;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};

use crate::error::{failed, refused, Result};
use crate::fsx::{self, Owner, Wrote};
use crate::runtime::docker::{Docker, Info};

const FINGERPRINT: &str = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88";
const PREREQUISITE: &str = "Docker Engine is missing. Install Docker Engine from https://docs.docker.com/engine/install/ and start docker.service.";
const PACKAGES: [&str; 3] = ["docker-ce", "docker-ce-cli", "containerd.io"];
const CONFLICTS: &[&str] = &[
    "docker.io",
    "podman-docker",
    "docker-desktop",
    "containerd",
    "runc",
    "docker-compose",
    "docker-compose-v2",
    "docker-doc",
    "docker-buildx",
];

pub fn require_admin(orgs: Option<&serde_json::Value>, org: &str) -> Result<()> {
    let authorized = orgs.and_then(|v| v["organizations"].as_array()).is_some_and(|rows| {
        rows.iter()
            .any(|r| r["org_id"] == org && r["active"] == true && matches!(r["role"].as_str(), Some("owner" | "admin")))
    });
    if authorized {
        Ok(())
    } else {
        Err(refused("Docker installation needs a signed-in owner or admin of the selected organization. Use a host release with sign-in before machine setup, or provision Docker Engine first."))
    }
}

pub const GROUP_WARNING: &str = "other logins can control Docker on this server, including desks";

/// The docker group, and every account besides the gateway's own user that can use it: named in its member list,
/// holding it as its primary group, or given it as a supplementary group by NSS. Sorted, each once.
#[derive(Debug, PartialEq, Eq)]
struct DockerGroup {
    gid: u32,
    others: Vec<String>,
}

impl DockerGroup {
    fn other_members(&self) -> bool {
        !self.others.is_empty()
    }

    fn add(&mut self, more: impl IntoIterator<Item = String>) {
        self.others.extend(more);
        self.others.sort();
        self.others.dedup();
    }
}

/// An account name as the administrator should read it: the name, when it is plain text; never a control character
/// from the account database on this terminal.
fn shown_account(name: &str) -> String {
    if !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_graphic()) {
        name.to_string()
    } else {
        "(an account whose name is not plain text)".to_string()
    }
}

/// The refusal before Docker is installed, naming every account that could control it.
fn group_refusal(others: &[String]) -> String {
    let names: Vec<String> = others.iter().map(|n| shown_account(n)).collect();
    format!(
        "These accounts can control Docker on this server: {}. Remove them from the docker group, or install with \
         --no-docker-install",
        names.join(", ")
    )
}

fn docker_group(code: Option<i32>, stdout: &[u8], gateway: &str) -> Result<Option<DockerGroup>> {
    if code == Some(2) && stdout.is_empty() {
        return Ok(None);
    }
    let invalid = || refused("Cannot verify the docker group. Check the system group database.");
    let row = std::str::from_utf8(stdout).ok().filter(|_| code == Some(0)).ok_or_else(invalid)?;
    let fields: Vec<_> = row.trim_end_matches('\n').split(':').collect();
    let ["docker", _, gid, members] = fields.as_slice() else { return Err(invalid()) };
    let gid = gid.parse().map_err(|_| invalid())?;
    let mut group = DockerGroup { gid, others: Vec::new() };
    group.add(members.split(',').filter(|name| !name.is_empty() && *name != gateway).map(str::to_string));
    Ok(Some(group))
}

fn audit_group() -> Result<Option<DockerGroup>> {
    // getent sees the host's NSS configuration even when this installer is statically linked.
    let out = tool("/usr/bin/getent", &["group", "docker"])?;
    audit(
        out.status.code(),
        &out.stdout,
        crate::platform::GATEWAY_USER,
        || checked("/usr/bin/getent", &["passwd"]),
        |users| {
            let mut args = vec!["--", "initgroups"];
            args.extend_from_slice(users);
            checked("/usr/bin/getent", &args)
        },
    )
}

/// The docker group (`getent group docker`'s exit code and row) and every account besides `gateway` that can use it.
/// Every source is read, even once one names an account, so a refusal names them all.
fn audit(
    code: Option<i32>,
    row: &[u8],
    gateway: &str,
    passwd: impl FnOnce() -> Result<String>,
    supplementary: impl Fn(&[&str]) -> Result<String>,
) -> Result<Option<DockerGroup>> {
    let Some(mut group) = docker_group(code, row, gateway)? else { return Ok(None) };
    group.add(other_group_holders(group.gid, gateway, &passwd()?, supplementary)?);
    Ok(Some(group))
}

/// Every account besides `gateway` that holds `gid` as its primary group (`passwd`) or as a supplementary group
/// (`supplementary`, NSS's answer for a batch of accounts).
fn other_group_holders(
    gid: u32,
    gateway: &str,
    passwd: &str,
    supplementary: impl Fn(&[&str]) -> Result<String>,
) -> Result<Vec<String>> {
    let unknown = || refused("Cannot verify docker group membership. Check the system account database.");
    let mut users = Vec::new();
    let mut found = Vec::new();
    for row in passwd.lines() {
        let mut fields = row.split(':');
        let name = fields.next().filter(|s| !s.is_empty()).ok_or_else(unknown)?;
        let primary: u32 = fields.nth(2).and_then(|s| s.parse().ok()).ok_or_else(unknown)?;
        if name != gateway {
            if primary == gid {
                found.push(name.to_string());
            }
            users.push(name);
        }
    }
    if passwd.is_empty() {
        return Err(unknown());
    }
    // NSS can supply supplementary groups that are absent from the group's member list.
    for chunk in users.chunks(128) {
        let groups = supplementary(chunk)?;
        let mut rows = groups.lines();
        for name in chunk {
            let mut fields = rows.next().ok_or_else(unknown)?.split_whitespace();
            if fields.next() != Some(*name) {
                return Err(unknown());
            }
            for field in fields {
                if field.parse::<u32>().map_err(|_| unknown())? == gid {
                    found.push(name.to_string());
                }
            }
        }
        if rows.next().is_some() {
            return Err(unknown());
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

fn before_packages(
    read_nsswitch: impl FnOnce() -> std::io::Result<String>,
    group: Option<DockerGroup>,
    default_acl: Option<&[u8]>,
) -> Result<()> {
    const REMEDY: &str = "Provision Docker Engine yourself, then install with --no-docker-install.";
    let config = read_nsswitch().map_err(|e| refused(format!("Cannot read /etc/nsswitch.conf: {e}. {REMEDY}")))?;
    let config = config.replace("\\\n", " ");
    let mut nonlocal = std::collections::BTreeSet::new();
    for line in config.lines() {
        let Some((database, sources)) = line.split('#').next().unwrap_or_default().split_once(':') else { continue };
        if !["passwd", "group"].iter().any(|name| database.trim().eq_ignore_ascii_case(name)) {
            continue;
        }
        let mut rest = sources.trim_start();
        while !rest.is_empty() {
            if let Some(action) = rest.strip_prefix('[') {
                let (_, tail) = action.split_once(']').ok_or_else(|| {
                    refused(format!("Cannot read the {database} rules in /etc/nsswitch.conf. {REMEDY}"))
                })?;
                rest = tail.trim_start();
            } else {
                let end = rest.find(|c: char| c.is_whitespace() || c == '[').unwrap_or(rest.len());
                let source = &rest[..end];
                if !matches!(source, "files" | "systemd" | "altfiles") {
                    nonlocal.insert(source);
                }
                rest = rest[end..].trim_start();
            }
        }
    }
    if !nonlocal.is_empty() {
        let names = nonlocal.into_iter().collect::<Vec<_>>().join(", ");
        return Err(refused(format!("Cannot verify everyone in the docker group because these account or group sources may omit members: {names}. {REMEDY}")));
    }
    if let Some(g) = group.as_ref().filter(|g| g.other_members()) {
        return Err(refused(group_refusal(&g.others)));
    }
    SocketAcl::ParentDefault.check(default_acl, group.map(|g| g.gid))
}

fn check_socket_units(top: &Path) -> Result<()> {
    let conflict = |path: &Path| {
        refused(format!(
            "Existing Docker socket configuration at {}. Review and move it aside before installing Docker Engine.",
            path.display()
        ))
    };
    let inspect = |path: &Path, e| failed(format!("Cannot inspect {}: {e}. Check its permissions.", path.display()));
    for dir in [
        "etc/systemd/system.control",
        "run/systemd/system.control",
        "run/systemd/transient",
        "run/systemd/generator.early",
        "etc/systemd/system",
        "etc/systemd/system.attached",
        "run/systemd/system",
        "run/systemd/system.attached",
        "run/systemd/generator",
        "usr/local/lib/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
        "run/systemd/generator.late",
    ] {
        let unit = top.join(dir).join("docker.socket");
        match unit.symlink_metadata() {
            Ok(_) => return Err(conflict(&unit)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(inspect(&unit, e)),
        }
        for name in ["docker.socket.d", "socket.d"] {
            let drop_ins = unit.with_file_name(name);
            let entries = match std::fs::read_dir(&drop_ins) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(inspect(&drop_ins, e)),
            };
            for entry in entries {
                let path = entry.map_err(|e| inspect(&drop_ins, e))?.path();
                if path.extension().is_some_and(|ext| ext == "conf") {
                    return Err(conflict(&path));
                }
            }
        }
    }
    Ok(())
}

const SOCKET_REMEDY: &str =
    "Configure docker.socket for root:docker with mode 0660. Remove conflicting ACL entries and restart docker.socket and docker.service.";

fn check_access(
    group: Option<DockerGroup>,
    socket: bool,
    uid: u32,
    gid: u32,
    mode: u32,
    access_acl: Option<&[u8]>,
) -> Result<Option<&'static str>> {
    let group = group.ok_or_else(|| refused("Docker Engine has no docker group. Restore the group with sudo groupadd --system docker and restart docker.socket and docker.service."))?;
    if !socket || uid != 0 || gid != group.gid || mode & 0o7777 != 0o660 {
        return Err(refused(format!("Unsafe /var/run/docker.sock. {SOCKET_REMEDY}")));
    }
    SocketAcl::LiveAccess.check(access_acl, Some(group.gid))?;
    Ok(group.other_members().then_some(GROUP_WARNING))
}

pub fn socket_access(path: &Path) -> Result<Option<&'static str>> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| refused(format!("Cannot verify {}: {e}. {SOCKET_REMEDY}", path.display())))?;
    let acl = SocketAcl::LiveAccess.read(path)?;
    check_access(audit_group()?, meta.file_type().is_socket(), meta.uid(), meta.gid(), meta.mode(), acl.as_deref())
}

fn apt_arch(release: &str, cpu: &str) -> Option<&'static str> {
    let field = |key: &str| {
        release
            .lines()
            .filter_map(|s| s.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.trim_matches(['"', '\'']))
    };
    if (field("ID"), field("VERSION_ID"), field("VERSION_CODENAME")) != (Some("ubuntu"), Some("24.04"), Some("noble")) {
        return None;
    }
    match cpu {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

fn tool(path: &str, args: &[&str]) -> Result<Output> {
    command(path, Path::new("/"))
        .args(args)
        .output()
        .map_err(|e| failed(format!("Cannot run {path}: {e}. Check that the program is installed.")))
}

fn command(path: &str, dir: &Path) -> Command {
    let mut cmd = crate::platform::system_command(path);
    cmd.env("HOME", "/root").env("LC_ALL", "C").env("DEBIAN_FRONTEND", "noninteractive").current_dir(dir);
    cmd
}

fn checked(path: &str, args: &[&str]) -> Result<String> {
    let out = tool(path, args)?;
    if !out.status.success() {
        return Err(failed(format!(
            "{path} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout).map_err(|_| failed(format!("{path} returned unreadable output")))
}

fn snap_installed(sequence: Option<&[u8]>) -> Result<bool> {
    let Some(bytes) = sequence else { return Ok(false) };
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| refused("Docker's snap record is unreadable. Check sudo snap list docker before continuing."))?;
    value["sequence"].as_array().map(|revisions| !revisions.is_empty()).ok_or_else(|| {
        refused("Docker's snap record has no revision list. Check sudo snap list docker before continuing.")
    })
}

fn installed(inventory: &str, name: &str) -> bool {
    inventory
        .lines()
        .filter_map(|s| s.split_once('\t'))
        .any(|(p, state)| p == name && !matches!(state, "not-installed" | "config-files"))
}

#[derive(Debug, PartialEq)]
enum Action {
    Probe,
    Install(&'static str),
}

struct Facts<'a> {
    arch: Option<&'static str>,
    packages: &'a str,
    snap: bool,
    unit: &'a str,
    traces: bool,
    no_install: bool,
}

fn decide(f: &Facts<'_>) -> Result<Action> {
    if f.snap {
        return Err(refused("A Docker snap is installed. Migrate its workloads, then run sudo snap remove docker."));
    }
    let conflicts: Vec<_> = CONFLICTS.iter().copied().filter(|p| installed(f.packages, p)).collect();
    if !conflicts.is_empty() {
        return Err(refused(format!(
            "Conflicting container packages are installed. Migrate their workloads, then run sudo apt remove {}.",
            conflicts.join(" ")
        )));
    }
    let field = |value: &str| f.unit.lines().any(|s| s == value);
    if field("LoadState=loaded") {
        if field("ActiveState=active") {
            return Ok(Action::Probe);
        }
        return Err(refused("Docker Engine is stopped or failed. Check sudo journalctl -u docker.service, fix the reported error, then run sudo systemctl start docker.service."));
    }
    if field("LoadState=masked") {
        return Err(refused("Docker Engine is masked. Run sudo systemctl unmask docker.service and sudo systemctl start docker.service."));
    }
    if installed(f.packages, "docker-ce") {
        return Err(refused("Docker Engine has no usable service. Run sudo apt install --reinstall docker-ce and sudo systemctl start docker.service."));
    }
    if f.traces || PACKAGES.iter().any(|p| installed(f.packages, p)) {
        return Err(refused("A container runtime or partial Docker installation is present without docker.service. Migrate its workloads and restore Docker Engine and its systemd unit before installing the desk host."));
    }
    match f.arch {
        Some(arch) if !f.no_install && field("LoadState=not-found") => Ok(Action::Install(arch)),
        _ => Err(refused(PREREQUISITE)),
    }
}

fn verify_health(docker: &Docker, cpu: &str) -> Result<Info> {
    let probe = || {
        docker.ping()?;
        docker.verify_engine()?;
        let info = docker.info()?;
        if info.os_type != "linux" || info.arch != cpu {
            return Err(refused(format!(
                "The daemon reports {}/{}. Start the native linux/{cpu} Docker Engine.",
                info.os_type, info.arch
            )));
        }
        Ok(info)
    };
    probe().map_err(|e| {
        refused(format!(
            "{}. Check sudo journalctl -u docker.service, fix the daemon, and start docker.service.",
            e.reason
        ))
    })
}

const DOCKER_KEY: &str = "/etc/apt/keyrings/docker.asc";

fn repository(arch: &str, key: &Path) -> String {
    format!("Types: deb\nURIs: https://download.docker.com/linux/ubuntu\nSuites: noble\nComponents: stable\nArchitectures: {arch}\nSigned-By: {}\n", key.display())
}

// GnuPG lists primary and subkey fingerprints separately. Accept exactly one primary key.
fn verify_key(list: &str) -> Result<()> {
    let mut primary = false;
    let mut fingerprints = Vec::new();
    let mut count = 0;
    for line in list.lines() {
        let mut fields = line.split(':');
        match fields.next() {
            Some("pub") => {
                count += 1;
                primary = true;
            }
            Some("sub") => primary = false,
            Some("fpr") if primary => {
                fingerprints.push(fields.nth(8));
                primary = false;
            }
            _ => {}
        }
    }
    if count != 1 || fingerprints != [Some(FINGERPRINT)] {
        return Err(refused("Docker's signing key does not match its published fingerprint. Check the key at download.docker.com before installing Docker Engine."));
    }
    Ok(())
}

fn package_paths<'a>(archives: &'a [std::path::PathBuf], arch: &str) -> Result<Vec<&'a str>> {
    let mut args = Vec::new();
    for name in PACKAGES {
        let mut found = archives.iter().filter(|p| {
            p.file_name().and_then(|s| s.to_str()).is_some_and(|s| {
                s.split_once('_')
                    .is_some_and(|(package, rest)| package == name && rest.ends_with(&format!("_{arch}.deb")))
            })
        });
        let path = found.next().and_then(|p| p.to_str()).filter(|_| found.next().is_none()).ok_or_else(|| {
            failed(format!(
                "Apt did not download exactly one {name} package for {arch}. Check Docker's noble repository."
            ))
        })?;
        args.push(path);
    }
    Ok(args)
}

fn configure_repository(top: &Path, root: Owner, arch: &str, listing: &str, key: &str) -> Result<()> {
    verify_key(listing)?;
    if !key.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Err(failed("GnuPG did not export Docker's verified key"));
    }
    let sources = fsx::open_trusted_dir(&top.join("etc/apt/sources.list.d"), top, root.uid, None)?;
    let keys = fsx::open_trusted_dir(&top.join("etc/apt/keyrings"), top, root.uid, Some(0o755))?;
    if fsx::write_at(&keys, "docker.asc", key.as_bytes(), 0o644, root)? == Wrote::Changed {
        println!("   Installed Docker's verified apt key.");
    }
    if fsx::write_at(&sources, "docker.sources", repository(arch, Path::new(DOCKER_KEY)).as_bytes(), 0o644, root)?
        == Wrote::Changed
    {
        println!("   Added Docker's Ubuntu noble apt repository for {arch}.");
    }
    Ok(())
}

fn install(arch: &str, socket: &Path) -> Result<()> {
    let top = Path::new("/");
    let root = Owner { uid: 0, gid: 0 };
    check_socket_units(top)?;
    let parent = socket.parent().ok_or_else(|| refused("Cannot locate the Docker socket's parent directory."))?;
    let default_acl = SocketAcl::ParentDefault.read(parent)?;
    before_packages(|| std::fs::read_to_string("/etc/nsswitch.conf"), audit_group()?, default_acl.as_deref())?;
    apt::preflight(top, root.uid)?;
    let stage = apt::stage(top, root.uid)?;
    let key = crate::net::get("https://download.docker.com/linux/ubuntu/gpg", 128 * 1024)?;
    let tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(stage.path())
        .map_err(|e| failed(format!("Creating a private key verification directory: {e}")))?;
    let file = tmp.path().join("key");
    std::fs::write(&file, key).map_err(|e| failed(format!("Staging Docker's signing key: {e}")))?;
    let home = tmp.path().to_str().expect("ASCII temporary path");
    let gpg = "/usr/bin/gpg";
    checked(
        gpg,
        &[
            "--batch",
            "--no-options",
            "--no-autostart",
            "--homedir",
            home,
            "--import",
            file.to_str().expect("ASCII key path"),
        ],
    )?;
    let listing = checked(
        gpg,
        &[
            "--batch",
            "--no-options",
            "--no-autostart",
            "--homedir",
            home,
            "--with-colons",
            "--fingerprint",
            "--list-keys",
        ],
    )?;
    // Export only the verified key, so apt never parses unchecked trailing input.
    let key = checked(
        gpg,
        &["--batch", "--no-options", "--no-autostart", "--homedir", home, "--armor", "--export", FINGERPRINT],
    )?;
    apt::configure_stage(top, stage.path(), root, arch, &key)?;
    configure_repository(top, root, arch, &listing, &key)?;
    apt::run(stage.path(), &["-o", "APT::Update::Error-Mode=any", "update"])?;
    println!("   Updated the apt package lists.");
    let mut download = vec!["download"];
    download.extend(PACKAGES);
    apt::run(stage.path(), &download)?;
    let entries = std::fs::read_dir(stage.path()).map_err(|e| failed(e.to_string()))?;
    let mut archives = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| failed(e.to_string()))?.path();
        if path.extension().is_some_and(|ext| ext == "deb") {
            archives.push(path);
        }
    }
    let paths = package_paths(&archives, arch)?;
    let mut args = vec!["--yes", "--no-remove", "--no-install-recommends", "install"];
    args.extend(paths);
    apt::run(stage.path(), &args)?;
    println!("   Installed docker-ce, docker-ce-cli and containerd.io.");
    checked("/usr/bin/systemctl", &["enable", "--now", "docker.service"])?;
    println!("   Enabled and started docker.service.");
    Ok(())
}

pub fn ensure(
    docker: &Docker,
    socket: &Path,
    no_install: bool,
    authorize: impl FnOnce() -> Result<()>,
) -> Result<Info> {
    let release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let cpu = checked("/usr/bin/uname", &["-m"])?;
    let arch = apt_arch(&release, cpu.trim());
    let packages = if arch.is_some() || Path::new("/usr/bin/dpkg-query").exists() {
        checked("/usr/bin/dpkg-query", &["-W", "-f=${Package}\\t${db:Status-Status}\\n"])?
    } else {
        String::new()
    };
    let sequence = match std::fs::read("/var/lib/snapd/sequence/docker.json") {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(failed(format!("Cannot inspect the Docker snap: {e}. Check sudo snap list docker."))),
    };
    let snap = snap_installed(sequence.as_deref())?
        || Path::new("/snap/docker/current").exists()
        || Path::new("/var/lib/snapd/snap/docker/current").exists();
    let unit = if Path::new("/usr/bin/systemctl").exists() {
        let out = tool("/usr/bin/systemctl", &["show", "--property=LoadState,ActiveState", "docker.service"])?;
        let unit = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() && !unit.lines().any(|s| s == "LoadState=not-found") {
            return Err(failed(format!(
                "Cannot inspect docker.service. Check systemd: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        unit.into_owned()
    } else {
        String::new()
    };
    let traces = [
        socket,
        Path::new("/usr/bin/docker"),
        Path::new("/usr/local/bin/docker"),
        Path::new("/usr/bin/podman"),
        Path::new("/usr/local/bin/podman"),
        Path::new("/usr/bin/dockerd"),
        Path::new("/usr/local/bin/dockerd"),
        Path::new("/run/podman/podman.sock"),
        Path::new("/run/containerd/containerd.sock"),
        Path::new("/var/lib/docker"),
    ]
    .iter()
    .any(|p| p.symlink_metadata().is_ok());
    let action = decide(&Facts { arch, packages: &packages, snap, unit: &unit, traces, no_install })?;
    apply(
        action,
        authorize,
        |arch| {
            if checked("/usr/bin/dpkg", &["--print-architecture"])?.trim() != arch {
                return Err(refused(PREREQUISITE));
            }
            install(arch, socket)
        },
        || {
            let warning = socket_access(socket)?;
            let info = verify_health(docker, cpu.trim())?;
            if let Some(warning) = warning {
                // Server setup can run the machine pass several times in one install command.
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| println!("warning: {warning}"));
            }
            Ok(info)
        },
    )
}

fn apply<T>(
    action: Action,
    authorize: impl FnOnce() -> Result<()>,
    install: impl FnOnce(&str) -> Result<()>,
    health: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Action::Install(arch) = action {
        authorize()?;
        install(arch)?;
    }
    health()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOBLE: &str = "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n";
    fn bare() -> Facts<'static> {
        Facts {
            arch: Some("amd64"),
            packages: "",
            snap: false,
            unit: "LoadState=not-found\nActiveState=inactive",
            traces: false,
            no_install: false,
        }
    }

    fn local_sources() -> std::io::Result<String> {
        Ok("passwd: files systemd # ldap\ngroup: files [NOTFOUND=return SUCCESS=merge] altfiles\nhosts: dns".into())
    }

    #[test]
    fn directory_sources_block_install_even_when_no_other_members_are_listed() {
        // compat can bring in directory accounts through + entries and passwd_compat, so it is not local either.
        for (database, source) in [("passwd", "sss"), ("group", "winbind"), ("passwd", "compat")] {
            let config = "passwd: files\ngroup: files"
                .replace(&format!("{database}: files"), &format!("{database}: files {source} ldap"));
            let group = Some(DockerGroup { gid: 88, others: Vec::new() });
            let reason = before_packages(|| Ok(config), group, None).unwrap_err().reason;
            for expected in [source, "ldap", "--no-docker-install"] {
                assert!(reason.contains(expected), "{reason}");
            }
        }
    }

    #[test]
    fn only_blank_supported_hosts_install() {
        for (cpu, arch) in [("x86_64", "amd64"), ("aarch64", "arm64")] {
            assert_eq!(apt_arch(NOBLE, cpu), Some(arch));
            assert_eq!(decide(&Facts { arch: Some(arch), ..bare() }).unwrap(), Action::Install(arch));
            let source = repository(arch, Path::new(DOCKER_KEY));
            for line in [
                "URIs: https://download.docker.com/linux/ubuntu",
                "Suites: noble",
                "Components: stable",
                "Signed-By: /etc/apt/keyrings/docker.asc",
                &format!("Architectures: {arch}"),
            ] {
                assert!(source.lines().any(|l| l == line));
            }
        }
        for release in
            [NOBLE.replace("ubuntu", "debian"), NOBLE.replace("24.04", "22.04"), NOBLE.replace("noble", "jammy")]
        {
            assert_eq!(apt_arch(&release, "x86_64"), None);
        }
        assert_eq!(apt_arch(NOBLE, "i686"), None);
        for f in [Facts { no_install: true, ..bare() }, Facts { arch: None, ..bare() }] {
            assert_eq!(decide(&f).unwrap_err().reason, PREREQUISITE);
        }
    }

    #[test]
    fn only_an_authorized_missing_engine_changes_the_host_and_must_pass_the_final_probe() {
        use std::cell::RefCell;
        let calls = RefCell::new(Vec::new());
        let result = apply(
            Action::Install("arm64"),
            || {
                calls.borrow_mut().push("authorized");
                Ok(())
            },
            |arch| {
                assert_eq!(arch, "arm64");
                calls.borrow_mut().push("installed");
                Ok(())
            },
            || {
                calls.borrow_mut().push("probed");
                Err::<(), _>(failed("wrong daemon architecture"))
            },
        );
        assert!(result.is_err());
        assert_eq!(*calls.borrow(), ["authorized", "installed", "probed"]);
        let refused: Result<()> = apply(
            Action::Install("amd64"),
            || require_admin(None, "tenant"),
            |_| panic!("no package change before sign-in"),
            || panic!("no post-install probe"),
        );
        assert!(refused.is_err());
        assert_eq!(
            apply(
                Action::Probe,
                || panic!("no install authorization needed"),
                |_| panic!("healthy Engine must not change"),
                || Ok(1)
            )
            .unwrap(),
            1
        );
    }

    #[test]
    fn docker_group_gate_refuses_primary_listed_and_nss_members_before_install() {
        let gateway = "ekka-gateway";
        let passwd = "ekka-gateway:x:100:88::/:/bin/false\nexample:x:101:99::/:/bin/false";
        assert_eq!(docker_group(Some(2), b"", gateway).unwrap(), None);
        for row in ["docker:x:88:", "docker:x:88:ekka-gateway"] {
            let g = docker_group(Some(0), row.as_bytes(), gateway).unwrap().unwrap();
            assert_eq!((g.gid, g.other_members()), (88, false));
        }
        assert!(docker_group(Some(1), b"", gateway).is_err());
        assert!(docker_group(Some(0), b"docker:x:invalid:", gateway).is_err());
        let check = |passwd: &str, groups: &str| other_group_holders(88, gateway, passwd, |_| Ok(groups.to_string()));
        assert!(check(passwd, "example 99 12").unwrap().is_empty());
        assert!(check(passwd, "example   ").unwrap().is_empty());
        let listed = docker_group(Some(0), b"docker:x:88:ekka-gateway,example", gateway).unwrap().unwrap();
        for found in [
            check(&passwd.replace(":99:", ":88:"), "example 88").unwrap(),
            listed.others,
            check(passwd, "example 99 88").unwrap(),
        ] {
            assert_eq!(found, ["example"]);
            let group = || Some(DockerGroup { gid: 88, others: found.clone() });
            assert_eq!(
                before_packages(local_sources, group(), None).unwrap_err().reason,
                "These accounts can control Docker on this server: example. Remove them from the docker group, or \
                 install with --no-docker-install"
            );
            assert_eq!(check_access(group(), true, 0, 88, 0o660, None).unwrap(), Some(GROUP_WARNING));
        }
        for invalid in ["", "other 99", "example invalid"] {
            assert!(check(passwd, invalid).is_err());
        }
    }

    /// The refusal names each account that can reach Docker, so the administrator knows whom to remove.
    #[test]
    fn the_docker_group_refusal_names_every_listed_account() {
        let g = docker_group(Some(0), b"docker:x:88:ekka-gateway,alice,bob", "ekka-gateway").unwrap();
        let why = before_packages(local_sources, g, None).unwrap_err().reason;
        assert!(why.contains("alice") && why.contains("bob"), "{why}");
        assert!(!why.contains("ekka-gateway"), "the gateway's own user is not an offender: {why}");
    }

    /// Accounts found three ways (listed in the group, holding it as their primary group, given it by NSS as a
    /// supplementary group) are all named in one refusal, each once, and a name that is not plain text is never
    /// printed as it is.
    #[test]
    fn every_offending_account_is_named_whichever_way_it_holds_the_group() {
        let gateway = "ekka-gateway";
        let passwd = "ekka-gateway:x:100:88::/:/bin/false\nalice:x:101:99::/:/bin/sh\nbob:x:102:88::/:/bin/sh\n\
                      carol:x:103:99::/:/bin/sh\ndave:x:104:99::/:/bin/sh";
        let supplementary = |users: &[&str]| {
            assert!(!users.contains(&gateway), "the gateway's own user is never asked about");
            Ok(users
                .iter()
                .map(|u| if *u == "dave" { format!("{u} 99 88") } else { format!("{u} 99") })
                .collect::<Vec<_>>()
                .join("\n"))
        };
        let g = audit(Some(0), b"docker:x:88:ekka-gateway,alice", gateway, || Ok(passwd.into()), supplementary)
            .unwrap()
            .unwrap();
        assert_eq!(g.others, ["alice", "bob", "dave"], "listed, primary and supplementary, each once");
        let why = before_packages(local_sources, Some(g), None).unwrap_err().reason;
        assert!(why.contains("alice, bob, dave"), "{why}");
        assert!(!why.contains("carol") && !why.contains("ekka-gateway"), "{why}");
        let odd = DockerGroup { gid: 88, others: vec!["x\u{1b}[2J".into(), "zed".into()] };
        let why = before_packages(local_sources, Some(odd), None).unwrap_err().reason;
        assert!(!why.contains('\u{1b}') && why.contains("not plain text") && why.contains("zed"), "{why}");
    }

    #[test]
    fn existing_socket_units_and_drop_ins_block_packages() {
        for dir in [
            "etc/systemd/system",
            "run/systemd/system",
            "usr/local/lib/systemd/system",
            "usr/lib/systemd/system",
            "lib/systemd/system",
            "run/systemd/generator",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let top = tmp.path();
            let system = top.join(dir);
            std::fs::create_dir_all(&system).unwrap();
            check_socket_units(top).unwrap();
            let unit = system.join("docker.socket");
            std::os::unix::fs::symlink("/dev/null", &unit).unwrap();
            assert!(check_socket_units(top).unwrap_err().reason.contains(unit.to_str().unwrap()));
            std::fs::remove_file(unit).unwrap();
            for name in ["docker.socket.d", "socket.d"] {
                let drop_in = system.join(name);
                std::fs::create_dir(&drop_in).unwrap();
                std::fs::write(drop_in.join("override.conf.bak"), []).unwrap();
                check_socket_units(top).unwrap();
                std::fs::write(drop_in.join("override.conf"), "[Socket]\nSocketMode=0666").unwrap();
                assert!(check_socket_units(top).unwrap_err().reason.contains(drop_in.to_str().unwrap()));
                std::fs::remove_file(drop_in.join("override.conf")).unwrap();
            }
        }
    }

    #[test]
    fn docker_socket_requires_a_root_owned_socket_with_only_docker_access() {
        let group = || Some(DockerGroup { gid: 88, others: Vec::new() });
        assert_eq!(check_access(group(), true, 0, 88, 0o660, None).unwrap(), None);
        for (socket, uid, gid, mode) in [
            (true, 0, 88, 0o600),
            (true, 0, 88, 0o640),
            (true, 0, 88, 0o620),
            (false, 0, 88, 0o660),
            (true, 1, 88, 0o660),
            (true, 0, 99, 0o660),
            (true, 0, 88, 0o664),
            (true, 0, 88, 0o670),
            (true, 0, 88, 0o4660),
        ] {
            assert!(check_access(group(), socket, uid, gid, mode, None).unwrap_err().reason.contains(SOCKET_REMEDY));
        }
        assert!(check_access(None, true, 0, 88, 0o660, None).unwrap_err().reason.contains("groupadd"));
    }

    const NAMED_USER: u16 = 2;
    const NAMED_GROUP: u16 = 8;

    // Kernel POSIX ACL format: owner, named user/group, owning group, mask, other.
    fn acl_fixture(named_tag: u16, id: u32, named: u16, group: u16, mask: u16, other: u16) -> Vec<u8> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        let unqualified = u32::MAX;
        let mut entries = [
            (1, unqualified, 6),
            (named_tag, id, named),
            (4, unqualified, group),
            (16, unqualified, mask),
            (32, unqualified, other),
        ];
        entries.sort_by_key(|e| e.0);
        for (tag, id, perms) in entries {
            acl.extend(tag.to_le_bytes());
            acl.extend(perms.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        acl
    }

    #[test]
    fn parent_default_acl_refuses_other_writers_before_packages() {
        let group = || Some(DockerGroup { gid: 88, others: Vec::new() });
        for (tag, id, perms, mask, other, allowed) in [
            (NAMED_USER, 1001, 6, 6, 0, false),
            (NAMED_GROUP, 99, 2, 6, 0, false),
            (NAMED_USER, 0, 6, 6, 0, true),
            (NAMED_GROUP, 88, 6, 6, 0, true),
            (NAMED_USER, 1001, 6, 4, 0, true),
            (NAMED_GROUP, 99, 4, 6, 0, true),
            (NAMED_USER, 0, 0, 0, 2, false),
        ] {
            let acl = acl_fixture(tag, id, perms, 6, mask, other);
            assert_eq!(
                before_packages(local_sources, group(), Some(&acl)).is_ok(),
                allowed,
                "tag {tag}, ID {id}, mask {mask}"
            );
        }
        let named_group = acl_fixture(NAMED_GROUP, 88, 6, 6, 6, 0);
        assert!(before_packages(local_sources, None, Some(&named_group)).is_err());
    }

    #[test]
    fn live_acl_restricts_writers_and_requires_effective_docker_group_access() {
        let group = || Some(DockerGroup { gid: 88, others: Vec::new() });
        for (tag, id, perms, owning_group, mask, allowed) in [
            (NAMED_USER, 1001, 6, 6, 6, false),
            (NAMED_GROUP, 99, 2, 6, 6, false),
            (NAMED_USER, 0, 6, 6, 6, true),
            (NAMED_GROUP, 88, 6, 4, 6, true),
            (NAMED_USER, 1001, 4, 6, 6, true),
            (NAMED_USER, 1001, 4, 4, 6, false),
            (NAMED_GROUP, 88, 6, 6, 4, false),
        ] {
            let acl = acl_fixture(tag, id, perms, owning_group, mask, 0);
            let mode = 0o600 | (u32::from(mask) << 3);
            assert_eq!(
                check_access(group(), true, 0, 88, mode, Some(&acl)).is_ok(),
                allowed,
                "tag {tag}, ID {id}, owning group {owning_group}, mask {mask}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_parent_default_and_inherited_live_socket_acl() {
        use rustix::fs::{setxattr, XattrFlags};
        use std::os::unix::{fs::symlink, net::UnixListener};
        let tmp = tempfile::tempdir().unwrap();
        let run = tmp.path().join("run");
        let alias = tmp.path().join("var-run");
        std::fs::create_dir(&run).unwrap();
        symlink(&run, &alias).unwrap();
        assert!(SocketAcl::ParentDefault.read(&alias).unwrap().is_none());

        let acl = acl_fixture(NAMED_USER, 1001, 6, 6, 6, 0);
        setxattr(&run, "system.posix_acl_default", &acl, XattrFlags::empty()).unwrap();
        let inherited = SocketAcl::ParentDefault.read(&alias).unwrap();
        assert!(before_packages(local_sources, None, inherited.as_deref()).unwrap_err().reason.contains("default ACL"));

        let socket = alias.join("docker.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        // Set the unit's socket mode independently of the test process's umask.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
        let mode = socket.metadata().unwrap().mode();
        assert_eq!(mode & 0o777, 0o660);
        let access = SocketAcl::LiveAccess.read(&socket).unwrap();
        assert_eq!(access.as_deref(), Some(acl.as_slice()));
        let group = Some(DockerGroup { gid: 88, others: Vec::new() });
        assert!(check_access(group, true, 0, 88, mode, access.as_deref()).unwrap_err().reason.contains(SOCKET_REMEDY));
    }

    #[test]
    fn removed_snap_revisions_do_not_block_a_clean_install() {
        assert!(!snap_installed(None).unwrap());
        assert!(!snap_installed(Some(br#"{"sequence":[]}"#)).unwrap());
        assert!(snap_installed(Some(br#"{"sequence":[{"revision":"1"}]}"#)).unwrap());
        assert!(snap_installed(Some(b"unreadable")).is_err());
    }

    #[test]
    fn existing_units_and_conflicts_never_install() {
        let active = "LoadState=loaded\nActiveState=active";
        for p in CONFLICTS {
            let packages = format!("{p}\tinstalled\n");
            let why = decide(&Facts { packages: &packages, unit: active, ..bare() }).unwrap_err().reason;
            assert!(why.contains(&format!("sudo apt remove {p}")));
        }
        assert!(decide(&Facts { snap: true, unit: active, ..bare() })
            .unwrap_err()
            .reason
            .contains("snap remove docker"));
        assert!(decide(&Facts { unit: "LoadState=loaded\nActiveState=inactive", ..bare() })
            .unwrap_err()
            .reason
            .contains("systemctl start"));
        assert!(decide(&Facts { unit: "LoadState=masked", ..bare() }).unwrap_err().reason.contains("systemctl unmask"));
        for p in PACKAGES {
            let packages = format!("{p}\tunpacked");
            assert!(decide(&Facts { packages: &packages, ..bare() }).is_err());
        }
        assert!(decide(&Facts { traces: true, ..bare() }).is_err());
        assert!(decide(&Facts { unit: "", ..bare() }).is_err());
        assert_eq!(
            decide(&Facts {
                unit: active,
                arch: None,
                no_install: true,
                packages: "docker.io\tconfig-files",
                ..bare()
            })
            .unwrap(),
            Action::Probe
        );
    }

    #[test]
    fn only_the_single_pinned_primary_key_can_sign_packages() {
        let key = format!("pub::::::::::\nfpr:::::::::{FINGERPRINT}:\n");
        let sub = "sub::::::::::\nfpr:::::::::ABC:";
        verify_key(&format!("{key}{sub}")).unwrap();
        for bad in [
            "".into(),
            sub.into(),
            format!("{key}{key}"),
            key.replace(FINGERPRINT, "ABC"),
            format!("pub::::::::::\nsub::::::::::\nfpr:::::::::{FINGERPRINT}:"),
        ] {
            assert!(verify_key(&bad).is_err());
        }
    }

    #[test]
    fn a_key_mismatch_leaves_the_apt_tree_alone_and_verified_writes_use_trusted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path();
        let apt = top.join("etc/apt");
        std::fs::create_dir_all(apt.join("sources.list.d")).unwrap();
        let owner = crate::apply::tests::me();
        let key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture";
        let listing = format!("pub::::::::::\nfpr:::::::::{FINGERPRINT}:");
        let apply = |listing: &str| configure_repository(top, owner, "arm64", listing, key);
        assert!(apply(&listing.replace(FINGERPRINT, "other")).is_err());
        assert!(!apt.join("keyrings").exists());
        assert!(!apt.join("sources.list.d/docker.sources").exists());
        apply(&listing).unwrap();
        let key_path = apt.join("keyrings/docker.asc");
        use std::os::unix::fs::MetadataExt;
        let meta = key_path.metadata().unwrap();
        assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o777), (owner.uid, owner.gid, 0o644));
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), key);
        assert_eq!(
            std::fs::read_to_string(apt.join("sources.list.d/docker.sources")).unwrap(),
            repository("arm64", Path::new(DOCKER_KEY))
        );
        apply(&listing).unwrap();
        assert_eq!(key_path.metadata().unwrap().ino(), meta.ino());
        std::fs::remove_file(&key_path).unwrap();
        std::os::unix::fs::symlink(top.join("outside"), &key_path).unwrap();
        assert!(apply(&listing).is_err());
        assert!(!top.join("outside").exists());
    }

    #[test]
    fn apt_installs_the_three_downloaded_archives_for_the_host_cpu() {
        let files: Vec<_> =
            PACKAGES.iter().map(|p| std::path::PathBuf::from(format!("/tmp/{p}_1.2_amd64.deb"))).collect();
        assert_eq!(package_paths(&files, "amd64").unwrap().len(), 3);
        assert!(package_paths(&files, "arm64").is_err());
        assert!(package_paths(&files[..2], "amd64").is_err());
        let mut mixed = files.clone();
        mixed.push(files[1].clone());
        assert!(package_paths(&mixed, "amd64").is_err());
    }

    #[test]
    fn the_daemon_must_answer_ping_identify_as_engine_and_report_the_native_arch() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        fn probe(replies: &[(&str, &str)]) -> Result<Info> {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("docker.sock");
            let server = UnixListener::bind(&path).unwrap();
            std::thread::scope(|scope| {
                let thread = scope.spawn(|| {
                    for (api, body) in replies {
                        let (mut socket, _) = server.accept().unwrap();
                        let mut reader = BufReader::new(&socket);
                        let mut first = String::new();
                        reader.read_line(&mut first).unwrap();
                        assert_eq!(first, format!("GET /v1.44/{api} HTTP/1.1\r\n"));
                        let mut line = String::new();
                        while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                            line.clear();
                        }
                        write!(socket, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
                    }
                });
                let result = verify_health(&Docker::new(&path), "x86_64");
                thread.join().unwrap();
                result
            })
        }
        let engine = ("version", r#"{"Platform":{"Name":"Docker Engine - Community"}}"#);
        let ping = ("_ping", "OK");
        assert!(probe(&[ping, engine, ("info", r#"{"OSType":"linux","Architecture":"x86_64"}"#)]).is_ok());
        assert!(probe(&[("_ping", "error")]).is_err());
        assert!(probe(&[ping, ("version", r#"{"Platform":{"Name":"Podman Engine"}}"#)]).is_err());
        assert!(probe(&[ping, engine, ("info", r#"{"OSType":"linux","Architecture":"aarch64"}"#)]).is_err());
    }

    #[test]
    fn docker_changes_require_the_active_tenant_and_admin_role() {
        use serde_json::json;
        for (org, active, role, ok) in [
            ("a", true, "owner", true),
            ("a", true, "admin", true),
            ("b", true, "owner", false),
            ("a", false, "owner", false),
            ("a", true, "member", false),
        ] {
            let list = json!({"organizations":[{"org_id":org,"active":active,"role":role}]});
            assert_eq!(require_admin(Some(&list), "a").is_ok(), ok);
        }
        assert!(require_admin(None, "a").is_err());
    }
}
