//! Linux account lookup, install entry and removal.
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::{failed, refused, Result};
use crate::platform::os::{self, Layout, LABEL_BACKEND, LABEL_ENCLAVE, LABEL_GATEWAY};

fn say(s: impl AsRef<str>) {
    println!("   {}", s.as_ref());
}

pub fn install(args: crate::install::Args) -> Result<std::process::ExitCode> {
    os::require_root()?;
    let exe = std::env::current_exe().map_err(|e| failed(e.to_string()))?;
    os::trusted_self(&exe, Path::new(os::HOST_BINARY), Path::new("/"), 0)?;
    crate::server_install::install(args, sudo_user)
}

fn sudo_user() -> Result<Option<os::User>> {
    use crate::server_install as policy;
    let read =
        |key| std::env::var_os(key).map(|v| v.into_string().map_err(|_| refused("Invalid sudo identity."))).transpose();
    let Some(sudo) = policy::sudo_identity(read("SUDO_UID")?.as_deref(), read("SUDO_USER")?.as_deref())? else {
        return Ok(None);
    };
    let user = os::user_by_uid(sudo.0)?;
    let defs = std::fs::read_to_string("/etc/login.defs")
        .map_err(|e| failed(format!("Reading the account UID range: {e}")))?;
    policy::personal_account(&sudo, user.uid, &user.name, &user.shell, policy::uid_min(&defs)?)?;
    Ok(Some(user))
}

/// Stops and removes the services and the programs. With `purge`, also every desk, the data, the records, the
/// logs and the service users. Returns what it did.
///
/// A purge removes the desks before anything a second purge needs: an error up to there leaves this program, the
/// units, the records and the Enclave's identity in place, and the same command goes on from it.
pub fn uninstall(purge: bool) -> Result<Vec<String>> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(refused("run uninstall with sudo"));
    }
    let l = Layout::system(0, std::path::PathBuf::new());
    // What install made outside its own folders is decided from its record, read and checked before anything is
    // stopped or removed: a record that cannot be trusted stops purge here, with everything still in place.
    let purging = if purge { Some(purge_plan(&l)?) } else { None };
    // Without purge every desk is kept, and a gateway stopped at the wrong moment costs one (`desks`).
    let user = os::user_by_name(os::SERVICE_USER)?;
    if let Some(user) = user.filter(|u| !purge && crate::desks::gateway_runs(u.uid)) {
        let docker = crate::runtime::docker::Docker::new(&l.docker_socket());
        let env = crate::binding::Binding::read(&l.binding())?.map_or_else(|| "prod".into(), |b| b.env);
        let asks = l.current_bin("ekka");
        let machine = crate::desks::Host::new(&docker, &l, (user.uid, user.gid), asks, &env);
        crate::desks::check_before_changes(&machine)?;
    }
    let docker = crate::runtime::docker::Docker::new(&l.docker_socket());
    let desks = if purge { desks_to_purge(&l, &docker).map_err(|e| nothing_changed(&e))? } else { Desks::None(None) };
    let mut done = Vec::new();
    for label in [LABEL_BACKEND, LABEL_GATEWAY, LABEL_ENCLAVE] {
        if os::service_state(0, label).loaded || os::service_state(0, label).running {
            os::bootout(0, label)?;
            done.push(format!("stopped {label}"));
        }
    }
    if let Desks::None(Some(why)) = &desks {
        done.push((*why).into());
    }
    if let Desks::Ours = &desks {
        let removed = remove_desks(&docker).map_err(|e| {
            failed(format!(
                "the desks were not all removed, and their files may still be on this {}: {}. The services are stopped. \
                 This installation's records are kept, so run `sudo {} uninstall --purge` again once that is solved",
                os::MACHINE,
                e.reason,
                os::HOST_BINARY
            ))
        })?;
        done.push(format!("removed {}: Docker shows none left", removed.counts()));
    }
    for label in [LABEL_BACKEND, LABEL_GATEWAY, LABEL_ENCLAVE] {
        if os::remove_unit(&l.plist(label))? {
            done.push(format!("removed {}", l.plist(label).display()));
        }
    }
    // Each link only when it points where install points it: an administrator's own `ekka` link is never touched.
    for (link, target) in our_links(&l, purge) {
        remove_our_link(&link, &target, &mut done)?;
    }
    if std::fs::symlink_metadata(l.opt()).is_ok() {
        std::fs::remove_dir_all(l.opt()).map_err(|e| failed(format!("removing {}: {e}", l.opt().display())))?;
        done.push(format!("removed {}", l.opt().display()));
    }
    let Some(PurgePlan { rec, accounts, groups, legacy }) = purging else {
        say(format!(
            "kept {} (the Enclave, keys, gateway state) and every desk: --purge removes them",
            l.d().display()
        ));
        return Ok(done);
    };
    // In the shared /etc folders, only the files install wrote; each folder goes only when nothing else is in it.
    let backend = l.person_backend();
    let backend_dir = backend.parent().expect("an absolute path");
    remove_our_files(backend_dir, &l.top, 0, &["backend.json", "enclave-id"], &rec, &mut done)?;
    remove_our_files(&l.top.join(os::ADAPTER_BASELINE_DIR), &l.top, 0, &[crate::records::BASELINE], &rec, &mut done)?;
    remove_our_files(&l.top.join("etc/logrotate.d"), &l.top, 0, &[crate::logs::RULE], &rec, &mut done)?;
    // Install's own folders, but not yet `D`: it holds install's record, which goes last, so a purge that stops
    // before every account is gone can be run again and still knows them.
    remove_paths(&[l.records(), l.logs(), l.top.join("var/cache/ekka-desk-host")], &mut done)?;
    for (user, account) in &accounts {
        if let os::Account::Stranger(why) = account {
            done.push(format!("kept the account {user}: install did not make it ({why})"));
        }
        if !account.purgeable() {
            continue;
        }
        // Checked again right before it goes: an account changed since purge began is kept.
        let now = os::check_ours(user, &rec)?;
        if now != *account {
            done.push(format!("kept the account {user}: it changed while purge ran ({now:?})"));
            continue;
        }
        root_tool("userdel", user)?;
        done.push(format!("removed the service user {user}"));
    }
    // A user's own group outlives it while another user is still in it: `ekka` is in `ekka-gateway`, so removing
    // `ekka-gateway` first left that group behind, and the next install could not make the user again. Each of
    // install's groups goes once nobody is in it; a group install did not make is never touched.
    for (group, gid) in &groups {
        match os::group_by_name(group)? {
            None => {}
            Some((now, _)) if now != *gid => {
                done.push(format!("kept the group {group}: it is gid {now}, not the gid {gid} install made"))
            }
            Some((_, members)) if !members.is_empty() => {
                done.push(format!("the group {group} was kept: it still holds {}", members.join(", ")))
            }
            Some(_) => {
                root_tool("groupdel", group)?;
                done.push(format!("removed the group {group}"));
            }
        }
    }
    remove_paths(&[l.d()], &mut done)?;
    if legacy {
        done.push(format!(
            "this {m} was installed by ekka-desk-host 0.1.0, which kept no record of what it made, so its accounts and \
             its files in /etc were kept. Remove them yourself: sudo userdel {svc}; sudo userdel {gw}; sudo rm -f {} \
             {}",
            l.person_backend().display(),
            l.top.join(os::ADAPTER_BASELINE_DIR).join(crate::records::BASELINE).display(),
            m = os::MACHINE,
            svc = os::SERVICE_USER,
            gw = os::GATEWAY_USER,
        ));
    }
    Ok(done)
}

fn nothing_changed(e: &crate::error::Error) -> crate::error::Error {
    refused(format!("{}. Nothing was changed", e.reason))
}

/// What purge does about desks.
enum Desks {
    /// This installation's: removed, and Docker asked again.
    Ours,
    /// None to remove, and how that is known.
    None(Option<&'static str>),
}

/// Before purge stops anything: whether there are desks of this installation to remove. The label names the gateway,
/// and every installation's has the same name, so only a binding (this machine's record of its installation) makes
/// what carries it ours. Without one, purge goes on only when Docker shows nothing, or was never there.
fn desks_to_purge(l: &Layout, docker: &crate::runtime::docker::Docker) -> Result<Desks> {
    let ours = crate::binding::Binding::read(&l.binding())?.is_some();
    if !ours && std::fs::symlink_metadata(l.docker_socket()).is_err() {
        // Docker that is only stopped still holds its containers, and a unit is written only after the record.
        let trace = [l.top.join("var/lib/docker"), l.plist(LABEL_GATEWAY)]
            .into_iter()
            .find(|p| !matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound));
        return match trace {
            Some(p) => Err(refused(format!(
                "Docker does not run and this {} has no record of its installation, but {} is there, so desks may be \
                 too. Start Docker, then purge again",
                os::MACHINE,
                p.display()
            ))),
            None => Ok(Desks::None(Some("no desks: this install stopped before Docker was there"))),
        };
    }
    let found = crate::desk_purge::inventory(docker, os::GATEWAY_NAME)
        .map_err(|e| failed(format!("cannot tell which desks are on this {}: {}", os::MACHINE, e.reason)))?;
    if !ours && !found.is_empty() {
        return Err(refused(format!(
            "Docker shows {}, but this {} has no record of the installation that made them, so they are not removed. \
             If they are yours to delete, remove them with docker, then purge again",
            found.counts(),
            os::MACHINE
        )));
    }
    Ok(if ours { Desks::Ours } else { Desks::None(Some("Docker shows no desks")) })
}

/// Removes them with the gateway stopped: a running one could make a desk after the list was read.
fn remove_desks(docker: &crate::runtime::docker::Docker) -> Result<crate::desk_purge::Found> {
    if crate::desks::gateway_runs(0) {
        return Err(failed("the gateway still runs, or something else listens on its port"));
    }
    crate::desk_purge::remove(docker, os::GATEWAY_NAME)
}

/// What purge removes outside install's own folders, decided before anything changes.
struct PurgePlan {
    rec: os::Installed,
    accounts: Vec<(&'static str, os::Account)>,
    /// Install's groups, by the gid it made each with.
    groups: Vec<(&'static str, u32)>,
    /// Installed by 0.1.0: bound, with no record of what it made.
    legacy: bool,
}

/// Reads install's record (refused when it cannot be trusted) and decides from it alone which accounts and groups
/// are install's. Read only.
fn purge_plan(l: &Layout) -> Result<PurgePlan> {
    let found = os::read_installed_if_any()?;
    let legacy = found.is_none() && std::fs::symlink_metadata(l.binding()).is_ok();
    let rec = found.unwrap_or_default();
    let mut accounts = Vec::new();
    let mut groups = Vec::new();
    for user in [os::GATEWAY_USER, os::SERVICE_USER] {
        let account = os::check_ours(user, &rec)?;
        // An account an install made but had not recorded yet: its group is the gid it has now.
        let gid = match (&account, rec.accounts.get(user)) {
            (_, Some(made)) => Some(made.gid),
            (os::Account::Unrecorded, None) => os::seen(user)?.map(|a| a.gid),
            _ => None,
        };
        groups.extend(gid.map(|g| (user, g)));
        accounts.push((user, account));
    }
    Ok(PurgePlan { rec, accounts, groups, legacy })
}

/// Runs `userdel` or `groupdel` on `name`, with nothing from the caller's environment.
fn root_tool(tool: &str, name: &str) -> Result<()> {
    let o = Command::new(tool)
        .arg(name)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| failed(format!("{tool} {name}: {e}")))?;
    if !o.status.success() {
        return Err(failed(format!("{tool} {name}: {}", String::from_utf8_lossy(&o.stderr).trim())));
    }
    Ok(())
}

/// Removes each path that is there, a folder with all it holds.
fn remove_paths(paths: &[std::path::PathBuf], done: &mut Vec<String>) -> Result<()> {
    for p in paths {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            let r = if m.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
            r.map_err(|e| failed(format!("removing {}: {e}", p.display())))?;
            done.push(format!("removed {}", p.display()));
        }
    }
    Ok(())
}

/// The links uninstall removes, each with where install points it: `ekka` always. `ekka-desk-host`'s short name only
/// with purge: a plain uninstall keeps the installer, so `sudo ekka-desk-host` still reaches it, to install again or
/// to purge.
fn our_links(l: &Layout, purge: bool) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    let mut links = vec![(l.ekka_link(), l.current_bin("ekka"))];
    if purge {
        links.push((l.host_link(), std::path::PathBuf::from(os::HOST_BINARY)));
    }
    links
}

/// Removes `link` only when it is a symbolic link to exactly `target`; any other link there is kept and named.
fn remove_our_link(link: &Path, target: &Path, done: &mut Vec<String>) -> Result<()> {
    if !std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink()) {
        return Ok(());
    }
    let to = std::fs::read_link(link).map_err(|e| failed(format!("reading {}: {e}", link.display())))?;
    if to != target {
        done.push(format!("kept {}: it points to {}, not to this installation", link.display(), to.display()));
        return Ok(());
    }
    std::fs::remove_file(link).map_err(|e| failed(format!("removing {}: {e}", link.display())))?;
    done.push(format!("removed {}", link.display()));
    Ok(())
}

/// Removes the named files install wrote in a shared folder, each only while it still holds exactly the bytes
/// install recorded writing, then the folder only when nothing else is left in it. The folder is reached only
/// through folders `owner` owns that nobody else can write, so nobody but its owner can change a file between the
/// read that judges it and its removal. A file is read through a descriptor opened without following a link.
fn remove_our_files(
    dir: &Path,
    top: &Path,
    owner: u32,
    names: &[&str],
    rec: &os::Installed,
    done: &mut Vec<String>,
) -> Result<()> {
    use rustix::fs::{statat, unlinkat, AtFlags, FileType};
    use rustix::io::Errno;
    let dfd = match crate::fsx::walk_trusted(dir, top, owner, None)? {
        crate::fsx::Walk::Found(fd, _) => fd,
        crate::fsx::Walk::Missing(_) => return Ok(()),
    };
    for name in names {
        let p = dir.join(name);
        let st = match statat(&dfd, *name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => continue,
            Err(e) => return Err(failed(format!("reading {}: {e}", p.display()))),
        };
        let Some(want) = rec.files.get(&p.display().to_string()) else {
            done.push(format!("kept {}: install has no record of writing it", p.display()));
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            done.push(format!("kept {}: it is not a regular file, so not what install wrote", p.display()));
            continue;
        }
        let same = crate::fsx::open_file_at(&dfd, name)
            .ok()
            .flatten()
            .and_then(|fd| crate::fsx::read_regular(fd, name, 16 << 20).ok())
            .is_some_and(|bytes| crate::util::sha256_hex(&bytes) == *want);
        if !same {
            done.push(format!("kept {}: it is not what install wrote (changed since)", p.display()));
            continue;
        }
        unlinkat(&dfd, *name, AtFlags::empty()).map_err(|e| failed(format!("removing {}: {e}", p.display())))?;
        done.push(format!("removed {}", p.display()));
    }
    let left = std::fs::read_dir(dir).map_err(|e| failed(format!("reading {}: {e}", dir.display())))?.count();
    if left == 0 {
        std::fs::remove_dir(dir).map_err(|e| failed(format!("removing {}: {e}", dir.display())))?;
        done.push(format!("removed {}", dir.display()));
    } else {
        done.push(format!("kept {}: it holds files install did not write", dir.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uninstall removes a link only when it points where install points it, and purge removes only the files it
    /// wrote in a shared folder (by the sha256 of the bytes it recorded writing), keeping the folder while anything
    /// else is in it.
    /// The installer's short name on sudo's path outlives a plain uninstall, which keeps the installer, and goes with
    /// purge, and then only when it is install's link.
    #[test]
    fn the_short_name_stays_until_purge_and_only_ours_goes() {
        let t = tempfile::tempdir().unwrap();
        let l = Layout { top: t.path().to_path_buf(), uid: 0, home: std::path::PathBuf::new() };
        let short = |purge: bool| our_links(&l, purge).into_iter().find(|(link, _)| *link == l.host_link());
        assert!(short(false).is_none(), "a plain uninstall keeps sudo ekka-desk-host working");
        let (link, target) = short(true).unwrap();
        assert_eq!(target, Path::new(os::HOST_BINARY));
        assert!(link.ends_with("usr/local/sbin/ekka-desk-host"));
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/usr/local/bin/someone-elses", &link).unwrap();
        let mut done = Vec::new();
        remove_our_link(&link, &target, &mut done).unwrap();
        assert!(std::fs::symlink_metadata(&link).is_ok(), "another link by that name is kept: {done:?}");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(os::HOST_BINARY, &link).unwrap();
        remove_our_link(&link, &target, &mut done).unwrap();
        assert!(std::fs::symlink_metadata(&link).is_err(), "install's own goes with purge: {done:?}");
    }

    #[test]
    fn uninstall_and_purge_remove_only_what_install_made() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let top = t.path();
        let uid = rustix::process::geteuid().as_raw();
        let target = Path::new("/opt/ekka-desk-host/current/bin/ekka");
        let ours = top.join("ours");
        let theirs = top.join("theirs");
        std::os::unix::fs::symlink(target, &ours).unwrap();
        std::os::unix::fs::symlink("/usr/lib/someone-else/ekka", &theirs).unwrap();
        let mut done = Vec::new();
        remove_our_link(&ours, target, &mut done).unwrap();
        remove_our_link(&theirs, target, &mut done).unwrap();
        assert!(std::fs::symlink_metadata(&ours).is_err(), "{done:?}");
        assert!(std::fs::symlink_metadata(&theirs).is_ok(), "an administrator's own link is kept: {done:?}");

        let mut rec = os::Installed::default();
        let folder = |name: &str| {
            let d = top.join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            d
        };
        let recorded = |rec: &mut os::Installed, p: &Path, bytes: &[u8]| {
            rec.files.insert(p.display().to_string(), crate::util::sha256_hex(bytes));
        };
        let shared = folder("ekka-backend");
        std::fs::write(shared.join("baseline-policy.json"), b"{}").unwrap();
        std::fs::write(shared.join("admin-notes.txt"), b"mine").unwrap();
        recorded(&mut rec, &shared.join("baseline-policy.json"), b"{}");
        remove_our_files(&shared, top, uid, &["baseline-policy.json"], &rec, &mut done).unwrap();
        assert!(!shared.join("baseline-policy.json").exists() && shared.join("admin-notes.txt").exists(), "{done:?}");

        // A file the administrator replaced since install wrote it is kept under its own name, and so is its folder.
        let replaced = folder("replaced");
        std::fs::write(replaced.join("backend.json"), b"{\"theirs\":true}").unwrap();
        recorded(&mut rec, &replaced.join("backend.json"), b"{}");
        remove_our_files(&replaced, top, uid, &["backend.json"], &rec, &mut done).unwrap();
        assert_eq!(std::fs::read(replaced.join("backend.json")).unwrap(), b"{\"theirs\":true}", "{done:?}");

        // A file install has no record of writing is kept; so is a link by that name, whatever it points to.
        let unrecorded = folder("unrecorded");
        std::fs::write(unrecorded.join("backend.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(shared.join("admin-notes.txt"), unrecorded.join("link.json")).unwrap();
        recorded(&mut rec, &unrecorded.join("link.json"), b"mine");
        remove_our_files(&unrecorded, top, uid, &["backend.json", "link.json"], &rec, &mut done).unwrap();
        assert!(unrecorded.join("backend.json").exists(), "{done:?}");
        assert!(std::fs::symlink_metadata(unrecorded.join("link.json")).is_ok(), "{done:?}");
        assert!(shared.join("admin-notes.txt").exists(), "a link is never followed: {done:?}");

        // A folder anyone could write is refused before anything in it is judged.
        let open = folder("open");
        std::fs::write(open.join("backend.json"), b"{}").unwrap();
        recorded(&mut rec, &open.join("backend.json"), b"{}");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(remove_our_files(&open, top, uid, &["backend.json"], &rec, &mut done).is_err());
        assert!(open.join("backend.json").exists());

        let alone = folder("ekka-desk-host");
        std::fs::write(alone.join("backend.json"), b"{}").unwrap();
        recorded(&mut rec, &alone.join("backend.json"), b"{}");
        remove_our_files(&alone, top, uid, &["backend.json"], &rec, &mut done).unwrap();
        assert!(!alone.exists(), "a folder holding only install's files goes: {done:?}");
    }
}
