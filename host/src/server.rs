//! A Linux server's whole install in one command, and its removal.
//!
//! `sudo ekka-desk-host install --env <env> --org <org>` installs the machine part (`install::run`), then finishes
//! the EKKA part as the `ekka` service user, in the Enclave's own EKKA home: the administrator signs in there once
//! (`ekka login`, a device code shown on this terminal), and `ekka desk setup --this-server` enrolls the Enclave,
//! registers the gateway with Govern, sets the gateway up and makes the `desks` agent, its plans, grants and
//! connection; install waits for setup to say it is finished. Desks come from desk files (`ekka desk create -f`).
//! When setup says the host must apply Govern's registration, install runs again and setup again. At the end the
//! administrator's session is removed from that home: the Enclave keeps only its own.
//!
//! `sudo ekka-desk-host uninstall` stops and removes the services and the programs and keeps the data;
//! `--purge` also removes the data, the records, the service users and every desk.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::error::{failed, refused, Result};
use crate::platform::os::{self, Layout, LABEL_BACKEND, LABEL_ENCLAVE, LABEL_GATEWAY};

fn say(s: impl AsRef<str>) {
    println!("   {}", s.as_ref());
}

/// `ekka`'s environment flag: none for prod.
fn env_flag(env: &str) -> Option<String> {
    (env != "prod").then(|| format!("--{env}"))
}

/// `ekka <args>` as the `ekka` service user in the Enclave's own EKKA home, from a clean environment. With
/// `terminal`, it shares this terminal (the sign-in prints a code and a link there); otherwise its output is read.
fn ekka(l: &Layout, env: &str, args: &[&str], terminal: bool) -> Result<Output> {
    use std::os::unix::process::CommandExt;
    let user = os::service_user()?;
    let program = l.current_bin("ekka");
    let mut c = Command::new(&program);
    c.args(env_flag(env).iter().map(String::as_str)).args(args);
    c.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", l.enclave_home())
        .env("EKKA_HOME", l.enclave_home())
        .env("LANG", "C.UTF-8")
        .current_dir(l.enclave_home())
        // std drops root's supplementary groups before it changes the user.
        .uid(user.uid)
        .gid(user.gid);
    if let Ok(t) = std::env::var("TERM") {
        c.env("TERM", t);
    }
    if terminal {
        let status = c
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| failed(format!("running {} as {}: {e}", program.display(), user.name)))?;
        return Ok(Output { status, stdout: Vec::new(), stderr: Vec::new() });
    }
    c.stdin(Stdio::null()).output().map_err(|e| failed(format!("running {} as {}: {e}", program.display(), user.name)))
}

/// Who is signed in in the Enclave's home, as `ekka whoami --json` says it (`signed_in_as`, or the live answer's
/// email), if anyone.
/// Its exit status is not read: `whoami` exits 1 while the Enclave is not set up yet (`initialized: false`), which
/// is exactly when install signs in, and still names who is signed in.
fn signed_in(l: &Layout, env: &str) -> Option<String> {
    let o = ekka(l, env, &["whoami", "--json"], false).ok()?;
    signed_in_as(&serde_json::from_slice(&o.stdout).ok()?)
}

/// The signed-in address in `ekka whoami --json`'s answer.
pub fn signed_in_as(v: &Value) -> Option<String> {
    v["signed_in_as"].as_str().or_else(|| v["live"]["email"].as_str()).filter(|e| e.contains('@')).map(str::to_string)
}

/// What `ekka org list --json` says of `org` (by its id): its slug, and whether it is the session's active one.
pub fn org_row(list: &Value, org: &str) -> Result<(String, bool)> {
    let row = list["organizations"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["org_id"] == org)
        .ok_or_else(|| refused(format!("the signed-in administrator is not a member of organization {org}")))?;
    let slug = row["slug"].as_str().ok_or_else(|| failed("ekka org list named no slug for the organization"))?;
    Ok((slug.to_string(), row["active"] == true))
}

/// Makes `org` the active organization of the session in the Enclave's home (by its slug, as `ekka org switch`
/// takes it). `ekka desk setup` checks again that this machine's organization is the signed-in one.
fn use_org(l: &Layout, env: &str, org: &str) -> Result<()> {
    let o = ekka(l, env, &["org", "list", "--json"], false)?;
    let list: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
    let (slug, active) = org_row(&list, org)?;
    if active {
        return Ok(());
    }
    let o = ekka(l, env, &["org", "switch", &slug], false)?;
    if !o.status.success() {
        return Err(failed(format!("ekka org switch {slug}: {}", String::from_utf8_lossy(&o.stderr).trim())));
    }
    Ok(())
}

/// What one run of `ekka desk setup --this-server --json` said.
#[derive(Debug, PartialEq, Eq)]
pub enum Setup {
    /// Everything is set up: the gateway, the agent, its plans and grants and the connection. The host does not wait
    /// for any desk: desks come from desk files (`ekka desk create -f`).
    Complete,
    /// Govern's registration (or another change) must be applied by the host first: run install again.
    InstallAgain,
    /// Setup finished a step and has more to do on its next run.
    Again,
}

/// Reads setup's JSON answer. Setup says itself whether it is finished (`complete`). An `ekka` from before that field
/// made a first desk and finished with it, so its answer is read the old way; a `complete` that is present always
/// wins over a desk.
pub fn read_setup(v: &Value) -> Setup {
    if !v["install"].is_null() {
        return Setup::InstallAgain;
    }
    let gateway_done = v["gateway_setup"].as_str().is_some_and(|g| g.ends_with("done"));
    let finished = match v.get("complete") {
        Some(c) => c.as_bool() == Some(true),
        None => {
            let desk = v["provided"]["desk"].as_str().unwrap_or("");
            desk == "made" || desk == "already there"
        }
    };
    if gateway_done && finished {
        Setup::Complete
    } else {
        Setup::Again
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

/// One run of `ekka desk setup --this-server`, as the service user, its output shown.
fn setup_once(l: &Layout, env: &str, profile: &Path) -> Result<Answer> {
    let profile = profile.display().to_string();
    let o = ekka(l, env, &["desk", "setup", "--this-server", "--identity-profile", &profile, "--json"], false)?;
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

/// The EKKA part of install, after the machine part: sign in once, set up, apply, set up again; then sign out.
/// `again` runs install's machine part once more (with the same flags).
pub fn finish(
    l: &Layout,
    env: &str,
    org: &str,
    admin_email: Option<&str>,
    profile: &Path,
    again: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    println!("== EKKA: this server's Enclave and gateway");
    let had_session = signed_in(l, env).is_some();
    if !had_session {
        say("sign in to EKKA once, as an organization owner or admin, for this server's Enclave:");
        // A login that fails leaves nothing behind; one that succeeds is signed out below, whatever happens next.
        let o = ekka(l, env, &login_args(admin_email), true)?;
        if !o.status.success() {
            return Err(refused("the sign-in did not complete; nothing more was changed. Run install again"));
        }
    }
    let result = (|| {
        let who = signed_in(l, env)
            .ok_or_else(|| refused("the sign-in did not complete; nothing more was changed. Run install again"))?;
        say(format!("signed in as {who}"));
        use_org(l, env, org)?;
        // Setup refuses until this machine has applied what it wrote (Govern's registration). One apply, then
        // a refusal is setup's real answer: each names a new run, so two refusals are never compared as text.
        let mut applied_for_refusal = false;
        for _ in 0..5 {
            match setup_once(l, env, profile)? {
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
    })();
    // A person's session never stays in the service user's home, whoever left it there: the Enclave keeps only its
    // own identity.
    if signed_in(l, env).is_some() {
        match ekka(l, env, &["logout"], false) {
            Ok(o) if o.status.success() => say("signed the administrator out of the Enclave's home"),
            _ => say("WARNING: could not sign the administrator out of the Enclave's home; run install again"),
        }
    }
    result
}

/// `ekka login` on a server: a link mailed to the address given, or a link printed here to open on any machine
/// (a server has no browser to open).
fn login_args(admin_email: Option<&str>) -> Vec<&str> {
    match admin_email {
        Some(e) => vec!["login", "--email", e],
        None => vec!["login", "--no-browser"],
    }
}

/// Stops and removes the services and the programs. With `purge`, also every desk, the data, the records, the
/// logs and the service users. Returns what it did.
pub fn uninstall(purge: bool) -> Result<Vec<String>> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(refused("run uninstall with sudo"));
    }
    let l = Layout::system(0, std::path::PathBuf::new());
    // What install made outside its own folders is decided from its record, read and checked before anything is
    // stopped or removed: a record that cannot be trusted stops purge here, with everything still in place.
    let purging = if purge { Some(purge_plan(&l)?) } else { None };
    let mut done = Vec::new();
    for label in [LABEL_BACKEND, LABEL_GATEWAY, LABEL_ENCLAVE] {
        if os::service_state(0, label).loaded || os::service_state(0, label).running {
            os::bootout(0, label)?;
            done.push(format!("stopped {label}"));
        }
        if os::remove_unit(&l.plist(label))? {
            done.push(format!("removed {}", l.plist(label).display()));
        }
    }
    // Each link only when it points where install points it: an administrator's own `ekka` link is never touched.
    remove_our_link(Path::new(os::EKKA_LINK), &l.current_bin("ekka"), &mut done)?;
    remove_our_link(Path::new(os::HOST_LINK), Path::new(os::HOST_BINARY), &mut done)?;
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
    let docker = crate::runtime::docker::Docker::new(&l.docker_socket());
    match docker.remove_labelled("openshell.sandbox_namespace", os::GATEWAY_NAME) {
        Ok(n) if n > 0 => done.push(format!("removed {n} desk containers")),
        Ok(_) => {}
        Err(e) => done.push(format!("desk containers were not removed: {}", e.reason)),
    }
    // In the shared /etc folders, only the files install wrote; each folder goes only when nothing else is in it.
    let backend = l.person_backend();
    let backend_dir = backend.parent().expect("an absolute path");
    remove_our_files(backend_dir, &l.top, 0, &["backend.json"], &rec, &mut done)?;
    remove_our_files(&l.top.join(os::ADAPTER_BASELINE_DIR), &l.top, 0, &[crate::records::BASELINE], &rec, &mut done)?;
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
            (_, Some(&(_, gid))) => Some(gid),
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
/// through folders `owner` owns that nobody else can write. Each file is first moved aside, atomically and never
/// over another, to purge's own name for it in the same folder, so the bytes judged are the bytes removed: a file
/// that differs is moved back. A file a purge that stopped left aside is moved back first.
fn remove_our_files(
    dir: &Path,
    top: &Path,
    owner: u32,
    names: &[&str],
    rec: &os::Installed,
    done: &mut Vec<String>,
) -> Result<()> {
    use rustix::fs::{renameat_with, statat, unlinkat, AtFlags, FileType, RenameFlags};
    use rustix::io::Errno;
    let dfd = match crate::fsx::walk_trusted(dir, top, owner, None)? {
        crate::fsx::Walk::Found(fd, _) => fd,
        crate::fsx::Walk::Missing(_) => return Ok(()),
    };
    let there = |name: &str| match statat(&dfd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(st)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(failed(format!("reading {}: {e}", dir.join(name).display()))),
    };
    for name in names {
        let p = dir.join(name);
        let aside = format!(".{name}.ekka-desk-host-purge");
        if there(&aside)?.is_some() {
            match renameat_with(&dfd, aside.as_str(), &dfd, *name, RenameFlags::NOREPLACE) {
                Ok(()) => done.push(format!("moved {} back, where a purge that stopped had left it", p.display())),
                Err(Errno::EXIST) => {
                    done.push(format!("kept {} and {}: a purge that stopped left one aside", p.display(), aside));
                    continue;
                }
                Err(e) => return Err(failed(format!("moving {} back: {e}", p.display()))),
            }
        }
        let Some(st) = there(name)? else { continue };
        let Some(want) = rec.files.get(&p.display().to_string()) else {
            done.push(format!("kept {}: install has no record of writing it", p.display()));
            continue;
        };
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            done.push(format!("kept {}: it is not a regular file, so not what install wrote", p.display()));
            continue;
        }
        match renameat_with(&dfd, *name, &dfd, aside.as_str(), RenameFlags::NOREPLACE) {
            Ok(()) => {}
            Err(Errno::NOENT) => continue,
            Err(Errno::EXIST) => {
                done.push(format!("kept {}: {aside} appeared while purge ran", p.display()));
                continue;
            }
            Err(e) => return Err(failed(format!("moving {} aside: {e}", p.display()))),
        }
        let same = crate::fsx::open_file_at(&dfd, &aside)
            .ok()
            .flatten()
            .and_then(|fd| crate::fsx::read_regular(fd, &aside, 16 << 20).ok())
            .is_some_and(|bytes| crate::util::sha256_hex(&bytes) == *want);
        if same {
            unlinkat(&dfd, aside.as_str(), AtFlags::empty())
                .map_err(|e| failed(format!("removing {}: {e}", p.display())))?;
            done.push(format!("removed {}", p.display()));
        } else if renameat_with(&dfd, aside.as_str(), &dfd, *name, RenameFlags::NOREPLACE).is_ok() {
            done.push(format!("kept {}: it is not what install wrote (changed since)", p.display()));
        } else {
            done.push(format!(
                "kept {} as {}: it is not what install wrote, and a new {name} appeared meanwhile",
                p.display(),
                dir.join(&aside).display()
            ));
        }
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
        assert_eq!(std::fs::read_dir(&replaced).unwrap().count(), 1, "nothing is left aside: {done:?}");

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

        // A file a purge that stopped left aside goes back first, and is then judged like any other.
        let stopped = folder("stopped");
        std::fs::write(stopped.join(".backend.json.ekka-desk-host-purge"), b"{\"theirs\":true}").unwrap();
        recorded(&mut rec, &stopped.join("backend.json"), b"{}");
        remove_our_files(&stopped, top, uid, &["backend.json"], &rec, &mut done).unwrap();
        assert_eq!(std::fs::read(stopped.join("backend.json")).unwrap(), b"{\"theirs\":true}", "{done:?}");
        assert_eq!(std::fs::read_dir(&stopped).unwrap().count(), 1, "nothing left aside: {done:?}");
        // Both there: neither is touched.
        std::fs::write(stopped.join(".backend.json.ekka-desk-host-purge"), b"{}").unwrap();
        remove_our_files(&stopped, top, uid, &["backend.json"], &rec, &mut done).unwrap();
        assert_eq!(std::fs::read_dir(&stopped).unwrap().count(), 2, "{done:?}");

        let alone = folder("ekka-desk-host");
        std::fs::write(alone.join("backend.json"), b"{}").unwrap();
        recorded(&mut rec, &alone.join("backend.json"), b"{}");
        remove_our_files(&alone, top, uid, &["backend.json"], &rec, &mut done).unwrap();
        assert!(!alone.exists(), "a folder holding only install's files goes: {done:?}");
    }

    #[test]
    fn setup_is_complete_only_when_the_gateway_is_set_up_and_setup_says_it_is_finished() {
        let v = |j: &str| serde_json::from_str::<Value>(j).unwrap();
        assert_eq!(
            read_setup(&v(r#"{"install":"sudo ekka-desk-host install ...","gateway_setup":"after the install"}"#)),
            Setup::InstallAgain
        );
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","provided":{"desk":"made"}}"#)),
            Setup::Complete
        );
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"already done","provided":{"desk":"already there"}}"#)),
            Setup::Complete
        );
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"waiting: x","provided":null}"#)), Setup::Again);
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","provided":{"desk":"waiting"}}"#)),
            Setup::Again
        );
        // Setup says it is finished: no desk is needed (every desk comes from a desk file).
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":true,"provided":{"agent":"kept"}}"#)),
            Setup::Complete
        );
        // A `complete` that is present wins: an old desk field cannot finish a setup that says it is not done.
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":false,"provided":{"desk":"made"}}"#)),
            Setup::Again
        );
        // Finished only with the gateway set up, whatever `complete` says.
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"waiting: x","complete":true}"#)), Setup::Again);
        // Only the JSON true finishes it.
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":"true"}"#)), Setup::Again);
    }

    /// The shapes `ekka` really prints (0.6.24): `org list --json` names each organization's id, slug and whether
    /// it is active; `whoami --json` names the signed-in address as `signed_in_as` and in its live answer.
    #[test]
    fn the_org_is_found_by_its_id_and_the_admin_by_whoamis_own_fields() {
        let list = serde_json::json!({"email": "a@example.com", "organizations": [
            {"org_id": "46ed2ecf-7513-4546-83f5-f4352793f5af", "slug": "proof", "name": "P", "role": "owner",
             "status": null, "active": false},
            {"org_id": "0d0e0f10-1112-4314-8516-171819202122", "slug": "other", "name": "O", "role": "owner",
             "status": null, "active": true}]});
        assert_eq!(org_row(&list, "46ed2ecf-7513-4546-83f5-f4352793f5af").unwrap(), ("proof".into(), false));
        assert_eq!(org_row(&list, "0d0e0f10-1112-4314-8516-171819202122").unwrap(), ("other".into(), true));
        assert!(org_row(&list, "proof").is_err(), "by id only, never by slug");
        assert!(org_row(&serde_json::json!({"organizations": [{"slug": "x", "active": true}]}), "x").is_err());
        let who = serde_json::json!({"signed_in_as": "a@example.com", "live": {"email": "a@example.com"}});
        assert_eq!(signed_in_as(&who).as_deref(), Some("a@example.com"));
        assert_eq!(
            signed_in_as(&serde_json::json!({"live": {"email": "b@example.com"}})).as_deref(),
            Some("b@example.com")
        );
        assert_eq!(signed_in_as(&serde_json::json!({"signed_in_as": null, "token_present": false})), None);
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

    #[test]
    fn ekka_is_told_its_environment_except_prod() {
        assert_eq!(env_flag("dev").as_deref(), Some("--dev"));
        assert_eq!(env_flag("staging").as_deref(), Some("--staging"));
        assert_eq!(env_flag("prod"), None);
    }
}
