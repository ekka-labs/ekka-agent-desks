//! Recovery for a direct-root install. The presence of a private session home means cleanup is pending.
use crate::error::{failed, refused, Result};
use crate::{fsx, identity, platform::os::Layout};
use serde::Deserialize;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Serialize access to temporary sign-in homes, including recovery on a fresh machine.
pub fn lock(l: &Layout, owner: fsx::Owner) -> Result<std::os::fd::OwnedFd> {
    let run = fsx::open_trusted_dir(&l.top.join("run"), &l.top, owner.uid, None)?;
    crate::apply::exclusive_lock(&run, "ekka-desk-host-signin.lock")
}

pub fn home(l: &Layout, tier: &str) -> PathBuf {
    l.top.join("var/lib").join(format!("ekka-desk-host-signin-{tier}"))
}

pub fn pending(l: &Layout) -> Result<Vec<(&'static str, PathBuf)>> {
    let mut found = Vec::new();
    for (tier, _) in identity::GOVERN_ORIGINS {
        let path = home(l, tier);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => found.push((tier, path)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(format!("Checking for unfinished sign-in cleanup: {e}"))),
        }
    }
    Ok(found)
}

pub fn begin(l: &Layout, tier: &str) -> Result<PathBuf> {
    let path = home(l, tier);
    fsx::open_trusted_dir(path.parent().expect("session parent"), &l.top, rustix::process::geteuid().as_raw(), None)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|e| failed(format!("Creating a fresh private sign-in folder: {e}")))?;
    sync_parent(&path)?;
    Ok(path)
}

fn sync_parent(path: &Path) -> Result<()> {
    std::fs::File::open(path.parent().expect("machine directory"))
        .and_then(|d| d.sync_all())
        .map_err(|e| failed(format!("Saving sign-in cleanup state: {e}")))
}

fn state(home: &Path, tier: &str) -> PathBuf {
    let state = home.join(".ekka");
    if tier == "prod" {
        state
    } else {
        state.join(tier)
    }
}

fn save(dir: &std::os::fd::OwnedFd, owner: fsx::Owner, token: &str) -> Result<()> {
    if token.is_empty() {
        return Err(refused("An empty refresh credential needs administrator cleanup."));
    }
    let name = format!("revoke-{}", crate::util::sha256_hex(token.as_bytes()));
    fsx::write_at(dir, &name, token.as_bytes(), 0o600, owner)?;
    Ok(())
}

/// What the root sign-in's CLI folder holds.
enum Held {
    /// Its refresh credential, saved for revocation first and named by its hash.
    Refresh(String),
    Nothing,
    /// An access credential without a usable refresh credential. `ekka login` writes the access credential first,
    /// and makes each file before writing into it: a kill between the two writes leaves no refresh file, and a full
    /// disk on the second leaves it empty. Either way Govern may hold a session this machine cannot revoke.
    NoRefresh,
}

fn held(home: &Path, tier: &str, owner: fsx::Owner) -> Result<Held> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    let state = state(home, tier);
    match std::fs::read_to_string(state.join("refresh.jwt")) {
        Ok(token) if token.trim().is_empty() => Ok(Held::NoRefresh),
        Ok(token) => {
            let token = Zeroizing::new(token);
            save(&dir, owner, token.trim())?;
            Ok(Held::Refresh(crate::util::sha256_hex(token.trim().as_bytes())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if state.join("token.jwt").try_exists().map_err(|e| failed(e.to_string()))? {
                Ok(Held::NoRefresh)
            } else {
                Ok(Held::Nothing)
            }
        }
        Err(_) => Err(refused("The root sign-in refresh credential could not be read. Cleanup is pending.")),
    }
}

/// Save each refresh token before another CLI call can replace it, especially before an org switch.
pub fn checkpoint(home: &Path, tier: &str, owner: fsx::Owner) -> Result<Option<String>> {
    match held(home, tier, owner)? {
        Held::Refresh(hash) => Ok(Some(hash)),
        Held::Nothing => Ok(None),
        // No further CLI call: cleanup names the way past it.
        Held::NoRefresh => Err(refused("The root sign-in saved no usable refresh credential. Cleanup is pending.")),
    }
}

/// What `login-started` holds once `ekka login` itself said no session was made.
const NO_SESSION: &[u8] = b"no session";

/// The supported way past a sign-in whose session cannot be confirmed revoked from this machine.
pub const REVOKED_REMEDY: &str = "After revoking at Govern every EKKA session of the account used for the root \
                                  sign-in, run: sudo ekka-desk-host install --sessions-revoked";

/// A crash after Govern answers but before the CLI saves a token is an unknown outcome.
pub fn before_login(home: &Path, owner: fsx::Owner) -> Result<()> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    fsx::write_at(&dir, "login-started", b"pending", 0o600, owner)?;
    Ok(())
}

/// Whether the pinned `ekka login`'s exit code shows Govern made no session. Govern makes one only when the device
/// code is redeemed, which deletes the code. `ekka login` exits 2 when Govern's last answer was that the code was
/// still waiting or had expired, which a redeemed (deleted) code never answers; once a code is redeemed and the
/// answer lost, it ends otherwise. Any other ending, a signal included, may have left a session behind.
pub fn login_made_no_session(code: Option<i32>) -> bool {
    code == Some(2)
}

/// Records, after `ekka login` failed, that it made no session (`login_made_no_session`), so recovery may clear the
/// folder without asking anyone to revoke anything.
pub fn login_ended_without_session(home: &Path, owner: fsx::Owner) -> Result<()> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    fsx::write_at(&dir, "login-started", NO_SESSION, 0o600, owner)?;
    Ok(())
}

/// Why a session may still be live at Govern after every saved credential was revoked and proven dead, or `None`
/// when nothing is left. `current` is what the CLI's folder holds, `login` the `login-started` marker and `before`
/// the `switch-pending` marker (the credential's hash before an organization switch). An access credential without
/// a usable refresh credential is a sign-in that started and saved no refresh credential, whatever the marker says.
fn unconfirmed(current: &Held, login: Option<&[u8]>, before: Option<&[u8]>) -> Option<&'static str> {
    let refresh = match current {
        Held::Refresh(hash) => Some(hash.as_bytes()),
        Held::Nothing | Held::NoRefresh => None,
    };
    if matches!(current, Held::NoRefresh) || (refresh.is_none() && login.is_some_and(|marker| marker != NO_SESSION)) {
        return Some(
            "Root sign-in started but saved no refresh credential, so its session may still be live at Govern.",
        );
    }
    if before.is_some() && (refresh.is_none() || before == refresh) {
        return Some(
            "The organization switch saved no replacement credential, so a session it made may still be live at Govern.",
        );
    }
    None
}

/// One line naming what failed and why the install's own sign-in could not be cleaned up after it.
pub fn with_cleanup_error(original: crate::error::Error, cleanup: &crate::error::Error) -> crate::error::Error {
    crate::error::Error {
        kind: original.kind,
        reason: format!("{} The root sign-in was not cleaned up: {}", original.reason, cleanup.reason),
    }
}

/// An org switch may issue a separate refresh token. Remember which credential was current before it started.
pub fn before_switch(home: &Path, tier: &str, owner: fsx::Owner) -> Result<()> {
    let before = checkpoint(home, tier, owner)?.ok_or_else(|| refused("Root sign-in has no refresh credential."))?;
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    fsx::write_at(&dir, "switch-pending", before.as_bytes(), 0o600, owner)?;
    Ok(())
}

pub type Response = (u16, Zeroizing<Vec<u8>>);

/// Revokes every credential the folder saved and proves each can no longer refresh, then removes the folder. A
/// session that may still be live without a saved credential stops it, unless `sessions_revoked`: the
/// administrator's word, given with `--sessions-revoked`, that they revoked that account's sessions at Govern.
pub fn cleanup(
    home: &Path,
    tier: &str,
    owner: fsx::Owner,
    sessions_revoked: bool,
    mut post: impl FnMut(&str, &str) -> Result<Response>,
) -> Result<()> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    let stat = rustix::fs::fstat(&dir).map_err(|e| failed(e.to_string()))?;
    if stat.st_uid != owner.uid || fsx::mode_bits(stat.st_mode) != 0o700 || crate::acl::has_entries(&dir)? {
        return Err(refused("The temporary sign-in folder must be private and owned by root."));
    }
    let current = held(home, tier, owner);
    let before = fsx::read_at(&dir, "switch-pending", 128)?;
    let origin = identity::govern_origin(tier)?;
    for entry in std::fs::read_dir(home).map_err(|e| failed(e.to_string()))? {
        let name = entry.map_err(|e| failed(e.to_string()))?.file_name();
        let Some(name) = name.to_str().filter(|s| s.starts_with("revoke-")) else { continue };
        let bytes =
            Zeroizing::new(fsx::read_at(&dir, name, 65536)?.ok_or_else(|| failed("Missing cleanup credential."))?);
        let token = std::str::from_utf8(&bytes).map_err(|_| failed("Unreadable cleanup credential."))?;
        let retry = "Run sudo ekka-desk-host install again to finish it.";
        let (status, _) = post(&format!("{origin}/govern/auth/logout"), token)?;
        if status != 204 {
            return Err(refused(format!("Govern did not confirm sign-out (HTTP {status}). {retry}")));
        }
        let (status, body) = post(&format!("{origin}/govern/auth/refresh"), token)?;
        #[derive(Deserialize)]
        struct Probe<'a> {
            error: Option<&'a str>,
            refresh_token: Option<&'a str>,
        }
        let answer = serde_json::from_slice::<Probe>(&body).ok();
        if status == 401 && answer.as_ref().and_then(|p| p.error) == Some("invalid_grant") {
            continue;
        }
        if let Some(next) = answer.and_then(|p| p.refresh_token) {
            save(&dir, owner, next)?;
        }
        return Err(refused(format!(
            "Govern did not confirm rejection of the refresh credential (HTTP {status}). {retry}"
        )));
    }
    let current = current?;
    let login = fsx::read_at(&dir, "login-started", 64)?;
    if let Some(why) = unconfirmed(&current, login.as_deref(), before.as_deref()) {
        if !sessions_revoked {
            return Err(refused(format!("{why} {REVOKED_REMEDY}")));
        }
        eprintln!("   removed the unfinished root sign-in for {tier}: you revoked its sessions at Govern");
    }
    // A restart partway through deletion must not mistake a lone access file for a lost refresh credential.
    for path in [home.join("login-started"), home.join("switch-pending"), state(home, tier).join("token.jwt")] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(format!("Removing confirmed sign-in state: {e}"))),
        }
    }
    std::fs::remove_dir_all(home).map_err(|e| failed(format!("Removing the private sign-in folder: {e}")))?;
    sync_parent(home)
}

pub fn recover(l: &Layout, owner: fsx::Owner, sessions_revoked: bool) -> Result<()> {
    for (tier, home) in pending(l)? {
        cleanup(&home, tier, owner, sessions_revoked, crate::net::session_request)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_login_with_an_unknown_outcome_keeps_cleanup_pending() {
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let home = begin(&r.layout, "prod").unwrap();
        before_login(&home, owner).unwrap();
        assert!(cleanup(&home, "prod", owner, false, |_, _| panic!("no refresh token was saved")).is_err());
        assert_eq!(pending(&r.layout).unwrap(), [("prod", home)]);
    }

    #[test]
    fn a_lost_switch_answer_cannot_clear_the_home_on_the_old_tokens_rejection() {
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let home = begin(&r.layout, "prod").unwrap();
        let store = state(&home, "prod");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(store.join("refresh.jwt"), "old").unwrap();
        before_switch(&home, "prod", owner).unwrap();
        let result = cleanup(&home, "prod", owner, false, |url, _| {
            if url.ends_with("/logout") {
                Ok((204, vec![].into()))
            } else {
                Ok((401, br#"{"error":"invalid_grant"}"#.to_vec().into()))
            }
        });
        assert!(result.unwrap_err().reason.contains("saved no replacement"));
        assert!(home.exists());
    }

    fn revoked(url: &str, _: &str) -> Result<Response> {
        let body: &[u8] = if url.ends_with("/logout") { b"" } else { br#"{"error":"invalid_grant"}"# };
        Ok((if url.ends_with("/logout") { 204 } else { 401 }, body.to_vec().into()))
    }

    /// `ekka login` that ended with Govern's own "still waiting" or "expired" (exit 2) made no session, so the
    /// next install clears the folder by itself. Any other ending may have made one.
    #[test]
    fn a_root_login_that_made_no_session_is_cleared_without_anyone_revoking_anything() {
        assert!(login_made_no_session(Some(2)));
        for code in [None, Some(0), Some(1), Some(66), Some(70), Some(130)] {
            assert!(!login_made_no_session(code), "{code:?}");
        }
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let home = begin(&r.layout, "prod").unwrap();
        before_login(&home, owner).unwrap();
        login_ended_without_session(&home, owner).unwrap();
        cleanup(&home, "prod", owner, false, |_, _| panic!("nothing was saved to revoke")).unwrap();
        assert!(!home.exists());
        assert!(pending(&r.layout).unwrap().is_empty(), "a later install is not blocked");
    }

    /// A root sign-in whose session may be live stops install with the one supported way past it, and only that
    /// way (`--sessions-revoked`, after the administrator revoked the sessions at Govern) clears it. A credential
    /// the folder did save is still revoked and proven dead first; Govern refusing that still stops install.
    #[test]
    fn a_session_that_may_be_live_needs_the_administrators_word_after_revoking_it_at_govern() {
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let home = begin(&r.layout, "prod").unwrap();
        before_login(&home, owner).unwrap();
        let stop = cleanup(&home, "prod", owner, false, revoked).unwrap_err();
        assert!(stop.reason.contains("may still be live at Govern"), "{}", stop.reason);
        assert!(stop.reason.ends_with(REVOKED_REMEDY));
        assert!(!stop.reason.contains('\n'));
        assert!(home.exists());
        cleanup(&home, "prod", owner, true, |_, _| panic!("nothing was saved to revoke")).unwrap();
        assert!(!home.exists());

        // A switch that saved no replacement: the known credential is revoked first, even with the word.
        let home = begin(&r.layout, "prod").unwrap();
        let store = state(&home, "prod");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(store.join("refresh.jwt"), "old").unwrap();
        before_switch(&home, "prod", owner).unwrap();
        let refused_by_govern = cleanup(&home, "prod", owner, true, |_, _| Ok((503, vec![].into())));
        assert!(refused_by_govern.unwrap_err().reason.contains("install again"));
        assert!(home.exists());
        let stop = cleanup(&home, "prod", owner, false, revoked).unwrap_err();
        assert!(stop.reason.contains("saved no replacement") && stop.reason.ends_with(REVOKED_REMEDY));
        let mut seen = Vec::new();
        cleanup(&home, "prod", owner, true, |url, token| {
            seen.push((url.rsplit('/').next().unwrap().to_owned(), token.to_owned()));
            revoked(url, token)
        })
        .unwrap();
        assert_eq!(seen, [("logout".to_owned(), "old".to_owned()), ("refresh".to_owned(), "old".to_owned())]);
        assert!(pending(&r.layout).unwrap().is_empty());
    }

    /// `ekka login` writes the access credential before the refresh credential, and makes each file before writing
    /// into it. A kill between the two writes leaves the access credential alone; a full disk on the second write
    /// (exit 70) leaves the refresh file empty. Either is a sign-in that started and saved no refresh credential:
    /// every later install stops with the `--sessions-revoked` line, not for good, and a credential the folder did
    /// save is still revoked and proven dead first, even with the word.
    #[test]
    fn a_root_sign_in_that_saved_only_its_access_credential_is_cleared_with_the_administrators_word() {
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        assert!(!login_made_no_session(Some(70)));
        for empty_refresh_file in [None, Some(""), Some("\n")] {
            let home = begin(&r.layout, "prod").unwrap();
            before_login(&home, owner).unwrap();
            let store = state(&home, "prod");
            std::fs::create_dir(&store).unwrap();
            std::fs::write(store.join("token.jwt"), "access").unwrap();
            if let Some(empty) = empty_refresh_file {
                std::fs::write(store.join("refresh.jwt"), empty).unwrap();
            }
            for _ in 0..2 {
                let stop = recover(&r.layout, owner, false).unwrap_err();
                assert!(stop.reason.contains("saved no refresh credential"), "{empty_refresh_file:?}: {}", stop.reason);
                assert!(stop.reason.ends_with(REVOKED_REMEDY), "{}", stop.reason);
                assert!(home.exists());
            }
            recover(&r.layout, owner, true).unwrap();
            assert!(!home.exists());
            assert!(pending(&r.layout).unwrap().is_empty());
        }

        // A credential an earlier step saved is revoked first. With no marker left, the lone access credential
        // still needs the word.
        let home = begin(&r.layout, "prod").unwrap();
        let store = state(&home, "prod");
        std::fs::create_dir(&store).unwrap();
        std::fs::write(store.join("refresh.jwt"), "old").unwrap();
        checkpoint(&home, "prod", owner).unwrap();
        std::fs::remove_file(store.join("refresh.jwt")).unwrap();
        std::fs::write(store.join("token.jwt"), "access").unwrap();
        let stop = cleanup(&home, "prod", owner, false, revoked).unwrap_err();
        assert!(stop.reason.ends_with(REVOKED_REMEDY), "{}", stop.reason);
        let refused_by_govern = cleanup(&home, "prod", owner, true, |_, _| Ok((503, vec![].into())));
        assert!(refused_by_govern.unwrap_err().reason.contains("install again"));
        assert!(home.exists());
        let mut seen = Vec::new();
        cleanup(&home, "prod", owner, true, |url, token| {
            seen.push((url.rsplit('/').next().unwrap().to_owned(), token.to_owned()));
            revoked(url, token)
        })
        .unwrap();
        assert_eq!(seen, [("logout".to_owned(), "old".to_owned()), ("refresh".to_owned(), "old".to_owned())]);
        assert!(!home.exists());
    }

    /// When install fails and its own sign-in cannot be cleaned up either, one line names both.
    #[test]
    fn a_failed_install_and_a_failed_cleanup_are_named_together() {
        let both = with_cleanup_error(refused("EKKA sign-in did not complete."), &failed("Govern did not answer."));
        assert_eq!(both.kind, crate::error::Kind::Refused);
        assert_eq!(
            both.reason,
            "EKKA sign-in did not complete. The root sign-in was not cleaned up: Govern did not answer."
        );
    }

    #[test]
    fn restart_revokes_both_org_sessions_and_proves_each_refresh_fails() {
        let r = crate::apply::tests::rig();
        let owner = crate::apply::tests::me();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let home = begin(&r.layout, "dev").unwrap();
        let store = state(&home, "dev");
        std::fs::create_dir_all(&store).unwrap();
        let refresh = store.join("refresh.jwt");
        std::fs::write(&refresh, "first").unwrap();
        before_switch(&home, "dev", owner).unwrap();
        std::fs::write(&refresh, "second").unwrap();
        let resp = |s, b: &str| Ok((s, Zeroizing::new(b.as_bytes().to_vec())));
        for (status, body) in [(503, ""), (401, "{}"), (200, r#"{"refresh_token":"third"}"#)] {
            let attempt = cleanup(&home, "dev", owner, false, |url, _| {
                if url.ends_with("/logout") {
                    resp(204, "")
                } else {
                    resp(status, body)
                }
            });
            assert!(attempt.is_err());
            assert_eq!(pending(&r.layout).unwrap(), [("dev", home.clone())]);
        }
        let mut revoked = Vec::new();
        let mut proved = Vec::new();
        cleanup(&home, "dev", owner, false, |url, token| {
            assert!(url.starts_with("https://govern.dev.ekka.ai/govern/auth/"));
            if url.ends_with("/logout") {
                revoked.push(token.to_owned());
                resp(204, "")
            } else {
                assert_eq!(revoked.last().unwrap(), token);
                proved.push(token.to_owned());
                resp(401, r#"{"error":"invalid_grant"}"#)
            }
        })
        .unwrap();
        proved.sort();
        assert_eq!(proved, ["first", "second", "third"]);
        assert!(pending(&r.layout).unwrap().is_empty());
        assert!(!home.exists());
        assert!(!r.layout.ekka_dev().exists(), "sign-in alone never creates machine records");
    }
}
