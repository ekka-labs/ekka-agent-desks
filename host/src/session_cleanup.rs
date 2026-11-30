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

/// Save each refresh token before another CLI call can replace it, especially before an org switch.
pub fn checkpoint(home: &Path, tier: &str, owner: fsx::Owner) -> Result<Option<String>> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    let state = state(home, tier);
    match std::fs::read_to_string(state.join("refresh.jwt")) {
        Ok(token) => {
            let token = Zeroizing::new(token);
            save(&dir, owner, token.trim())?;
            Ok(Some(crate::util::sha256_hex(token.trim().as_bytes())))
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && !state.join("token.jwt").try_exists().map_err(|e| failed(e.to_string()))? =>
        {
            Ok(None)
        }
        Err(_) => Err(refused("The root sign-in refresh credential could not be read. Cleanup is pending.")),
    }
}

/// A crash after Govern answers but before the CLI saves a token is an unknown outcome.
pub fn before_login(home: &Path, owner: fsx::Owner) -> Result<()> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    fsx::write_at(&dir, "login-started", b"pending", 0o600, owner)?;
    Ok(())
}

/// An org switch may issue a separate refresh token. Remember which credential was current before it started.
pub fn before_switch(home: &Path, tier: &str, owner: fsx::Owner) -> Result<()> {
    let before = checkpoint(home, tier, owner)?.ok_or_else(|| refused("Root sign-in has no refresh credential."))?;
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    fsx::write_at(&dir, "switch-pending", before.as_bytes(), 0o600, owner)?;
    Ok(())
}

pub type Response = (u16, Zeroizing<Vec<u8>>);

pub fn cleanup(
    home: &Path,
    tier: &str,
    owner: fsx::Owner,
    mut post: impl FnMut(&str, &str) -> Result<Response>,
) -> Result<()> {
    let dir = fsx::open_trusted_dir(home, home, owner.uid, None)?;
    let stat = rustix::fs::fstat(&dir).map_err(|e| failed(e.to_string()))?;
    if stat.st_uid != owner.uid || fsx::mode_bits(stat.st_mode) != 0o700 || crate::acl::has_entries(&dir)? {
        return Err(refused("The temporary sign-in folder must be private and owned by root."));
    }
    let current = checkpoint(home, tier, owner);
    let before = fsx::read_at(&dir, "switch-pending", 128)?;
    let origin = identity::govern_origin(tier)?;
    for entry in std::fs::read_dir(home).map_err(|e| failed(e.to_string()))? {
        let name = entry.map_err(|e| failed(e.to_string()))?.file_name();
        let Some(name) = name.to_str().filter(|s| s.starts_with("revoke-")) else { continue };
        let bytes =
            Zeroizing::new(fsx::read_at(&dir, name, 65536)?.ok_or_else(|| failed("Missing cleanup credential."))?);
        let token = std::str::from_utf8(&bytes).map_err(|_| failed("Unreadable cleanup credential."))?;
        let (status, _) = post(&format!("{origin}/govern/auth/logout"), token)?;
        if status != 204 {
            return Err(refused(format!("Govern did not confirm sign-out (HTTP {status}). Cleanup is pending.")));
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
            "Govern did not confirm rejection of the refresh credential (HTTP {status}). Cleanup is pending."
        )));
    }
    let current = current?;
    if current.is_none() && fsx::read_at(&dir, "login-started", 64)?.is_some() {
        return Err(refused("Root sign-in started but saved no refresh credential. Confirm the session outcome at Govern. Cleanup is pending."));
    }
    if before.is_some() && (current.is_none() || before.as_deref() == current.as_ref().map(String::as_bytes)) {
        return Err(refused("The organization switch has no saved replacement credential. Confirm the outstanding session at Govern. Cleanup is pending."));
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

pub fn recover(l: &Layout, owner: fsx::Owner) -> Result<()> {
    for (tier, home) in pending(l)? {
        cleanup(&home, tier, owner, crate::net::session_request)?;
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
        assert!(cleanup(&home, "prod", owner, |_, _| panic!("no refresh token was saved")).is_err());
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
        let result = cleanup(&home, "prod", owner, |url, _| {
            if url.ends_with("/logout") {
                Ok((204, vec![].into()))
            } else {
                Ok((401, br#"{"error":"invalid_grant"}"#.to_vec().into()))
            }
        });
        assert!(result.unwrap_err().reason.contains("no saved replacement"));
        assert!(home.exists());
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
            let attempt =
                cleanup(
                    &home,
                    "dev",
                    owner,
                    |url, _| {
                        if url.ends_with("/logout") {
                            resp(204, "")
                        } else {
                            resp(status, body)
                        }
                    },
                );
            assert!(attempt.is_err());
            assert_eq!(pending(&r.layout).unwrap(), [("dev", home.clone())]);
        }
        let mut revoked = Vec::new();
        let mut proved = Vec::new();
        cleanup(&home, "dev", owner, |url, token| {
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
