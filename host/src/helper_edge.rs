//! The reader edge on a Linux server: how a person signed in on the server reads desk content through a ticket EKKA
//! signs.
//!
//! People SSH in with their own login and run `ekka` there. EKKA's ticket names the Enclave's helper (`ekka artifacts
//! serve`) by `https://127.0.0.1:8743` and the CA that vouches for it, so the helper listens on loopback, with TLS,
//! and nowhere else. Its CA is its own, never the installation's: the Enclave and the adapter trust that one for
//! 127.0.0.1, so a helper key it signed could stand in for the gateway. The helper's CA vouches for the IP 127.0.0.1
//! only and signs exactly one certificate; its key is then dropped, never written, so nothing can sign another
//! (`tls::edge_pair`).
//!
//! The files are in `/etc/ekka-desk-host/helper-edge` (root's, 0755): `ca.pem` (root's, 0644), and `helper.pem` (0644)
//! and `helper.key` (0600), the Enclave's service user's. Install keeps them while all three are there, readable,
//! belong together and do not end within 30 days; otherwise it makes a new CA and certificate together and restarts
//! the helper. The helper service runs only with an `ekka` whose `artifacts serve --help` names `--tls-cert` (asked
//! of the program, never judged by its version); with an older one there is no helper service, and status names the
//! `ekka` it waits for.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{failed, Result};
use crate::fsx::{self, Owner, Wrote};
use crate::tls::{self, GATEWAY_IP, RENEW_DAYS};

/// The helper's systemd service.
pub const LABEL: &str = "ekka-helper-edge";
/// Its port on 127.0.0.1: not 443, not the gateway's.
pub const PORT: u16 = 8743;
/// Its folder, under the layout's top.
const DIR: &str = "etc/ekka-desk-host/helper-edge";
pub const CA: &str = "ca.pem";
pub const CERT: &str = "helper.pem";
pub const KEY: &str = "helper.key";
const MAX_PEM: u64 = 64 * 1024;

/// The helper edge's folder under `top` (`/` on a real install).
pub fn dir(top: &Path) -> PathBuf {
    top.join(DIR)
}

/// Where the helper listens: 127.0.0.1 only, never `localhost` (which may resolve to ::1).
pub fn addr() -> SocketAddr {
    SocketAddr::from((GATEWAY_IP, PORT))
}

/// The helper's own origin, as EKKA signs it into tickets.
pub fn public_url() -> String {
    format!("https://{GATEWAY_IP}:{PORT}")
}

/// The helper's command line: the installed `ekka` (`ekka`), serving the Enclave home `home` with this edge's
/// certificate from `dir`.
pub fn serve_args(ekka: &Path, home: &Path, dir: &Path) -> Vec<String> {
    let s = |p: &Path| p.display().to_string();
    [
        s(ekka),
        "artifacts".into(),
        "serve".into(),
        "--listen".into(),
        addr().to_string(),
        "--public-url".into(),
        public_url(),
        "--tls-cert".into(),
        s(&dir.join(CERT)),
        "--tls-key".into(),
        s(&dir.join(KEY)),
        "--home".into(),
        s(home),
    ]
    .into()
}

/// The folder the helper needs before it can serve anything: the Enclave makes it in its home while it reports an
/// address to EKKA, and the helper refuses to start without it.
pub fn needs_dir(home: &Path) -> PathBuf {
    home.join("fetch")
}

/// The line status and install say while this server's `ekka` cannot serve the edge. `version` is that ekka's.
/// It names the installed ekka, never a guessed release: which release first carries `--tls-cert` is only known
/// once it is cut.
pub fn needs_newer(version: Option<&str>) -> String {
    format!(
        "reader edge needs a newer ekka: the ekka installed here ({}) has no `artifacts serve --tls-cert`, so nothing \
         listens on {} and people on this server cannot read desks through EKKA's tickets yet",
        version.unwrap_or("version unknown"),
        addr()
    )
}

/// What install does about the helper service, from whether this server's `ekka` takes `--tls-cert` and whether a
/// unit file is there from before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// The files, then the service, started after the Enclave.
    Serve,
    /// No helper service. A unit an earlier install wrote is stopped and removed: it would only fail to start.
    Off { remove_unit: bool },
}

pub fn plan(takes_tls: bool, unit_there: bool) -> Plan {
    if takes_tls {
        Plan::Serve
    } else {
        Plan::Off { remove_unit: unit_there }
    }
}

/// Whether the pair on disk is kept, or replaced and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pair {
    Keep,
    Fresh(String),
}

/// Keep the CA and certificate while all three files were read, the certificate is the CA's for 127.0.0.1 now and
/// still is in `RENEW_DAYS`, and the key is the certificate's. Anything else: a new CA and certificate together.
pub fn decide(ca: Option<&[u8]>, cert: Option<&[u8]>, key: Option<&[u8]>, now_unix: u64) -> Pair {
    let (Some(ca), Some(cert), Some(key)) = (ca, cert, key) else {
        return Pair::Fresh("a file is missing or cannot be read".into());
    };
    if !tls::leaf_serves(cert, ca, Some(GATEWAY_IP), now_unix) {
        return Pair::Fresh(format!("{CERT} is not {CA}'s certificate for {GATEWAY_IP}"));
    }
    if !tls::leaf_serves(cert, ca, Some(GATEWAY_IP), now_unix + RENEW_DAYS as u64 * 86_400) {
        return Pair::Fresh(format!("{CERT} ends within {RENEW_DAYS} days"));
    }
    match std::str::from_utf8(key).map(|k| tls::cert_matches_key(cert, k)) {
        Ok(Ok(true)) => Pair::Keep,
        _ => Pair::Fresh(format!("{KEY} is not {CERT}'s key")),
    }
}

/// What `ensure` did.
#[derive(Debug)]
pub struct Ensured {
    /// A new CA and certificate: a running helper must restart onto them.
    pub fresh: bool,
    pub changes: Vec<String>,
}

/// The key, when it is there and the service user's alone (`fsx::check_secret`). One anyone else may have read is
/// never used again: a new pair replaces it.
fn read_key(
    dir: &std::os::fd::OwnedFd,
    what: &Path,
    uid: u32,
) -> std::result::Result<Option<Zeroizing<Vec<u8>>>, String> {
    let what = what.join(KEY).display().to_string();
    match fsx::open_file_at(dir, KEY) {
        Ok(None) => Ok(None),
        Err(e) => Err(e.reason),
        Ok(Some(fd)) => {
            fsx::check_secret(&fd, &what, uid, 0o600).map_err(|e| e.reason)?;
            Ok(fsx::read_regular(fd, KEY, MAX_PEM).ok().map(Zeroizing::new))
        }
    }
}

/// The helper edge's files under `top`, kept or made (module doc), with their modes and owners: `root` owns the
/// folders and `ca.pem`, `svc` (the Enclave's service user) the certificate and its key. Every folder from `top` down
/// is `root`'s and writable by nobody else, nothing is followed through a link, and each file is written whole beside
/// and renamed into place (`fsx`).
pub fn ensure(top: &Path, root: Owner, svc: Owner, installation_id: &str, now_unix: u64) -> Result<Ensured> {
    let dir = dir(top);
    let parent = dir.parent().ok_or_else(|| failed("the helper edge folder has no parent"))?;
    let pfd = fsx::open_trusted_dir(parent, top, root.uid, Some(0o755))?;
    let name = dir.file_name().and_then(|n| n.to_str()).ok_or_else(|| failed("the helper edge folder has no name"))?;
    let (dfd, made) = fsx::ensure_dir(&pfd, name, 0o755, root, &dir.display().to_string())?;
    let mut changes = Vec::new();
    if made == Wrote::Changed {
        changes.push(format!("set up {}", dir.display()));
    }
    let read = |name: &str| fsx::read_at(&dfd, name, MAX_PEM).ok().flatten();
    let (ca, cert) = (read(CA), read(CERT));
    let key = read_key(&dfd, &dir, svc.uid);
    let pair = match &key {
        Err(why) => Pair::Fresh(why.clone()),
        Ok(k) => decide(ca.as_deref(), cert.as_deref(), k.as_ref().map(|k| k.as_slice()), now_unix),
    };
    let (ca, cert, key, fresh) = match (pair, ca, cert, key) {
        (Pair::Keep, Some(ca), Some(cert), Ok(Some(key))) => (ca, cert, key, false),
        (pair, ..) => {
            let p = tls::edge_pair(installation_id)?;
            let why = match pair {
                Pair::Fresh(why) => why,
                Pair::Keep => "a file went missing".into(),
            };
            changes.push(format!(
                "made a new helper edge CA and certificate in {} ({why}); nothing trusts the old ones",
                dir.display()
            ));
            (p.ca_pem.into_bytes(), p.cert_pem.into_bytes(), Zeroizing::new(p.key_pem.as_bytes().to_vec()), true)
        }
    };
    // The key first and the CA last: a stop part way leaves files that do not belong together, so the next install
    // makes a new pair again.
    for (name, data, mode, owner) in
        [(KEY, key.as_slice(), 0o600, svc), (CERT, cert.as_slice(), 0o644, svc), (CA, ca.as_slice(), 0o644, root)]
    {
        if fsx::write_at(&dfd, name, data, mode, owner)? == Wrote::Changed && !fresh {
            changes.push(format!("wrote {}", dir.join(name).display()));
        }
    }
    Ok(Ensured { fresh, changes })
}

/// Uninstall: the helper edge's folder and all it holds, reached only through folders `root_uid` owns that nobody
/// else can write. `false` when it was not there.
pub fn remove(top: &Path, root_uid: u32) -> Result<bool> {
    let dir = dir(top);
    match fsx::walk_trusted(&dir, top, root_uid, None)? {
        fsx::Walk::Missing(_) => Ok(false),
        fsx::Walk::Found(..) => {
            std::fs::remove_dir_all(&dir).map_err(|e| failed(format!("removing {}: {e}", dir.display())))?;
            Ok(true)
        }
    }
}

/// What status says of the reader edge. With an `ekka` that takes `--tls-cert` (`takes_tls`), the helper must answer
/// at `at` with a certificate for 127.0.0.1 that chains to `ca.pem`: one TLS handshake trusting that CA only. With an
/// older `ekka` it passes with the line naming the `ekka` it waits for (`version` is the installed one's), so it
/// never holds up install. `Ok(None)` passes, `Ok(Some(line))` passes with that line, `Err(why)` fails.
pub fn ready(
    top: &Path,
    home: &Path,
    at: SocketAddr,
    takes_tls: Result<bool>,
    version: Option<&str>,
) -> std::result::Result<Option<String>, String> {
    match takes_tls {
        Err(e) => Err(format!("could not ask this server's ekka whether it serves the reader edge: {}", e.reason)),
        Ok(false) => Ok(Some(needs_newer(version))),
        Ok(true) => {
            let ca_path = dir(top).join(CA);
            let ca = std::fs::read(&ca_path)
                .map_err(|e| format!("{}: {e}. Run sudo ekka-desk-host install", ca_path.display()))?;
            tls::probe(at, &GATEWAY_IP.to_string(), &ca).map_err(|e| {
                let waiting = if needs_dir(home).is_dir() {
                    String::new()
                } else {
                    format!(" The Enclave has not made {} yet, so the helper does not start.", needs_dir(home).display())
                };
                format!(
                    "the reader edge does not answer at {at} with a certificate from {}: {}.{waiting} Check the {LABEL} \
                     service, then run sudo ekka-desk-host install",
                    ca_path.display(),
                    e.reason
                )
            })?;
            Ok(None)
        }
    }
}

/// What install learned about the edge before the services start.
#[cfg(target_os = "linux")]
pub struct Prepared {
    takes_tls: bool,
    fresh: bool,
}

/// Before the services start: asks the installed `ekka` whether it takes `--tls-cert`, as the Enclave's service user
/// `user`. If it does, the files are kept or made now, so the Enclave finds them when it starts; if not, an earlier
/// unit is stopped and removed and the waiting line is said. `version` is the installed ekka's.
#[cfg(target_os = "linux")]
pub fn prepare(
    l: &crate::platform::os::Layout,
    user: &crate::platform::os::User,
    installation_id: &str,
    version: &str,
) -> Result<(Prepared, Vec<String>)> {
    use crate::platform::os;
    let takes_tls = crate::ekka::serve_takes_tls(&l.current_bin("ekka"), (user.uid, user.gid), &l.enclave_home())?;
    let unit = l.plist(LABEL);
    let mut changes = Vec::new();
    match plan(takes_tls, std::fs::symlink_metadata(&unit).is_ok()) {
        Plan::Off { remove_unit } => {
            if remove_unit {
                let s = os::service_state(user.uid, LABEL);
                if s.loaded || s.running {
                    os::bootout(user.uid, LABEL)?;
                }
                os::remove_unit(&unit)?;
                changes.push(format!("removed {}: this ekka cannot serve the reader edge", unit.display()));
            }
            println!("   {}", needs_newer(Some(version)));
            Ok((Prepared { takes_tls, fresh: false }, changes))
        }
        Plan::Serve => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let root = Owner { uid: 0, gid: 0 };
            let e = ensure(&l.top, root, Owner { uid: user.uid, gid: user.gid }, installation_id, now)?;
            Ok((Prepared { takes_tls, fresh: e.fresh }, e.changes))
        }
    }
}

/// After the Enclave answers: the helper's unit, started (or restarted when its unit, its pair or the release
/// changed), then up to 30 seconds for it to answer with verified TLS. Whether it answers is status's to judge.
#[cfg(target_os = "linux")]
pub fn start(
    l: &crate::platform::os::Layout,
    user: &crate::platform::os::User,
    env: &str,
    p: &Prepared,
    release_changed: bool,
) -> Result<Vec<String>> {
    use crate::platform::os;
    if !p.takes_tls {
        return Ok(Vec::new());
    }
    let home = crate::adapter::enclave_env_path(l, env)
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| failed("the Enclave's home has no folder"))?;
    let unit = l.plist(LABEL);
    let mut changes = Vec::new();
    let written = os::write_plist(&unit, &os::render_plist(&os::helper_edge_agent(l, &home)))?;
    if written {
        changes.push(format!("wrote {}", unit.display()));
    }
    let again = written || p.fresh || release_changed;
    let was_running = os::service_state(user.uid, LABEL).running;
    os::bootstrap(user.uid, LABEL, &unit, again)?;
    if again && was_running {
        changes.push("restarted the reader edge on its new certificate, unit or ekka".into());
    }
    if !needs_dir(&home).is_dir() {
        println!("   the reader edge waits: the Enclave has not made {} yet", needs_dir(&home).display());
        return Ok(changes);
    }
    let ca = std::fs::read(dir(&l.top).join(CA)).unwrap_or_default();
    let ip = GATEWAY_IP.to_string();
    let wait = std::time::Duration::from_secs(30);
    if crate::install::wait_for("the reader edge", wait, |_| tls::probe(addr(), &ip, &ca).is_ok()) {
        println!("   the reader edge answers with verified TLS on {}", addr());
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    const ID: &str = "11111111-2222-4333-8444-555555555555";

    fn me() -> Owner {
        crate::apply::tests::me()
    }

    fn now() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
    }

    /// A top folder as a real install's `/`: its real path (a Mac's temporary folder is under a link), 0755.
    fn top() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(t.path()).unwrap().join("root");
        std::fs::create_dir(&top).unwrap();
        std::fs::set_permissions(&top, std::fs::Permissions::from_mode(0o755)).unwrap();
        (t, top)
    }

    fn file(top: &Path, name: &str) -> Vec<u8> {
        std::fs::read(dir(top).join(name)).unwrap()
    }

    fn fingerprint(top: &Path) -> String {
        crate::util::sha256_hex(&file(top, CA))
    }

    /// Every regular file under `p`.
    fn files_under(p: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![p.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let path = e.unwrap().path();
                let m = std::fs::symlink_metadata(&path).unwrap();
                if m.is_dir() {
                    stack.push(path);
                } else if m.is_file() {
                    out.push(path);
                }
            }
        }
        out
    }

    /// Stand-ins for root and the service user without being root: both this account, the service user's with
    /// another of its groups when it has one, so a file given to the wrong owner shows in its group.
    fn root_and_svc() -> (Owner, Owner) {
        let root = me();
        let groups = rustix::process::getgroups().unwrap_or_default();
        let other = groups.into_iter().map(|g| g.as_raw()).find(|g| *g != root.gid).unwrap_or(root.gid);
        (root, Owner { uid: root.uid, gid: other })
    }

    #[test]
    fn the_edge_files_get_their_owners_and_modes_and_no_ca_key_is_left_on_disk() {
        let (_t, top) = top();
        let (root, svc) = root_and_svc();
        let e = ensure(&top, root, svc, ID, now()).unwrap();
        assert!(e.fresh, "a first install makes the pair");
        let d = dir(&top);
        assert_eq!(d, top.join("etc/ekka-desk-host/helper-edge"));
        let meta = |p: PathBuf| {
            let m = std::fs::symlink_metadata(&p).unwrap();
            (m.mode() & 0o7777, m.uid(), m.gid(), m.is_file() || m.is_dir())
        };
        assert_eq!(meta(d.clone()), (0o755, root.uid, root.gid, true), "the folder is root's");
        assert_eq!(meta(d.join(CA)), (0o644, root.uid, root.gid, true), "ca.pem is root's");
        assert_eq!(meta(d.join(CERT)), (0o644, svc.uid, svc.gid, true), "helper.pem is the service user's");
        assert_eq!(meta(d.join(KEY)), (0o600, svc.uid, svc.gid, true), "helper.key is the service user's");
        // The same owners on a rerun: nothing to change.
        assert!(ensure(&top, root, svc, ID, now()).unwrap().changes.is_empty());
        let (ca, cert) = (file(&top, CA), file(&top, CERT));
        assert!(tls::leaf_serves(&cert, &ca, Some(GATEWAY_IP), now()));
        // The CA's key is nowhere on disk: the one private key written is the certificate's.
        let keys: Vec<PathBuf> = files_under(&top)
            .into_iter()
            .filter(|p| String::from_utf8_lossy(&std::fs::read(p).unwrap()).contains("PRIVATE KEY"))
            .collect();
        assert_eq!(keys, [d.join(KEY)], "only the helper's key is written");
        for k in &keys {
            let k = std::fs::read_to_string(k).unwrap();
            assert!(!tls::cert_matches_key(&ca, &k).unwrap(), "the CA's key is never written");
            assert!(tls::cert_matches_key(&cert, &k).unwrap());
        }
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 3, "ca.pem, helper.pem and helper.key, nothing else");
    }

    #[test]
    fn a_rerun_keeps_the_same_ca_and_certificate_and_changes_nothing() {
        let (_t, top) = top();
        ensure(&top, me(), me(), ID, now()).unwrap();
        let before = (fingerprint(&top), file(&top, CERT), file(&top, KEY));
        let ino = |n: &str| std::fs::metadata(dir(&top).join(n)).unwrap().ino();
        let inodes = (ino(CA), ino(CERT), ino(KEY));
        let again = ensure(&top, me(), me(), ID, now()).unwrap();
        assert!(!again.fresh && again.changes.is_empty(), "{:?}", again.changes);
        assert_eq!((fingerprint(&top), file(&top, CERT), file(&top, KEY)), before, "the same CA fingerprint");
        assert_eq!((ino(CA), ino(CERT), ino(KEY)), inodes, "no file is even rewritten");
        // An upgrade keeps them too, and a certificate that is not near its end yet is kept.
        assert!(!ensure(&top, me(), me(), ID, now() + 300 * 86_400).unwrap().fresh);
        assert_eq!(fingerprint(&top), before.0);
        // A public file with the wrong mode is put right, and keeps its bytes.
        std::fs::set_permissions(dir(&top).join(CERT), std::fs::Permissions::from_mode(0o600)).unwrap();
        let fixed = ensure(&top, me(), me(), ID, now()).unwrap();
        assert!(!fixed.fresh && fixed.changes.iter().any(|c| c.contains(CERT)), "{:?}", fixed.changes);
        assert_eq!((fingerprint(&top), file(&top, CERT)), (before.0, before.1));
    }

    #[test]
    fn a_missing_unreadable_or_ending_pair_is_made_again_together() {
        let (_t, top) = top();
        ensure(&top, me(), me(), ID, now()).unwrap();
        let d = dir(&top);
        let renewed = |top: &Path, at: u64, why: &str| {
            let before = std::fs::read(dir(top).join(CA)).ok().map(|b| crate::util::sha256_hex(&b));
            let e = ensure(top, me(), me(), ID, at).unwrap();
            assert!(e.fresh, "{why}: {:?}", e.changes);
            assert!(e.changes.iter().any(|c| c.contains("made a new helper edge CA")), "{why}: {:?}", e.changes);
            assert_ne!(Some(fingerprint(top)), before, "{why}: a new CA, never a new certificate from the old one");
            let (ca, cert, key) = (file(top, CA), file(top, CERT), String::from_utf8(file(top, KEY)).unwrap());
            assert!(tls::leaf_serves(&cert, &ca, Some(GATEWAY_IP), now()), "{why}");
            assert!(tls::cert_matches_key(&cert, &key).unwrap(), "{why}");
        };
        std::fs::remove_file(d.join(CERT)).unwrap();
        renewed(&top, now(), "a missing certificate");
        std::fs::remove_file(d.join(CA)).unwrap();
        renewed(&top, now(), "a missing CA");
        std::fs::remove_file(d.join(KEY)).unwrap();
        renewed(&top, now(), "a missing key");
        // Within 30 days of its end (a year): a new pair, as a later rerun or upgrade sees it.
        renewed(&top, now() + 340 * 86_400, "a certificate that ends within 30 days");
        std::fs::write(d.join(KEY), b"not a key").unwrap();
        std::fs::set_permissions(d.join(KEY), std::fs::Permissions::from_mode(0o600)).unwrap();
        renewed(&top, now(), "a key that is not one");
        std::fs::set_permissions(d.join(KEY), std::fs::Permissions::from_mode(0o644)).unwrap();
        renewed(&top, now(), "a key others could read");
        let (other, _, other_ca) = tls::Ca::generate(ID).unwrap();
        std::fs::write(d.join(CA), other_ca).unwrap();
        renewed(&top, now(), "a certificate that does not chain to ca.pem");
        let (gw_leaf, gw_key, _) = other.leaf(&String::from_utf8(file(&top, CA)).unwrap()).unwrap();
        std::fs::write(d.join(CERT), gw_leaf).unwrap();
        std::fs::write(d.join(KEY), gw_key).unwrap();
        renewed(&top, now(), "another CA's certificate");
    }

    #[test]
    fn a_link_in_place_of_an_edge_file_is_refused_and_never_written_through() {
        let (_t, top) = top();
        ensure(&top, me(), me(), ID, now()).unwrap();
        let elsewhere = top.join("elsewhere");
        std::fs::write(&elsewhere, b"theirs").unwrap();
        std::fs::remove_file(dir(&top).join(KEY)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir(&top).join(KEY)).unwrap();
        assert!(ensure(&top, me(), me(), ID, now()).is_err());
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"theirs");
    }

    #[test]
    fn the_helper_runs_the_installed_ekka_on_loopback_with_its_own_certificate() {
        let args = serve_args(
            Path::new("/opt/ekka-desk-host/current/bin/ekka"),
            Path::new("/var/lib/ekka-desk-host/enclave"),
            &dir(Path::new("/")),
        );
        assert_eq!(
            args,
            [
                "/opt/ekka-desk-host/current/bin/ekka",
                "artifacts",
                "serve",
                "--listen",
                "127.0.0.1:8743",
                "--public-url",
                "https://127.0.0.1:8743",
                "--tls-cert",
                "/etc/ekka-desk-host/helper-edge/helper.pem",
                "--tls-key",
                "/etc/ekka-desk-host/helper-edge/helper.key",
                "--home",
                "/var/lib/ekka-desk-host/enclave",
            ]
        );
        assert_eq!(needs_dir(Path::new("/h")), Path::new("/h/fetch"));
    }

    /// A stand-in `ekka` whose `artifacts serve --help` prints `help` and exits with `code`.
    fn fake_ekka(dir: &Path, help: &str, code: i32) -> PathBuf {
        let p = dir.join("ekka");
        let _ = std::fs::remove_file(&p);
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\n[ \"$*\" = 'artifacts serve --help' ] || exit 9\ncat <<'EOF'\n{help}\nEOF\nexit {code}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    const OLD_HELP: &str = "Serve a run's result\n\nUsage: ekka artifacts serve [OPTIONS] --listen <HOST:PORT | unix:PATH> \
         --public-url <URL>\n\nOptions:\n      --listen <HOST:PORT | unix:PATH>\n      --home <DIR>\n      --public-url <URL>";

    #[test]
    fn an_ekka_without_tls_cert_gets_no_helper_service_and_the_named_status_line() {
        let t = tempfile::tempdir().unwrap();
        let who = (me().uid, me().gid);
        let old = fake_ekka(t.path(), OLD_HELP, 0);
        assert!(!crate::ekka::serve_takes_tls(&old, who, t.path()).unwrap(), "asked of the program itself");
        let new = fake_ekka(t.path(), &format!("{OLD_HELP}\n      --tls-cert <PEM>\n      --tls-key <PEM>"), 0);
        assert!(crate::ekka::serve_takes_tls(&new, who, t.path()).unwrap());
        let failing = fake_ekka(t.path(), "--tls-cert", 2);
        assert!(crate::ekka::serve_takes_tls(&failing, who, t.path()).is_err(), "a failed answer is no answer");
        assert!(!crate::ekka::help_names_tls_cert("--tls-certificate <PEM> and --tls-cert-file"), "the flag itself");
        // No unit with an older ekka, and one an earlier install wrote is taken away.
        assert_eq!(plan(false, false), Plan::Off { remove_unit: false });
        assert_eq!(plan(false, true), Plan::Off { remove_unit: true });
        assert_eq!(plan(true, false), Plan::Serve);
        // Status passes with the named line, so install is not held up, and names the ekka it waits for.
        let (_t2, top) = top();
        let line = ready(&top, t.path(), addr(), Ok(false), Some("0.6.25")).unwrap().unwrap();
        assert!(line.starts_with("reader edge needs a newer ekka: the ekka installed here (0.6.25) "), "{line}");
        assert!(line.contains("127.0.0.1:8743") && !line.contains('\u{2014}'), "{line}");
        assert!(needs_newer(None).contains("(version unknown)"));
        assert!(ready(&top, t.path(), addr(), Err(failed("x")), None).is_err());
    }

    #[test]
    fn the_edge_is_ready_only_when_it_answers_with_a_certificate_from_its_own_ca() {
        let (_t, top) = top();
        let home = top.join("home");
        ensure(&top, me(), me(), ID, now()).unwrap();
        let key = String::from_utf8(file(&top, KEY)).unwrap();
        let at = crate::tls::tests::serve(String::from_utf8(file(&top, CERT)).unwrap(), key, 2);
        assert_eq!(ready(&top, &home, at, Ok(true), None), Ok(None));
        // The gateway's CA in its place: the helper's certificate does not chain to it.
        let (_, _, gateway_ca) = tls::Ca::generate(ID).unwrap();
        std::fs::write(dir(&top).join(CA), gateway_ca).unwrap();
        let why = ready(&top, &home, at, Ok(true), None).unwrap_err();
        assert!(why.contains("does not answer") && why.contains("has not made"), "{why}");
        // Nothing listening.
        let closed = std::net::TcpListener::bind((GATEWAY_IP, 0)).unwrap().local_addr().unwrap();
        assert!(ready(&top, &home, closed, Ok(true), None).is_err());
    }

    #[test]
    fn uninstall_removes_the_edge_folder_and_only_it() {
        let (_t, top) = top();
        assert!(!remove(&top, me().uid).unwrap(), "nothing there yet");
        ensure(&top, me(), me(), ID, now()).unwrap();
        std::fs::write(top.join("etc/ekka-desk-host/backend.json"), b"{}").unwrap();
        assert!(remove(&top, me().uid).unwrap());
        assert!(std::fs::symlink_metadata(dir(&top)).is_err(), "the folder and its files are gone");
        assert!(top.join("etc/ekka-desk-host/backend.json").exists(), "the rest of the shared folder is kept");
        assert!(!remove(&top, me().uid).unwrap());
    }
}
