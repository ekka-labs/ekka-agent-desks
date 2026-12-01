//! The `ekka` program the Enclave's LaunchAgent runs, checked to be EKKA's own release, byte for byte.
//!
//! Owning a file is not being EKKA. So the program is asked its version, that version's release is fetched from
//! EKKA's download host (its manifest, its archive for Apple Silicon, the archive's signature and certificate), the
//! archive's sha256 must equal the manifest's, the archive must be signed by EKKA's runner release workflow for
//! exactly that version tag (Sigstore, `sigstore`), and the `ekka` inside the archive must hash to exactly the
//! program on this Mac. The LaunchAgent then names that program by its real path, never a link. A program that does
//! not report an ekka version, or is not that release's `ekka`, is refused.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::error::{failed, refused, usage, Result};
use crate::release::EkkaPin;
use crate::sigstore::{self, RekorSource, Signed, Trust};
use crate::util::{is_plain_absolute_path, sha256_hex};

/// The identity that signs EKKA's runner releases, as EKKA publishes it; the version tag follows.
pub const SIGNER: &str = "https://github.com/ekka-ai/ekka-runner/.github/workflows/release-binaries.yml@refs/tags/v";
/// Where EKKA's runner releases are published.
pub const DOWNLOADS: &str = "https://get.ekka.ai/runner";
/// The `ekka` release this platform runs.
#[cfg(target_os = "macos")]
const TARGET: &str = "aarch64-apple-darwin";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const TARGET: &str = "x86_64-unknown-linux-musl";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const TARGET: &str = "aarch64-unknown-linux-musl";
const MAX_ARCHIVE: usize = 128 * 1024 * 1024;

/// A runner release's files, by version and name.
pub trait RunnerRelease {
    fn get(&self, version: &str, name: &str, max: usize) -> Result<Vec<u8>>;
}

/// EKKA's public download host.
pub struct PublicRelease;

impl RunnerRelease for PublicRelease {
    fn get(&self, version: &str, name: &str, max: usize) -> Result<Vec<u8>> {
        crate::net::get(&format!("{DOWNLOADS}/v{version}/{name}"), max)
    }
}

/// A checked `ekka`: its real path, its version, its sha256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
}

fn is_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The version the program reports for `--version` (`ekka X.Y.Z`), run as the developer for at most 10 seconds.
pub fn reported_version(program: &Path) -> Result<String> {
    run_version(Command::new(program), program)
}

/// The version that exactly `bytes` report, asked as root on a Linux server without running anything a non-root
/// process could change: the bytes are written into a new folder inside this program's own folder (root's, which
/// nobody else can write, and from which programs may run: this one does), and that copy is run as `nobody`, with no
/// groups and an empty environment. Not /run: Ubuntu mounts it `noexec`, so nothing there can be run, even by root.
/// Elsewhere (a Mac, run as the developer) `program` is asked.
fn version_of(program: &Path, bytes: &[u8]) -> Result<String> {
    #[cfg(target_os = "linux")]
    if rustix::process::geteuid().as_raw() == 0 {
        return probe_as_nobody(program, bytes);
    }
    let _ = bytes;
    reported_version(program)
}

#[cfg(target_os = "linux")]
fn probe_as_nobody(program: &Path, bytes: &[u8]) -> Result<String> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::os::unix::process::CommandExt;
    let nobody = crate::platform::os::user_by_name("nobody")?
        .ok_or_else(|| refused("this server has no `nobody` account to ask ekka its version as; it was not run"))?;
    if nobody.uid == 0 || nobody.gid == 0 {
        return Err(refused("this server's `nobody` account is root's uid or gid; ekka was not run"));
    }
    let mut tag = [0u8; 8];
    getrandom::getrandom(&mut tag).map_err(|e| failed(format!("random name: {e}")))?;
    let home = Path::new(crate::platform::os::HOST_BINARY)
        .parent()
        .ok_or_else(|| failed("ekka-desk-host's own folder has no name"))?;
    let dir = home.join(format!(".probe-{}", crate::util::hex(&tag)));
    // A new folder only root can change: an existing one is never used.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| failed(format!("making {}: {e}", dir.display())))?;
    let result = (|| {
        let copy = dir.join("ekka");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&copy)
            .map_err(|e| failed(format!("writing {}: {e}", copy.display())))?;
        f.write_all(bytes).map_err(|e| failed(format!("writing {}: {e}", copy.display())))?;
        // The mode set on the open file itself, whatever root's umask took away when it was made.
        f.set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| failed(format!("{}: {e}", copy.display())))?;
        drop(f);
        // `nobody` may enter to run it, and change nothing.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711))
            .map_err(|e| failed(format!("{}: {e}", dir.display())))?;
        let mut cmd = Command::new(&copy);
        cmd.env_clear().current_dir("/").uid(nobody.uid).gid(nobody.gid);
        run_version(cmd, program)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

/// Runs `cmd --version` for at most 10 seconds; `shown` names the program in a refusal.
fn run_version(cmd: Command, program: &Path) -> Result<String> {
    let (_, out) = printed(cmd, &["--version"], program, 4096)?;
    let first = out.lines().next().unwrap_or("");
    match first.split_whitespace().collect::<Vec<_>>().as_slice() {
        ["ekka", v] if is_version(v) => Ok(v.to_string()),
        _ => Err(refused(format!("{} does not report an ekka version; it is not EKKA's ekka", program.display()))),
    }
}

/// Runs `cmd` with `args` for at most 10 seconds, nothing on its input and its errors dropped: whether it exited 0,
/// and the first `max` bytes it printed. `program` names it in a refusal.
fn printed(mut cmd: Command, args: &[&str], program: &Path, max: u64) -> Result<(bool, String)> {
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| refused(format!("{} could not be run: {e}", program.display())))?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| failed(e.to_string()))? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(refused(format!("{} did not answer {}", program.display(), args.join(" "))));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    child.stdout.take().map(|mut s| s.by_ref().take(max).read_to_string(&mut out));
    Ok((status.success(), out))
}

/// Whether `ekka artifacts serve --help` names a `--tls-cert` flag: the one way to tell an ekka that can serve the
/// helper edge itself, whatever its version says.
pub fn help_names_tls_cert(help: &str) -> bool {
    help.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|word| word == "--tls-cert")
}

/// Asks the installed `program` whether its helper takes `--tls-cert`: `ekka artifacts serve --help`, run as the
/// account `as_user` names (uid, gid; the Enclave's own, which runs this program anyway) when this process is root,
/// otherwise as this process, from an empty environment with `home` as its EKKA home. Never as root.
pub fn serve_takes_tls(program: &Path, as_user: (u32, u32), home: &Path) -> Result<bool> {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", home).env("EKKA_HOME", home).current_dir("/");
    if rustix::process::geteuid().as_raw() == 0 {
        if as_user.0 == 0 || as_user.1 == 0 {
            return Err(refused(format!("{} is never run as root to ask what it takes", program.display())));
        }
        // std drops root's supplementary groups before it changes the user.
        cmd.uid(as_user.0).gid(as_user.1);
    }
    let (ok, help) = printed(cmd, &["artifacts", "serve", "--help"], program, 256 * 1024)?;
    if !ok {
        return Err(refused(format!("{} artifacts serve --help did not succeed", program.display())));
    }
    Ok(help_names_tls_cert(&help))
}

/// The program named, or the first `ekka` on PATH.
pub fn find(given: Option<&Path>) -> Result<PathBuf> {
    match given {
        Some(p) if p.is_absolute() => Ok(p.to_path_buf()),
        Some(_) => Err(usage("--ekka must be an absolute path")),
        None => std::env::var_os("PATH")
            .into_iter()
            .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
            .filter(|d| d.is_absolute())
            .map(|d| d.join("ekka"))
            .find(|p| p.exists())
            .ok_or_else(|| {
                refused("the ekka program is not on PATH; install EKKA, or name it with --ekka <absolute path>")
            }),
    }
}

/// Before it is run, even to ask its version: the program's real path, and the program and every folder above it, up
/// to /, owned by root or this developer, writable by nobody else, with no ACL letting anyone else change them.
/// Returns its real path and its bytes.
fn checked(program: &Path) -> Result<(PathBuf, Vec<u8>)> {
    let real = program.canonicalize().map_err(|e| refused(format!("{}: {e}", program.display())))?;
    if !is_plain_absolute_path(&real.display().to_string()) {
        return Err(refused(format!("ekka's real path {} is not a plain absolute path", real.display())));
    }
    // Before it is run, even to ask its version: the program and every folder above it, up to /, are owned by root
    // or this developer, writable by nobody else, with no ACL letting anyone else change them.
    let me = rustix::process::getuid().as_raw();
    // On a Linux server install runs as root, under sudo: the administrator who ran sudo may own a local build.
    let caller: Option<u32> = if cfg!(target_os = "linux") && me == 0 {
        std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok())
    } else {
        None
    };
    let meta = std::fs::symlink_metadata(&real).map_err(|e| refused(format!("{}: {e}", real.display())))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(refused(format!("{} is not a program", real.display())));
    }
    for p in real.ancestors() {
        let m = std::fs::symlink_metadata(p).map_err(|e| refused(format!("{}: {e}", p.display())))?;
        let owner_ok = m.uid() == 0 || m.uid() == me || Some(m.uid()) == caller;
        if !owner_ok || m.permissions().mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err(refused(format!(
                "{} is uid {} mode {:o}: ekka and every folder above it must be root's or yours and writable by \
                 nobody else; it was not run",
                p.display(),
                m.uid(),
                m.permissions().mode() & 0o7777
            )));
        }
        let f = std::fs::File::open(p).map_err(|e| refused(format!("{}: {e}", p.display())))?;
        if let Some(why) = crate::acl::unsafe_grant(&f, crate::acl::Guard::Writes)? {
            return Err(refused(format!("{}: {why}; it was not run", p.display())));
        }
    }
    let installed = std::fs::read(&real).map_err(|e| refused(format!("reading {}: {e}", real.display())))?;
    Ok((real, installed))
}

/// A developer's local build of `ekka` (`--local-build`, dev only): every check `verify` makes before it runs the
/// program, and then, in place of EKKA's signed release, its sha256 must be the manifest's. Only then is it run.
pub fn verify_local(program: &Path, sha256: &str) -> Result<Verified> {
    let (real, installed) = checked(program)?;
    let have = sha256_hex(&installed);
    if have != sha256 {
        return Err(refused(format!(
            "{} hashes to {have}, not the local build manifest's {sha256}; it was not run, and nothing was changed",
            real.display()
        )));
    }
    let version = version_of(&real, &installed)?;
    Ok(Verified { path: real, version, sha256: have })
}

/// `program` is EKKA's runner release for the version it reports, byte for byte (module doc). Returns its real path.
pub fn verify(program: &Path, release: &dyn RunnerRelease, trust: &Trust, rekor: &dyn RekorSource) -> Result<Verified> {
    // This asks the program its version before its bytes are checked against the release: fine as a Mac's developer,
    // never as root. A Linux server's install runs as root, so there it never runs a program to learn its version: it
    // installs the release this host pins, fetched and checked first (`fetch_pinned`).
    if cfg!(target_os = "linux") && rustix::process::geteuid().as_raw() == 0 {
        return Err(refused(
            "as root on a Linux server, ekka is never run to learn its version: install places the ekka release this \
             host pins, checked before anything runs it. Nothing was run, and nothing was changed",
        ));
    }
    let (real, installed) = checked(program)?;
    let version = reported_version(&real)?;
    let released = released(&version, None, release, trust, rekor)?;
    let sha256 = sha256_hex(&installed);
    if sha256 != sha256_hex(&released) {
        return Err(refused(format!(
            "{} reports ekka {version} but is not that release's ekka (sha256 {sha256}); reinstall EKKA",
            real.display()
        )));
    }
    Ok(Verified { path: real, version, sha256 })
}

/// A Linux server's `ekka`, as root: EKKA's signed release that this host pins (`deploy/pins.json`,
/// `linux.<arch>.ekka`), fetched and checked before anything runs it. Its archive must hash to the pin this signed
/// host release carries, as well as to EKKA's release manifest, and be signed by EKKA's runner release workflow for
/// exactly that version's tag (`released`); the `ekka` in it must be this machine's executable format. Nothing on
/// the machine is asked or run: root installs these bytes (`apply`), and the Enclave and every person run that copy.
/// Returns the version and the program's bytes.
pub fn fetch_pinned(
    pin: &EkkaPin,
    release: &dyn RunnerRelease,
    trust: &Trust,
    rekor: &dyn RekorSource,
) -> Result<(String, Vec<u8>)> {
    if !is_version(&pin.version) {
        return Err(refused(format!("the pinned ekka version {:?} is not <major>.<minor>.<patch>", pin.version)));
    }
    let program = released(&pin.version, Some(&pin.archive_sha256), release, trust, rekor)?;
    crate::release::check_program_format(&program)
        .map_err(|e| refused(format!("ekka {}'s program: {}", pin.version, e.reason)))?;
    Ok((pin.version.clone(), program))
}

/// The `ekka` in EKKA's signed runner release `version` for this machine's target, never run: the manifest must name
/// that version and this target's archive; the archive must hash to the manifest's sha256, and to `pinned` when one
/// is given, and be signed by EKKA's runner release workflow for exactly that version's tag (Sigstore).
fn released(
    version: &str,
    pinned: Option<&str>,
    release: &dyn RunnerRelease,
    trust: &Trust,
    rekor: &dyn RekorSource,
) -> Result<Vec<u8>> {
    let manifest: Value = serde_json::from_slice(&release.get(version, "manifest.json", 64 * 1024)?)
        .map_err(|_| refused(format!("ekka {version}'s release manifest is not JSON")))?;
    if manifest["version"] != version {
        return Err(refused(format!("ekka {version}'s release manifest names another version")));
    }
    let artifact = manifest["artifacts"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["target"] == TARGET)
        .ok_or_else(|| refused(format!("ekka {version} has no release for {TARGET}")))?;
    let name = format!("ekka-{version}-{TARGET}.tar.gz");
    if artifact["filename"] != name.as_str() {
        return Err(refused(format!("ekka {version}'s manifest names an unexpected archive")));
    }
    let archive = release.get(version, &name, MAX_ARCHIVE)?;
    let archive_sha256 = sha256_hex(&archive);
    if let Some(pinned) = pinned {
        if archive_sha256 != pinned {
            return Err(refused(format!(
                "ekka {version}'s archive hashes to {archive_sha256}, not the {pinned} this host pins; nothing was installed"
            )));
        }
    }
    if Some(archive_sha256.as_str()) != artifact["sha256"].as_str() {
        return Err(refused(format!("ekka {version}'s archive is not the one its manifest names")));
    }
    let sig = String::from_utf8(release.get(version, &format!("{name}.sig"), 4096)?)
        .map_err(|_| refused("the release signature is not text"))?;
    let crt = String::from_utf8(release.get(version, &format!("{name}.crt"), 64 * 1024)?)
        .map_err(|_| refused("the release certificate is not text"))?;
    sigstore::verify(
        &Signed { blob: &archive, sig_b64: &sig, crt_b64: &crt },
        &format!("{SIGNER}{version}"),
        sigstore::GITHUB_ISSUER,
        trust,
        rekor,
    )?;
    archive_member(&archive, &format!("ekka-{version}-{TARGET}/bin/ekka"))
}

/// The one regular file `member` in a `.tar.gz`, in memory: the whole archive is read, `member` must be in it
/// exactly once, as a regular file, and read whole at its declared size, never cut short at a limit.
fn archive_member(archive: &[u8], member: &str) -> Result<Vec<u8>> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut found: Option<Vec<u8>> = None;
    for entry in tar.entries().map_err(|e| refused(format!("the ekka archive: {e}")))? {
        let mut e = entry.map_err(|e| refused(format!("the ekka archive: {e}")))?;
        let path = e.path().map_err(|_| refused("the ekka archive holds a name that is not text"))?.into_owned();
        if path.to_string_lossy() != member {
            continue;
        }
        if found.is_some() {
            return Err(refused(format!("the ekka archive holds {member} more than once")));
        }
        if !e.header().entry_type().is_file() {
            return Err(refused(format!("the ekka archive's {member} is not a regular file")));
        }
        let size = e.header().size().map_err(|_| refused(format!("the ekka archive's {member} has no size")))?;
        if size > MAX_ARCHIVE as u64 {
            return Err(refused(format!("the ekka archive's {member} is larger than any ekka")));
        }
        let mut out = Vec::new();
        (&mut e).take(size + 1).read_to_end(&mut out).map_err(|e| refused(e.to_string()))?;
        if out.len() as u64 != size {
            return Err(refused(format!("the ekka archive's {member} is not the size it declares")));
        }
        found = Some(out);
    }
    found.ok_or_else(|| refused(format!("the ekka archive holds no {member}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As root, the way install runs on a Linux server: a local ekka's version is asked of a copy that can be run,
    /// whatever the server mounts `noexec` (Ubuntu's /run is), and the copy's folder is gone afterwards. Only root can
    /// run it, so `cargo test` lists it as ignored and CI runs it as root in its own step.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root: CI's host-linux job runs it with sudo"]
    fn as_root_a_local_ekka_is_asked_its_version_where_programs_can_run() {
        assert_eq!(rustix::process::geteuid().as_raw(), 0, "run this test as root");
        let home = Path::new(crate::platform::os::HOST_BINARY).parent().unwrap();
        let made = !home.exists();
        if made {
            std::fs::create_dir_all(home).unwrap();
        }
        let probes = || -> Vec<String> {
            std::fs::read_dir(home)
                .unwrap()
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .filter(|n| n.starts_with(".probe-"))
                .collect()
        };
        let nobody = crate::platform::os::user_by_name("nobody").unwrap().expect("a nobody account");
        // It answers only when it is the copy in a probe folder inside the host's own folder, run as `nobody` with
        // no other group: so the test fails if the copy is made anywhere else, or run as anyone else.
        let fixture = format!(
            "#!/bin/sh\ncase \"$0\" in {home}/.probe-*/ekka) ;; *) exit 11 ;; esac\n\
             [ \"$(/usr/bin/id -u)\" = {uid} ] || exit 12\n\
             [ \"$(/usr/bin/id -G)\" = {gid} ] || exit 13\n\
             echo 'ekka 9.8.7'\n",
            home = home.display(),
            uid = nobody.uid,
            gid = nobody.gid,
        );
        let before = probes();
        let answer = version_of(Path::new("/home/developer/build/ekka"), fixture.as_bytes());
        let after = probes();
        if made {
            let _ = std::fs::remove_dir_all(home);
        }
        assert_eq!(answer.unwrap(), "9.8.7");
        assert_eq!(after, before, "the probe's folder is removed");
    }

    /// A temporary folder whose every parent passes `checked`'s rule. Linux's `/tmp` never does (mode 1777: anyone
    /// may write it), so on Linux these tests need TMPDIR set to a folder only you or root can write, as CI sets it.
    fn private_tempdir() -> tempfile::TempDir {
        let base = std::env::temp_dir();
        for p in base.ancestors() {
            let m = std::fs::metadata(p).unwrap();
            assert!(
                m.permissions().mode() & 0o022 == 0,
                "{} is mode {:o}: set TMPDIR to a folder only you or root can write to run these tests",
                p.display(),
                m.permissions().mode() & 0o7777
            );
        }
        tempfile::tempdir().unwrap()
    }
    use crate::sigstore::tests::{sign, Fixed};
    use std::collections::HashMap;

    struct Release(HashMap<String, Vec<u8>>);
    impl RunnerRelease for Release {
        fn get(&self, version: &str, name: &str, _: usize) -> Result<Vec<u8>> {
            self.0.get(&format!("{version}/{name}")).cloned().ok_or_else(|| refused("not published"))
        }
    }

    const V: &str = "1.2.3";

    fn program(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// A release of `ekka_bytes` for version V, signed by `identity`, in memory.
    fn release(ekka_bytes: &[u8], identity: &str) -> (Release, Trust, Fixed) {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let mut h = tar::Header::new_gnu();
        h.set_size(ekka_bytes.len() as u64);
        h.set_mode(0o755);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_path(format!("ekka-{V}-{TARGET}/bin/ekka")).unwrap();
        h.set_cksum();
        b.append(&h, ekka_bytes).unwrap();
        let archive = b.into_inner().unwrap().finish().unwrap();
        let w = sign(&archive, identity, sigstore::GITHUB_ISSUER, time::OffsetDateTime::now_utc().unix_timestamp());
        let name = format!("ekka-{V}-{TARGET}.tar.gz");
        let manifest = serde_json::json!({"version": V, "artifacts": [
            {"os": "darwin", "arch": "arm64", "target": TARGET, "filename": name, "sha256": sha256_hex(&archive)}]});
        let files = HashMap::from([
            (format!("{V}/manifest.json"), manifest.to_string().into_bytes()),
            (format!("{V}/{name}"), archive),
            (format!("{V}/{name}.sig"), w.sig_b64.into_bytes()),
            (format!("{V}/{name}.crt"), w.crt_b64.into_bytes()),
        ]);
        (Release(files), w.trust, Fixed(vec![w.entry]))
    }

    /// The smallest program this machine's format check accepts: an arm64 Mach-O on a Mac, this architecture's ELF
    /// on Linux.
    fn this_format() -> Vec<u8> {
        if cfg!(target_os = "macos") {
            let mut b = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x02, 0x00, 0x00, 0x00];
            b.resize(64, 0);
            b
        } else {
            let machine: u16 = if crate::release::ARCH == "aarch64" { 183 } else { 62 };
            let mut b = b"\x7fELF\x02\x01".to_vec();
            b.resize(16, 0);
            b.extend_from_slice(&2u16.to_le_bytes());
            b.extend_from_slice(&machine.to_le_bytes());
            b.resize(64, 0);
            b
        }
    }

    fn archive_sha(r: &Release) -> String {
        sha256_hex(&r.0[&format!("{V}/ekka-{V}-{TARGET}.tar.gz")])
    }

    fn targz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o755);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_path(path).unwrap();
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    /// The program is taken from an archive only when it is there exactly once.
    #[test]
    fn an_archive_with_the_program_twice_or_not_at_all_is_refused() {
        let m = "ekka-1.2.3-x/bin/ekka";
        assert_eq!(archive_member(&targz(&[(m, b"one"), ("other", b"x")]), m).unwrap(), b"one");
        let e = archive_member(&targz(&[(m, b"one"), (m, b"two")]), m).unwrap_err();
        assert!(e.reason.contains("more than once"), "{e}");
        assert!(archive_member(&targz(&[("other", b"x")]), m).unwrap_err().reason.contains("holds no"));
    }

    /// A server's ekka: the pinned release's own bytes, checked and never run.
    #[test]
    fn the_pinned_release_yields_its_ekka_without_running_anything() {
        let program = this_format();
        let (r, t, k) = release(&program, &format!("{SIGNER}{V}"));
        let pin = EkkaPin { version: V.into(), archive_sha256: archive_sha(&r) };
        let (version, bytes) = fetch_pinned(&pin, &r, &t, &k).unwrap();
        assert_eq!(version, V);
        assert_eq!(bytes, program);
    }

    /// Each check a server's ekka must pass, and each refused alone: another archive than the pin, a manifest that
    /// disagrees, a signer that is not EKKA's release workflow for exactly this tag, and a program of another format.
    #[test]
    fn a_pinned_release_that_fails_any_check_is_refused() {
        let program = this_format();
        let (r, t, k) = release(&program, &format!("{SIGNER}{V}"));
        let good = EkkaPin { version: V.into(), archive_sha256: archive_sha(&r) };

        let other = EkkaPin { archive_sha256: "a".repeat(64), ..good.clone() };
        let e = fetch_pinned(&other, &r, &t, &k).unwrap_err();
        assert!(e.reason.contains("not the") && e.reason.contains("this host pins"), "{e}");

        let mut lying = Release(r.0.clone());
        let name = format!("ekka-{V}-{TARGET}.tar.gz");
        let manifest = serde_json::json!({"version": V, "artifacts": [
            {"target": TARGET, "filename": name, "sha256": "b".repeat(64)}]});
        lying.0.insert(format!("{V}/manifest.json"), manifest.to_string().into_bytes());
        let e = fetch_pinned(&good, &lying, &t, &k).unwrap_err();
        assert!(e.reason.contains("not the one its manifest names"), "{e}");

        let (r2, t2, k2) =
            release(&program, "https://github.com/someone/else/.github/workflows/release.yml@refs/tags/v1.2.3");
        let pin2 = EkkaPin { version: V.into(), archive_sha256: archive_sha(&r2) };
        assert!(fetch_pinned(&pin2, &r2, &t2, &k2).is_err(), "another workflow's signature");

        let (r3, t3, k3) = release(&program, &format!("{SIGNER}1.2.4"));
        let pin3 = EkkaPin { version: V.into(), archive_sha256: archive_sha(&r3) };
        assert!(fetch_pinned(&pin3, &r3, &t3, &k3).is_err(), "EKKA's signature for another tag");

        let (r4, t4, k4) = release(b"#!/bin/sh\necho 'ekka 1.2.3'\n", &format!("{SIGNER}{V}"));
        let pin4 = EkkaPin { version: V.into(), archive_sha256: archive_sha(&r4) };
        let e = fetch_pinned(&pin4, &r4, &t4, &k4).unwrap_err();
        assert!(e.reason.contains("ekka 1.2.3's program"), "{e}");

        let bad = EkkaPin { version: "1.2".into(), ..good };
        assert!(fetch_pinned(&bad, &r, &t, &k).unwrap_err().reason.contains("not <major>.<minor>.<patch>"));
    }

    #[test]
    fn a_root_owned_program_that_is_not_ekka_is_refused() {
        let (r, t, k) = release(b"x", &format!("{SIGNER}{V}"));
        let e = verify(Path::new("/bin/ls"), &r, &t, &k).unwrap_err();
        assert!(e.reason.contains("does not report an ekka version"), "{e}");
    }

    #[test]
    fn only_the_exact_bytes_of_the_signed_release_pass_and_by_their_real_path() {
        let d = private_tempdir();
        let real = program(d.path(), "ekka-real", &format!("echo 'ekka {V}'"));
        let (r, t, k) = release(&std::fs::read(&real).unwrap(), &format!("{SIGNER}{V}"));
        let link = d.path().join("ekka");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let v = verify(&link, &r, &t, &k).unwrap();
        assert_eq!(v.path, real.canonicalize().unwrap(), "the real path, never the link");
        assert_eq!(v.version, V);

        // The same version string, other bytes: not the release's ekka.
        let other = program(d.path(), "other", &format!("echo 'ekka {V}' # other"));
        assert!(verify(&other, &r, &t, &k).unwrap_err().reason.contains("is not that release's ekka"));
    }

    #[test]
    fn a_program_below_a_folder_others_can_write_is_never_run() {
        let d = private_tempdir();
        let open = d.path().join("open");
        let inner = open.join("bin");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let marker = d.path().join("ran");
        let p = program(&inner, "ekka", &format!("touch '{}'; echo 'ekka {V}'", marker.display()));
        let (r, t, k) = release(b"x", &format!("{SIGNER}{V}"));
        let e = verify(&p, &r, &t, &k).unwrap_err();
        assert!(e.reason.contains("it was not run"), "{e}");
        assert!(!marker.exists(), "the program was run before it was checked");
    }

    #[test]
    fn a_local_build_of_ekka_keeps_every_check_before_it_runs_and_must_hash_to_the_manifest() {
        let d = private_tempdir();
        let marker = d.path().join("ran");
        let p = program(d.path(), "ekka", &format!("touch '{}'; echo 'ekka {V}'", marker.display()));
        let sha = sha256_hex(&std::fs::read(&p).unwrap());
        let e = verify_local(&p, &"0".repeat(64)).unwrap_err();
        assert!(e.reason.contains("not the local build manifest's") && e.reason.contains("it was not run"), "{e}");
        assert!(!marker.exists(), "a program that is not the manifest's is never run");
        let v = verify_local(&p, &sha).unwrap();
        assert_eq!((v.version.as_str(), v.sha256.as_str()), (V, sha.as_str()));
        // The checks made before running it stay: a folder others can write refuses even the right bytes.
        let open = d.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let q = program(&open, "ekka", &format!("echo 'ekka {V}'"));
        let e = verify_local(&q, &sha256_hex(&std::fs::read(&q).unwrap())).unwrap_err();
        assert!(e.reason.contains("it was not run"), "{e}");
    }

    #[test]
    fn a_release_signed_by_anyone_but_ekkas_workflow_for_that_tag_is_refused() {
        let d = private_tempdir();
        let p = program(d.path(), "ekka", &format!("echo 'ekka {V}'"));
        let bytes = std::fs::read(&p).unwrap();
        for identity in [
            format!("{SIGNER}9.9.9"),
            "https://github.com/example/fork/.github/workflows/x.yml@refs/tags/v1.2.3".into(),
        ] {
            let (r, t, k) = release(&bytes, &identity);
            assert!(verify(&p, &r, &t, &k).unwrap_err().reason.contains("signed by"), "{identity}");
        }
    }

    /// This server's pinned ekka against EKKA's real release, Fulcio and Rekor: the pin, the manifest and EKKA's
    /// signature for that tag agree, and the program is this architecture's. Online; on Linux, where it is used.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "online: EKKA's release and Sigstore's log"]
    fn online_the_pinned_ekka_is_ekkas_signed_release() {
        let pin = crate::release::Pins::embedded().unwrap().ekka.expect("a server pins its ekka");
        let (v, bytes) =
            fetch_pinned(&pin, &PublicRelease, &Trust::embedded().unwrap(), &sigstore::PublicRekor).unwrap();
        eprintln!("ekka {v}: {} bytes, sha256 {}", bytes.len(), sha256_hex(&bytes));
    }

    /// This Mac's own ekka against EKKA's real release, Fulcio and Rekor. Online.
    #[test]
    #[ignore = "online: EKKA's release, Sigstore's log, and an ekka installed on this Mac"]
    fn online_the_installed_ekka_is_ekkas_signed_release() {
        let p = find(None).unwrap();
        let v = verify(&p, &PublicRelease, &Trust::embedded().unwrap(), &sigstore::PublicRekor).unwrap();
        eprintln!("{} is ekka {} ({})", v.path.display(), v.version, v.sha256);
    }
}
