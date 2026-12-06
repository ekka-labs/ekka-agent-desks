//! The programs this host runs, downloaded and verified before anything is installed.
//!
//! Each archive must equal the sha256 embedded in this binary (deploy/pins.json) AND the publisher's own checksum
//! entry for it; NVIDIA hashes the archive, not the program. The program is then taken out of the archive (its one
//! regular member, nothing else accepted, except the license files EKKA's backend adapter carries beside its
//! program, which are checked and dropped) and hashed separately against its own pin, and it must be this
//! platform's executable. A swapped byte anywhere is refused before activation. The checked program is staged in
//! the developer's cache; root copies it again and hashes the copy it made before it is installed (`apply`).

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{failed, refused, Result};
use crate::kit;
use crate::util::{is_sha256_hex, sha256_hex};

const MAX_ARCHIVE: usize = 256 * 1024 * 1024;
const MAX_BINARY: u64 = 256 * 1024 * 1024;
const MAX_CHECKSUMS: usize = 64 * 1024;
/// The most a license file beside the adapter's program may hold. v0.1.9's largest, THIRD-PARTY-NOTICES.md, is
/// 294727 bytes.
const MAX_NOTICE: u64 = 1024 * 1024;

/// The license files EKKA's backend adapter's release archive carries beside its program, each a regular file at
/// the archive's top. They are read, checked and dropped: never extracted, staged or installed.
pub const ADAPTER_NOTICES: [&str; 3] = ["LICENSE", "NOTICE", "THIRD-PARTY-NOTICES.md"];

/// What a pinned release archive may hold besides its program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArchiveHolds {
    /// The program and nothing else: NVIDIA's gateway, and any archive not named otherwise.
    #[default]
    ProgramOnly,
    /// The program and, beside it, at most one of each of `ADAPTER_NOTICES`: EKKA's backend adapter only.
    ProgramAndNotices,
}

/// One pinned program: where its archive is, what it must hash to, and the program inside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pinned {
    /// The name it is installed under, and the archive member that holds it.
    pub binary: String,
    pub archive_url: String,
    pub checksums_url: String,
    pub release_asset: String,
    pub archive_sha256: String,
    pub binary_sha256: String,
    /// What its archive may hold besides the program; set from which pin this is, never from the archive. Not part
    /// of the release record.
    #[serde(skip)]
    pub archive_holds: ArchiveHolds,
}

/// EKKA's `ekka` release a Linux server installs (`linux.<arch>.ekka`): its version, and the sha256 of this
/// machine's archive. Install takes `ekka` from that archive only, after its checks (`crate::ekka::fetch_pinned`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkkaPin {
    pub version: String,
    pub archive_sha256: String,
}

/// Every pin the Mac host uses, read from the embedded pins.
#[derive(Debug, Clone)]
pub struct Pins {
    pub gateway: Pinned,
    /// The `ekka` release a Linux server installs; `None` on a Mac, which checks the `ekka` its developer installed.
    pub ekka: Option<EkkaPin>,
    /// `None` while the adapter's Darwin release is not pinned: the host then installs no adapter and says so.
    pub adapter: Option<Pinned>,
    /// The pinned adapter's release version (`0.2.0`), when one is pinned.
    pub adapter_version: Option<String>,
    /// The first adapter release that reads the desk-pass sign-in (`ADAPTER_SIGNIN_MIN_VERSION`).
    pub adapter_signin_from: Option<String>,
    /// The adapter is a developer's local build (`local_build`, dev only), not a release.
    pub adapter_local: bool,
    pub supervisor: ImagePin,
    pub sandbox: ImagePin,
    pub meter_image: String,
    /// A published desk image for linux/arm64, by digest and content id; `None` until one is published.
    pub desk_image: Option<DeskImagePin>,
    pub openshell_version: String,
}

/// A published desk image: pulled by `image` (repository@digest of the kit release's multi-platform index), and
/// recorded by its content id (`image_id`, the sha256 of the linux/arm64 image's config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeskImagePin {
    pub image: String,
    pub image_id: String,
}

impl DeskImagePin {
    /// The digest of the pinned index, from `image`.
    pub fn index_digest(&self) -> &str {
        self.image.rsplit_once('@').map_or("", |(_, d)| d)
    }

    /// What Docker says about the image it pulled by `image` (its `/images/{name}/json` answer) is the pinned one:
    /// a linux/arm64 image whose Id is the index digest (Docker's containerd image store names an image pulled by
    /// an index that way) or the pinned config digest (the classic store names it by its config), and which Docker
    /// holds under exactly `image` among its RepoDigests. Anything else is refused. Returns that Id: the desk image
    /// record must name the id Docker here resolves, because the runner sends exactly it to the gateway.
    pub fn check_pulled(&self, inspect: &Value) -> Result<String> {
        let id = inspect["Id"].as_str().unwrap_or("");
        if id.is_empty() || (id != self.index_digest() && id != self.image_id) {
            return Err(refused(format!(
                "{} is not the pinned desk image: Docker names it {}, not {} or {}",
                self.image,
                if id.is_empty() { "nothing" } else { id },
                self.index_digest(),
                self.image_id
            )));
        }
        let held = inspect["RepoDigests"].as_array().is_some_and(|a| a.iter().any(|d| d.as_str() == Some(&self.image)));
        if !held {
            return Err(refused(format!("Docker does not hold {} by its pinned digest", self.image)));
        }
        let platform = (inspect["Os"].as_str().unwrap_or(""), inspect["Architecture"].as_str().unwrap_or(""));
        let want = crate::runtime::docker::PLATFORM;
        if format!("{}/{}", platform.0, platform.1) != want {
            return Err(refused(format!("{} is {}/{}, not {want}", self.image, platform.0, platform.1)));
        }
        Ok(id.to_string())
    }
}

/// An image pinned by digest, and the program inside it with its own sha256 for linux/arm64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePin {
    pub image: String,
    pub binary_in_image: String,
    pub binary_sha256: String,
}

fn text(v: &Value, what: &str) -> Result<String> {
    v.as_str().map(str::to_string).ok_or_else(|| failed(format!("deploy/pins.json: {what} is missing")))
}

/// An image pinned by digest, named as `<repository>@<digest>` (a tag beside the digest is dropped: the digest is
/// what is pulled, run and compared).
fn image_ref(s: &str, what: &str) -> Result<String> {
    let (repo, digest) = crate::runtime::docker::split_ref(s)
        .map_err(|_| failed(format!("deploy/pins.json: {what} is not pinned by digest")))?;
    Ok(format!("{repo}@{digest}"))
}

fn sha(v: &Value, what: &str) -> Result<String> {
    let s = text(v, what)?;
    if !is_sha256_hex(&s) {
        return Err(failed(format!("deploy/pins.json: {what} is not 64 lowercase hex")));
    }
    Ok(s)
}

/// This machine's architecture, as pins.json and Docker name it.
#[cfg(target_arch = "aarch64")]
pub const ARCH: &str = "aarch64";
#[cfg(target_arch = "x86_64")]
pub const ARCH: &str = "x86_64";

/// This platform's section of pins.json and its name for messages.
fn platform_section(p: &Value) -> (&Value, String) {
    if cfg!(target_os = "macos") {
        (&p["macos"], "macos".into())
    } else {
        (&p["linux"][ARCH], format!("linux.{ARCH}"))
    }
}

impl Pins {
    pub fn embedded() -> Result<Self> {
        Self::parse(kit::PINS_JSON)
    }

    pub fn parse(json: &str) -> Result<Self> {
        let p: Value = serde_json::from_str(json).map_err(|e| failed(format!("deploy/pins.json: {e}")))?;
        let os = &p["openshell"];
        let version = text(&os["version"], "openshell.version")?;
        let release = text(&os["release"], "openshell.release")?;
        // This platform's own section: `macos` on a Mac, `linux.<arch>` on a Linux server.
        let (plat, section) = platform_section(&p);
        let at = |what: &str| format!("{section}.{what}");
        let g = &plat["gateway"];
        let asset = text(&g["release_asset"], &at("gateway.release_asset"))?;
        let gateway = Pinned {
            binary: text(&g["binary"], &at("gateway.binary"))?,
            archive_url: format!("{release}/{asset}"),
            checksums_url: format!("{release}/{}", text(&g["release_checksums"], &at("gateway.release_checksums"))?),
            release_asset: asset,
            archive_sha256: sha(&g["archive_sha256"], &at("gateway.archive_sha256"))?,
            binary_sha256: sha(&g["binary_sha256"], &at("gateway.binary_sha256"))?,
            archive_holds: ArchiveHolds::ProgramOnly,
        };
        let a = &plat["ekka_backend"];
        // TODO(adapter release): the Darwin adapter is not published yet; its pins are null until it is.
        let adapter = match (a["version"].as_str(), a["archive_sha256"].as_str(), a["binary_sha256"].as_str()) {
            (Some(v), Some(_), Some(_)) => {
                if version_parts(v).is_none() {
                    return Err(failed(format!(
                        "deploy/pins.json: {} is not <major>.<minor>.<patch>",
                        at("ekka_backend.version")
                    )));
                }
                let release = text(&a["release"], &at("ekka_backend.release"))?;
                let asset = text(&a["release_asset"], &at("ekka_backend.release_asset"))?;
                Some(Pinned {
                    binary: text(&a["binary"], &at("ekka_backend.binary"))?,
                    archive_url: format!("{release}/v{v}/{asset}"),
                    checksums_url: format!(
                        "{release}/v{v}/{}",
                        text(&a["release_checksums"], &at("ekka_backend.release_checksums"))?
                    ),
                    release_asset: asset,
                    archive_sha256: sha(&a["archive_sha256"], &at("ekka_backend.archive_sha256"))?,
                    binary_sha256: sha(&a["binary_sha256"], &at("ekka_backend.binary_sha256"))?,
                    // Its release packs its license files beside the program.
                    archive_holds: ArchiveHolds::ProgramAndNotices,
                })
            }
            (None, None, None) => None,
            _ => return Err(failed(format!("deploy/pins.json: {} is half pinned", at("ekka_backend")))),
        };
        let e = &plat["ekka"];
        let ekka = match (e["version"].as_str(), e["archive_sha256"].as_str()) {
            (Some(v), Some(_)) => {
                // A release candidate host may pin a release candidate ekka (X.Y.Z-rc.N), signed like a release.
                if !is_ekka_release_version(v) {
                    return Err(failed(format!(
                        "deploy/pins.json: {} is not <major>.<minor>.<patch> or <major>.<minor>.<patch>-rc.<n>",
                        at("ekka.version")
                    )));
                }
                Some(EkkaPin {
                    version: v.to_string(),
                    archive_sha256: sha(&e["archive_sha256"], &at("ekka.archive_sha256"))?,
                })
            }
            (None, None) => None,
            _ => return Err(failed(format!("deploy/pins.json: {} is half pinned", at("ekka")))),
        };
        let img = |name: &str| -> Result<ImagePin> {
            let c = &os[name];
            Ok(ImagePin {
                image: image_ref(&text(&c["image"], &format!("openshell.{name}.image"))?, name)?,
                binary_in_image: text(&c["binary_in_image"], &format!("openshell.{name}.binary_in_image"))?,
                binary_sha256: sha(&c["platforms"][ARCH]["binary_sha256"], &format!("openshell.{name} {ARCH}"))?,
            })
        };
        Ok(Pins {
            gateway,
            ekka,
            adapter_version: adapter.as_ref().and(a["version"].as_str()).map(str::to_string),
            adapter_signin_from: ADAPTER_SIGNIN_MIN_VERSION.map(str::to_string),
            adapter_local: false,
            adapter,
            supervisor: img("supervisor")?,
            sandbox: img("sandbox")?,
            // Only a Mac runs the memory meter (Docker Desktop's VM); a Linux server's Enclave reads /proc itself.
            meter_image: match p["macos"]["meter"]["image"].as_str() {
                Some(m) if cfg!(target_os = "macos") => image_ref(m, "the meter image")?,
                _ if cfg!(target_os = "macos") => return Err(failed("deploy/pins.json: macos.meter.image is missing")),
                _ => String::new(),
            },
            desk_image: match (plat["desk_image"]["image"].as_str(), plat["desk_image"]["image_id"].as_str()) {
                (Some(image), Some(id)) if crate::util::is_digest(id) => {
                    let pin =
                        DeskImagePin { image: image_ref(image, &at("desk_image.image"))?, image_id: id.to_string() };
                    // The index and this platform's config are different objects: one digest cannot be both.
                    if pin.index_digest() == pin.image_id {
                        return Err(failed(format!(
                            "deploy/pins.json: {} is the index digest, not the {} image's config digest",
                            at("desk_image.image_id"),
                            crate::runtime::docker::PLATFORM
                        )));
                    }
                    Some(pin)
                }
                (None, None) => None,
                _ => {
                    return Err(failed(format!(
                        "deploy/pins.json: {} is half pinned or not a content id",
                        at("desk_image")
                    )))
                }
            },
            openshell_version: version,
        })
    }

    /// The release name: this tool's version and a digest of every program it installs, so the same pins always
    /// make the same release and a changed pin makes a new one.
    pub fn release_id(&self) -> String {
        let mut basis = format!("gateway {}\n", self.gateway.binary_sha256);
        if let Some(a) = &self.adapter {
            basis.push_str(&format!("adapter {}\n", a.binary_sha256));
        }
        format!("{}-{}", env!("CARGO_PKG_VERSION"), &sha256_hex(basis.as_bytes())[..12])
    }
}

/// The first backend adapter release that reads `backend_gateway.signin` (the desk-pass sign-in, contracts
/// `backend/adapter-config.v1` from 0.89.0): 0.1.9, where ekka-backend's `config.rs` first has
/// `SignInMode::DeskPass` (0.1.8 has no `signin`). An older adapter refuses a configuration that has it, so the
/// host writes `signin` only for a pinned adapter at or after this version.
pub const ADAPTER_SIGNIN_MIN_VERSION: Option<&str> = Some("0.1.9");

/// An `ekka` release version: `major.minor.patch`, or a release candidate `major.minor.patch-rc.N`, numbers only.
/// Nothing else (no other pre-release or build suffix): a candidate is published signed like a release, at its own
/// version, and never as the latest (EKKA's release-candidate rule).
pub fn is_ekka_release_version(v: &str) -> bool {
    let (base, rc) = match v.split_once("-rc.") {
        Some((base, n)) => (base, Some(n)),
        None => (v, None),
    };
    let numeric = |p: &str| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit());
    version_parts(base).is_some() && rc.is_none_or(numeric)
}

/// `major.minor.patch`, numbers only (a pre-release or build suffix is not a release this compares).
fn version_parts(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.').map(|p| {
        (!p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u64>().ok())
            .flatten()
    });
    let parts = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(parts)
}

/// Whether an adapter pinned at `pinned` reads the desk-pass sign-in, given the first release that does; why not
/// when it does not.
pub fn signin_support(pinned: Option<&str>, min: Option<&str>) -> std::result::Result<(), String> {
    let Some(pinned) = pinned else {
        return Err(format!(
            "waiting: no backend adapter is pinned for a {} in this release",
            crate::platform::os::MACHINE
        ));
    };
    let Some(min) = min else {
        return Err(format!(
            "waiting: the pinned backend adapter {pinned} does not read the desk-pass sign-in, and no adapter release \
             that does is published yet"
        ));
    };
    match (version_parts(pinned), version_parts(min)) {
        (Some(have), Some(want)) if have >= want => Ok(()),
        (Some(_), Some(_)) => Err(format!(
            "waiting: the pinned backend adapter {pinned} predates {min}, the first that reads the desk-pass sign-in"
        )),
        _ => Err(format!("the adapter version {pinned:?} or {min:?} is not <major>.<minor>.<patch>")),
    }
}

/// Whether this release's pinned adapter reads the desk-pass sign-in (`signin_support` for these pins). A
/// developer's local adapter build (dev only) is taken to read it: it is built from the source that does, and one
/// that does not refuses its configuration and does not start, which `status` shows.
pub fn adapter_signin(pins: &Pins) -> std::result::Result<(), String> {
    if pins.adapter_local {
        return Ok(());
    }
    signin_support(pins.adapter_version.as_deref(), pins.adapter_signin_from.as_deref())
}

impl Pins {
    /// These pins with a developer's local build in place of the parts it names (dev only, `local_build`).
    pub fn with_local(&self, local: Option<&crate::local_build::LocalBuild>) -> Pins {
        let mut p = self.clone();
        if let Some(pin) = local.and_then(|l| l.adapter_pin()) {
            p.adapter = Some(pin);
            p.adapter_version = None;
            p.adapter_local = true;
        }
        p
    }
}

/// The one entry for `asset` in a `sha256sum`-style checksum file. Every line must be `<64 hex>  <name>` (or
/// `<64 hex> *<name>`); a malformed line, or no entry or two for the asset, is refused.
pub fn checksum_entry(text: &str, asset: &str) -> Result<String> {
    let mut found = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) = line
            .split_once("  ")
            .or_else(|| line.split_once(" *"))
            .ok_or_else(|| refused("the publisher's checksum file has a line that is not `<sha256>  <name>`"))?;
        if !is_sha256_hex(hash) {
            return Err(refused("the publisher's checksum file has an entry that is not 64 lowercase hex"));
        }
        if name == asset {
            found.push(hash.to_string());
        }
    }
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(refused(format!("the publisher's checksum file has no entry for {asset}"))),
        _ => Err(refused(format!("the publisher's checksum file has more than one entry for {asset}"))),
    }
}

/// The archive is exactly what both the embedded pin and the publisher's entry say.
pub fn verify_archive(pin: &Pinned, archive: &[u8], checksums: &str) -> Result<()> {
    let upstream = checksum_entry(checksums, &pin.release_asset)?;
    if upstream != pin.archive_sha256 {
        return Err(refused(format!(
            "{}: the publisher's checksum ({upstream}) is not the pinned one ({}); nothing was installed",
            pin.release_asset, pin.archive_sha256
        )));
    }
    let got = sha256_hex(archive);
    if got != pin.archive_sha256 {
        return Err(refused(format!(
            "{}: the download hashes to {got}, not the pinned {}; nothing was installed",
            pin.release_asset, pin.archive_sha256
        )));
    }
    Ok(())
}

/// The one program in a `.tar.gz`: a regular file named `member` at its top, at most 256 MiB, held once. For
/// `ArchiveHolds::ProgramOnly` that is the archive's one entry. For `ArchiveHolds::ProgramAndNotices` the archive
/// may also hold each of `ADAPTER_NOTICES` once, as a regular file stored under exactly that name (nothing before
/// it, no folder) and at most 1 MiB; each is read to its end and dropped. Links, folders, devices, any other file,
/// a name held twice and unsafe names are refused. Only the program is returned.
pub fn extract_member(archive: &[u8], member: &str, holds: ArchiveHolds) -> Result<Vec<u8>> {
    let notices: &[&str] = match holds {
        ArchiveHolds::ProgramOnly => &[],
        ArchiveHolds::ProgramAndNotices => &ADAPTER_NOTICES,
    };
    let gz = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(gz);
    let mut out = None;
    let mut seen: Vec<&str> = Vec::new();
    for entry in tar.entries().map_err(|e| refused(format!("the archive is not a tar.gz: {e}")))? {
        let mut entry = entry.map_err(|e| refused(format!("the archive is damaged: {e}")))?;
        // A license file is matched on the name exactly as stored: `./LICENSE` or `docs/LICENSE` is not one.
        let notice = notices.iter().copied().find(|n| entry.path_bytes().as_ref() == n.as_bytes());
        if let Some(notice) = notice {
            if !entry.header().entry_type().is_file() {
                return Err(refused(format!("the archive's {notice:?} is not a regular file")));
            }
            if seen.contains(&notice) {
                return Err(refused(format!("the archive holds {notice:?} twice")));
            }
            seen.push(notice);
            let size = std::io::copy(&mut (&mut entry).take(MAX_NOTICE + 1), &mut std::io::sink())
                .map_err(|e| refused(format!("the archive is damaged: {e}")))?;
            if size > MAX_NOTICE {
                return Err(refused(format!("the archive's {notice:?} is larger than 1 MiB")));
            }
            continue;
        }
        let path = entry.path().map_err(|_| refused("the archive holds a name that is not text"))?.into_owned();
        let name = path.to_string_lossy().trim_start_matches("./").to_string();
        if name != member || !entry.header().entry_type().is_file() {
            let held = path.to_string_lossy();
            return Err(refused(if notices.is_empty() {
                format!("the archive holds {held:?}; only the program {member:?} is accepted")
            } else {
                format!(
                    "the archive holds {held:?}; only the program {member:?} and its license files ({}) are accepted",
                    notices.join(", ")
                )
            }));
        }
        if out.is_some() {
            return Err(refused(format!("the archive holds {member:?} twice")));
        }
        let mut bytes = Vec::new();
        (&mut entry)
            .take(MAX_BINARY + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| refused(format!("the archive is damaged: {e}")))?;
        if bytes.len() as u64 > MAX_BINARY {
            return Err(refused(format!("{member} is larger than 256 MiB")));
        }
        out = Some(bytes);
    }
    out.ok_or_else(|| refused(format!("the archive does not hold {member:?}")))
}

/// A 64-bit arm64 Mach-O program (thin, not universal): what launchd can start on Apple Silicon.
pub fn check_macho_arm64(bytes: &[u8]) -> Result<()> {
    const MH_MAGIC_64: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
    const CPU_TYPE_ARM64: [u8; 4] = [0x0c, 0x00, 0x00, 0x01];
    const MH_EXECUTE: [u8; 4] = [0x02, 0x00, 0x00, 0x00];
    if bytes.len() < 16 || bytes[0..4] != MH_MAGIC_64 || bytes[4..8] != CPU_TYPE_ARM64 || bytes[12..16] != MH_EXECUTE {
        return Err(refused("the program is not an arm64 Mach-O executable"));
    }
    Ok(())
}

/// A 64-bit little-endian ELF executable for this machine's architecture: what systemd can start here.
pub fn check_elf(bytes: &[u8]) -> Result<()> {
    // e_machine: 62 is x86-64, 183 is AArch64. e_type 2 is an executable, 3 a position-independent one.
    let machine: u16 = if ARCH == "aarch64" { 183 } else { 62 };
    let ok = bytes.len() >= 20
        && bytes[0..4] == *b"\x7fELF"
        && bytes[4] == 2
        && bytes[5] == 1
        && matches!(u16::from_le_bytes([bytes[16], bytes[17]]), 2 | 3)
        && u16::from_le_bytes([bytes[18], bytes[19]]) == machine;
    if !ok {
        return Err(refused(format!("the program is not a 64-bit {ARCH} ELF executable")));
    }
    Ok(())
}

/// This platform's program format: an arm64 Mach-O on a Mac, this architecture's ELF on Linux.
pub fn check_program_format(bytes: &[u8]) -> Result<()> {
    if cfg!(target_os = "macos") {
        check_macho_arm64(bytes)
    } else {
        check_elf(bytes)
    }
}

/// The program equals its own pin and is this platform's executable format.
pub fn verify_binary(pin: &Pinned, bytes: &[u8]) -> Result<()> {
    let got = sha256_hex(bytes);
    if got != pin.binary_sha256 {
        return Err(refused(format!(
            "{}: the program hashes to {got}, not the pinned {}; nothing was installed",
            pin.binary, pin.binary_sha256
        )));
    }
    check_program_format(bytes)
}

/// The staging folder `staging`, made if missing, and set to 0700.
fn staging_dir(staging: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(staging)
        .map_err(|e| failed(format!("making {}: {e}", staging.display())))?;
    std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| failed(format!("setting the mode of {}: {e}", staging.display())))
}

/// Writes checked `bytes` as `name` in the staging folder `staging` (0700): a new file, 0600, synced, then renamed
/// into place, so nothing ever reads half of it. Root reads and hashes it again before it installs it (`apply`).
pub fn stage_bytes(name: &str, bytes: &[u8], staging: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;
    staging_dir(staging)?;
    let path = staging.join(name);
    let tmp = staging.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| failed(format!("staging {name}: {e}")))?;
    std::io::Write::write_all(&mut f, bytes).map_err(|e| failed(format!("staging {name}: {e}")))?;
    f.sync_all().map_err(|e| failed(format!("staging {name}: {e}")))?;
    std::fs::rename(&tmp, &path).map_err(|e| failed(format!("staging {name}: {e}")))?;
    Ok(path)
}

/// Whether `path` is a regular file of `uid`'s, not a link: the only staged file root reads on a Mac
/// (`apply::open_staged`).
fn own_regular_file(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && m.uid() == uid)
}

/// Downloads, verifies and stages one program in the developer's cache folder `staging` (0700), as the
/// developer. A program already staged that still verifies is used again without a download: as it is while it
/// is this user's own file, or else staged afresh from those same checked bytes.
pub fn stage(pin: &Pinned, staging: &Path) -> Result<PathBuf> {
    staging_dir(staging)?;
    let path = staging.join(&pin.binary);
    if let Ok(have) = std::fs::read(&path) {
        if verify_binary(pin, &have).is_ok() {
            if own_regular_file(&path, rustix::process::geteuid().as_raw()) {
                return Ok(path);
            }
            return stage_bytes(&pin.binary, &have, staging);
        }
    }
    let checksums = crate::net::get(&pin.checksums_url, MAX_CHECKSUMS)?;
    let checksums = String::from_utf8(checksums).map_err(|_| refused("the publisher's checksum file is not text"))?;
    let archive = crate::net::get(&pin.archive_url, MAX_ARCHIVE)?;
    let program = checked_program(pin, &archive, &checksums)?;
    stage_bytes(&pin.binary, &program, staging)
}

/// The program in a downloaded archive: the archive matches its pin and the publisher's entry, holds no more than
/// its pin allows (`extract_member`), and the program matches its own pin and this platform's format.
pub fn checked_program(pin: &Pinned, archive: &[u8], checksums: &str) -> Result<Vec<u8>> {
    verify_archive(pin, archive, checksums)?;
    let program = extract_member(archive, &pin.binary, pin.archive_holds)?;
    verify_binary(pin, &program)?;
    Ok(program)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn pin_for(program: &[u8], archive: &[u8]) -> Pinned {
        Pinned {
            binary: "openshell-gateway".into(),
            archive_url: "https://example.com/a.tar.gz".into(),
            checksums_url: "https://example.com/sums.txt".into(),
            release_asset: "openshell-gateway-aarch64-apple-darwin.tar.gz".into(),
            archive_sha256: sha256_hex(archive),
            binary_sha256: sha256_hex(program),
            archive_holds: ArchiveHolds::ProgramOnly,
        }
    }

    fn macho() -> Vec<u8> {
        let mut b = vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0];
        b.extend_from_slice(b"the rest of a program");
        b
    }

    /// The first bytes of an executable in this platform's format: arm64 Mach-O on a Mac, this architecture's ELF on
    /// Linux.
    pub(crate) fn native_header() -> Vec<u8> {
        if cfg!(target_os = "macos") {
            vec![0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0]
        } else {
            let machine: u16 = if ARCH == "aarch64" { 183 } else { 62 };
            let mut b = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0];
            b.extend_from_slice(&machine.to_le_bytes());
            b
        }
    }

    /// This platform's section of a parsed pins.json, to change in a test.
    fn sec(p: &mut Value) -> &mut Value {
        if cfg!(target_os = "macos") {
            &mut p["macos"]
        } else {
            &mut p["linux"][ARCH]
        }
    }

    /// The adapter's release asset on this platform.
    fn adapter_asset() -> String {
        if cfg!(target_os = "macos") {
            "ekka-backend-aarch64-apple-darwin.tar.gz".into()
        } else {
            format!("ekka-backend-{ARCH}-unknown-linux-musl.tar.gz")
        }
    }

    /// Docker's architecture name for this machine, and one that is not it.
    fn docker_arch() -> (&'static str, &'static str) {
        if ARCH == "aarch64" {
            ("arm64", "amd64")
        } else {
            ("amd64", "arm64")
        }
    }

    /// A program in this platform's format, for the archive tests.
    fn native_program() -> Vec<u8> {
        let mut b = native_header();
        b.extend_from_slice(b"the rest of a program");
        b
    }

    /// A staged program is used again only while it is this user's own regular file, which is all root reads on a
    /// Mac (`apply::open_staged`). A link to a checked copy, or a copy another account left, is staged afresh from
    /// the same checked bytes, with no download.
    #[test]
    fn a_staged_program_is_used_again_only_as_this_users_own_file() {
        let t = tempfile::tempdir().unwrap();
        let staging = t.path().join("stage");
        let mut program = native_header();
        program.extend_from_slice(b" a staged program");
        let mut pin = pin_for(&program, b"an archive");
        // Nothing here may download: an address nothing answers on, should anything try.
        pin.archive_url = "https://127.0.0.1:9/a.tar.gz".into();
        pin.checksums_url = "https://127.0.0.1:9/sums.txt".into();
        staging_dir(&staging).unwrap();
        let elsewhere = t.path().join("elsewhere");
        std::fs::write(&elsewhere, &program).unwrap();
        std::os::unix::fs::symlink(&elsewhere, staging.join(&pin.binary)).unwrap();
        let path = stage(&pin, &staging).unwrap();
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file(), "a copy of its own, not the link");
        assert_eq!(std::fs::read(&path).unwrap(), program);
        let me = rustix::process::geteuid().as_raw();
        assert!(own_regular_file(&path, me));
        assert!(!own_regular_file(&path, me + 1), "another account's copy is not used again");
        assert!(!own_regular_file(&elsewhere.with_extension("missing"), me));
        let first = std::fs::metadata(&path).unwrap();
        assert_eq!(stage(&pin, &staging).unwrap(), path);
        let again = std::fs::metadata(&path).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!((first.dev(), first.ino()), (again.dev(), again.ino()), "its own copy is used again, not rewritten");
    }

    #[test]
    fn an_elf_is_this_linux_machines_program_only_for_its_own_architecture() {
        let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 62, 0];
        assert!(check_elf(&elf).is_ok() == (ARCH == "x86_64"));
        elf[18] = 183;
        assert!(check_elf(&elf).is_ok() == (ARCH == "aarch64"));
        elf[16] = 1; // a relocatable object, not a program
        assert!(check_elf(&elf).is_err());
        assert!(check_elf(b"\x7fELF").is_err());
        assert!(check_elf(&macho()).is_err(), "a Mac program is never a Linux one");
    }

    /// One archive entry for the tests: its name exactly as stored, its bytes and its kind.
    type Member<'a> = (&'a str, &'a [u8], tar::EntryType);

    /// A header in GNU tar's format or POSIX ustar's (`ustar`), owned by uid and gid 0, with `name` stored byte for
    /// byte (`./`, `..` and a leading `/` kept, as a hostile archive would hold them) and, in ustar, `prefix` in its
    /// prefix field, which a reader joins as `<prefix>/<name>`.
    fn header(ustar: bool, prefix: &str, name: &str, kind: tar::EntryType, size: usize) -> tar::Header {
        let mut h = if ustar { tar::Header::new_ustar() } else { tar::Header::new_gnu() };
        h.set_entry_type(kind);
        h.set_size(size as u64);
        h.set_mode(0o755);
        h.set_uid(0);
        h.set_gid(0);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        if !prefix.is_empty() {
            h.as_ustar_mut().expect("a prefix is ustar's").prefix[..prefix.len()].copy_from_slice(prefix.as_bytes());
        }
        h.set_cksum();
        h
    }

    /// A `.tar.gz` of `entries` with headers in ustar's format (`ustar`) or GNU tar's.
    fn targz_in(ustar: bool, entries: &[Member]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (name, data, kind) in entries {
            b.append(&header(ustar, "", name, *kind, data.len()), *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    fn targz(entries: &[Member]) -> Vec<u8> {
        targz_in(false, entries)
    }

    fn sums(pin: &Pinned) -> String {
        format!(
            "{}  openshell-gateway-x86_64-unknown-linux-gnu.tar.gz\n{}  {}\n",
            "1".repeat(64),
            pin.archive_sha256,
            pin.release_asset
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_embedded_pins_name_nvidias_linux_gateway_and_this_architectures_desk_image() {
        let p = Pins::embedded().unwrap();
        assert_eq!(p.gateway.release_asset, format!("openshell-gateway-{ARCH}-unknown-linux-gnu.tar.gz"));
        assert!(p.gateway.archive_url.starts_with("https://github.com/NVIDIA/OpenShell/releases/download/v0.1.9/"));
        let (archive, config) = if ARCH == "x86_64" {
            (
                "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3",
                "sha256:dbcff46b6d06a99315dbd1ff29ebb953e2b9ceac4094e09eded4452551677075",
            )
        } else {
            (
                "a41701c2dc7ac1aba13b0d48678dcb95090055aa42a2103b2ae712fb79338b1a",
                "sha256:c6964529d18e27f96213607d267446702790f99578803a6ca00fab109e566636",
            )
        };
        assert_eq!(p.gateway.archive_sha256, archive);
        // EKKA's backend adapter for this server: ekka-backend's signed v0.1.10 release archive for this architecture.
        let a = p.adapter.as_ref().expect("the Linux adapter is pinned");
        assert_eq!(p.adapter_version.as_deref(), Some("0.1.10"));
        let (adapter_archive, adapter_binary) = if ARCH == "x86_64" {
            (
                "89db3d44c91fe59bbe57edf21833eb7d431f4717c100ae698dab9d4135e739e0",
                "e521724f81f07ace53fddd205d917fc2b9e38adc4cea58ac42e3e3a20e9afb53",
            )
        } else {
            (
                "c8aa3b5c529954a6c43a1d39038a852f9bd8ab536103050fde4b7db85a5b3f27",
                "678d080e4b3ba58dc4161b940cceb83b88eb2688e8049053aa57f3cdd3300041",
            )
        };
        assert_eq!(a.archive_sha256, adapter_archive);
        assert_eq!(a.binary_sha256, adapter_binary);
        assert_eq!(
            a.archive_url,
            format!("https://github.com/ekka-labs/ekka-backend/releases/download/v0.1.10/{}", adapter_asset())
        );
        let desk = p.desk_image.as_ref().unwrap();
        assert_eq!(
            desk.image,
            "ghcr.io/ekka-labs/ekka-desk@sha256:81ab2ca93a0ef7eae9ab51a3fc9207813d3d35af595c29521c020577c2b6ba1b",
            "the same signed index as the Mac's"
        );
        assert_eq!(desk.image_id, config, "this architecture's config");
        assert_eq!(p.meter_image, "", "a server has no meter");
        // EKKA's ekka for this server: the archive get.ekka.ai publishes for v0.6.34 and this architecture.
        let ekka = p.ekka.as_ref().unwrap();
        assert_eq!(ekka.version, "0.6.34");
        let want = if ARCH == "x86_64" {
            "2f8cf78b433cbab69ff4b53af84d2249caf8dd5b4dedb6e8a109839e435b593e"
        } else {
            "a32146b54af5661eead3520be2708f6bec3a4317d09348c1ddadaba7c2385360"
        };
        assert_eq!(ekka.archive_sha256, want);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_embedded_pins_name_nvidias_darwin_gateway_in_full() {
        let p = Pins::embedded().unwrap();
        assert_eq!(p.gateway.release_asset, "openshell-gateway-aarch64-apple-darwin.tar.gz");
        assert!(p.gateway.archive_url.starts_with("https://github.com/NVIDIA/OpenShell/releases/download/v0.1.9/"));
        assert_eq!(p.gateway.archive_sha256, "b348a57b97dc755d6a668631d328dd03fa88dc1b3565f16a094c9c59a420c51a");
        assert!(p.adapter.is_none(), "the Darwin adapter is not published yet; pin it when it is");
        assert_eq!(p.adapter_version, None);
        assert!(p.ekka.is_none(), "a Mac checks the ekka its developer installed; only a server pins one");
        // The kit's v0.1.0 desk image: its index, and the linux/arm64 image's config.
        let desk = p.desk_image.as_ref().unwrap();
        assert_eq!(
            desk.image,
            "ghcr.io/ekka-labs/ekka-desk@sha256:81ab2ca93a0ef7eae9ab51a3fc9207813d3d35af595c29521c020577c2b6ba1b"
        );
        assert_eq!(desk.image_id, "sha256:c6964529d18e27f96213607d267446702790f99578803a6ca00fab109e566636");
        assert_eq!(
            p.meter_image,
            "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
        );
        assert!(p.release_id().starts_with(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn a_verified_archive_yields_its_program() {
        let program = native_program();
        let archive = targz(&[("openshell-gateway", &program, tar::EntryType::Regular)]);
        let pin = pin_for(&program, &archive);
        verify_archive(&pin, &archive, &sums(&pin)).unwrap();
        let out = extract_member(&archive, "openshell-gateway", ArchiveHolds::ProgramOnly).unwrap();
        verify_binary(&pin, &out).unwrap();
    }

    #[test]
    fn a_swapped_byte_in_the_archive_is_refused() {
        let program = native_program();
        let archive = targz(&[("openshell-gateway", &program, tar::EntryType::Regular)]);
        let pin = pin_for(&program, &archive);
        let mut swapped = archive.clone();
        let i = swapped.len() / 2;
        swapped[i] ^= 0x01;
        let e = verify_archive(&pin, &swapped, &sums(&pin)).unwrap_err();
        assert!(e.reason.contains("the download hashes to"), "{e}");
    }

    #[test]
    fn a_swapped_byte_in_the_program_is_refused() {
        let program = native_program();
        let archive = targz(&[("openshell-gateway", &program, tar::EntryType::Regular)]);
        let pin = pin_for(&program, &archive);
        let mut swapped = program.clone();
        *swapped.last_mut().unwrap() ^= 0x01;
        let e = verify_binary(&pin, &swapped).unwrap_err();
        assert!(e.reason.contains("the program hashes to"), "{e}");
    }

    #[test]
    fn the_publishers_entry_must_agree_with_the_pin() {
        let program = native_program();
        let archive = targz(&[("openshell-gateway", &program, tar::EntryType::Regular)]);
        let pin = pin_for(&program, &archive);
        let other = format!("{}  {}\n", "2".repeat(64), pin.release_asset);
        assert!(verify_archive(&pin, &archive, &other).unwrap_err().reason.contains("not the pinned one"));
        let none = format!("{}  something-else.tar.gz\n", pin.archive_sha256);
        assert!(verify_archive(&pin, &archive, &none).unwrap_err().reason.contains("no entry"));
        let twice = format!("{0}  {1}\n{0}  {1}\n", pin.archive_sha256, pin.release_asset);
        assert!(verify_archive(&pin, &archive, &twice).unwrap_err().reason.contains("more than one"));
        assert!(checksum_entry("not a checksum line\n", "x").is_err());
        assert!(checksum_entry(&format!("{}  x\n", "A".repeat(64)), "x").is_err());
    }

    #[test]
    fn an_archive_holding_anything_but_the_program_is_refused() {
        let p = native_program();
        for bad in [
            targz(&[("openshell-gateway", &p, tar::EntryType::Regular), ("extra", b"x", tar::EntryType::Regular)]),
            targz(&[("openshell-gateway", b"", tar::EntryType::Symlink)]),
            targz(&[("other-name", &p, tar::EntryType::Regular)]),
            targz(&[]),
        ] {
            assert!(extract_member(&bad, "openshell-gateway", ArchiveHolds::ProgramOnly).is_err());
        }
        assert!(extract_member(b"not gzip", "openshell-gateway", ArchiveHolds::ProgramOnly).is_err());
    }

    const ADAPTER: &str = "ekka-backend";
    const GATEWAY: &str = "openshell-gateway";
    const REGULAR: tar::EntryType = tar::EntryType::Regular;

    /// The adapter's release archive as its release packs it: the program, then its three license files.
    fn four_files(program: &[u8]) -> [Member<'_>; 4] {
        [
            (ADAPTER, program, REGULAR),
            ("LICENSE", b"Apache License, Version 2.0", REGULAR),
            ("NOTICE", b"EKKA backend adapter", REGULAR),
            ("THIRD-PARTY-NOTICES.md", b"# Third-party notices", REGULAR),
        ]
    }

    /// `archive` read as an adapter pin's archive is.
    fn adapter_extract(archive: &[u8]) -> Result<Vec<u8>> {
        extract_member(archive, ADAPTER, ArchiveHolds::ProgramAndNotices)
    }

    /// A PAX extended header's one record, setting the next entry's path to `path`.
    fn pax_path(path: &str) -> Vec<u8> {
        let body = format!(" path={path}\n");
        let mut len = body.len() + 1;
        while format!("{len}{body}").len() != len {
            len += 1;
        }
        format!("{len}{body}").into_bytes()
    }

    #[test]
    fn the_adapters_archive_with_its_license_files_yields_only_its_program() {
        let p = native_program();
        let files = four_files(&p);
        let mut reversed = files;
        reversed.reverse();
        for ustar in [false, true] {
            assert_eq!(adapter_extract(&targz_in(ustar, &files)).unwrap(), p);
            assert_eq!(adapter_extract(&targz_in(ustar, &reversed)).unwrap(), p, "the license files first");
            assert_eq!(adapter_extract(&targz_in(ustar, &files[..1])).unwrap(), p, "no license file");
            assert_eq!(adapter_extract(&targz_in(ustar, &files[..2])).unwrap(), p, "one license file");
        }
        let at_limit = vec![b'x'; 1024 * 1024];
        let archive = targz(&[files[0], ("THIRD-PARTY-NOTICES.md", &at_limit, REGULAR)]);
        assert_eq!(adapter_extract(&archive).unwrap(), p, "a license file of exactly 1 MiB");
    }

    /// The adapter's archive packed by this machine's own tar with the flags its release uses (bsdtar on a Mac, GNU
    /// tar on Linux), from files written here with the release's modes: its program comes out, and only an adapter
    /// pin's archive may hold the license files.
    #[test]
    fn an_adapter_archive_packed_as_its_release_packs_it_yields_its_program() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let pack = t.path().join("pack");
        std::fs::create_dir(&pack).unwrap();
        let p = native_program();
        let files = four_files(&p);
        for (name, data, _) in files {
            std::fs::write(pack.join(name), data).unwrap();
            let mode = if name == ADAPTER { 0o755 } else { 0o644 };
            std::fs::set_permissions(pack.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let version = std::process::Command::new("tar").arg("--version").output().unwrap();
        let version = String::from_utf8_lossy(&version.stdout).to_string();
        let mut tar = std::process::Command::new("tar");
        if cfg!(target_os = "macos") {
            assert!(version.contains("bsdtar"), "a Mac's release is packed by bsdtar, not {version}");
            tar.env("COPYFILE_DISABLE", "1").args([
                "--no-mac-metadata",
                "--no-xattrs",
                "--uid",
                "0",
                "--gid",
                "0",
                "--uname",
                "root",
                "--gname",
                "wheel",
            ]);
        } else {
            assert!(version.contains("GNU tar"), "a Linux release is packed by GNU tar, not {version}");
            tar.args(["--format=ustar", "--owner=root:0", "--group=root:0"]);
        }
        let archive = t.path().join("ekka-backend.tar.gz");
        let done = tar.arg("-czf").arg(&archive).arg("-C").arg(&pack).args(files.map(|f| f.0)).status().unwrap();
        assert!(done.success(), "tar: {done}");
        let archive = std::fs::read(&archive).unwrap();
        assert_eq!(adapter_extract(&archive).unwrap(), p);
        let e = extract_member(&archive, ADAPTER, ArchiveHolds::ProgramOnly).unwrap_err();
        assert!(e.reason.contains("only the program"), "{e}");
    }

    /// Only the adapter's pin lets its archive hold license files: the same archive, matching every hash, gives the
    /// adapter's pin its program, and is refused for the gateway's pin.
    #[test]
    fn only_the_adapters_pin_accepts_license_files_beside_its_program() {
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        sec(&mut p)["ekka_backend"]["version"] = "0.1.9".into();
        sec(&mut p)["ekka_backend"]["archive_sha256"] = "a".repeat(64).into();
        sec(&mut p)["ekka_backend"]["binary_sha256"] = "b".repeat(64).into();
        let pins = Pins::parse(&p.to_string()).unwrap();
        let program = native_program();
        let check = |mut pin: Pinned| {
            let mut files = four_files(&program);
            files[0].0 = &pin.binary;
            let archive = targz(&files);
            pin.archive_sha256 = sha256_hex(&archive);
            pin.binary_sha256 = sha256_hex(&program);
            checked_program(&pin, &archive, &format!("{}  {}\n", pin.archive_sha256, pin.release_asset))
        };
        let adapter = pins.adapter.clone().unwrap();
        assert_eq!(adapter.binary, ADAPTER);
        assert_eq!(check(adapter.clone()).unwrap(), program);
        let e = check(pins.gateway.clone()).unwrap_err();
        assert!(e.reason.contains(r#"holds "LICENSE"; only the program "openshell-gateway" is accepted"#), "{e}");
        assert_eq!(adapter.archive_holds, ArchiveHolds::ProgramAndNotices);
        assert_eq!(pins.gateway.archive_holds, ArchiveHolds::ProgramOnly);
        assert_eq!(Pins::embedded().unwrap().gateway.archive_holds, ArchiveHolds::ProgramOnly);
    }

    #[test]
    fn license_files_are_refused_beside_any_other_program() {
        let p = native_program();
        for notice in ADAPTER_NOTICES {
            let beside = (notice, b"text".as_slice(), REGULAR);
            for archive in [targz(&[(GATEWAY, &p, REGULAR), beside]), targz(&[beside, (GATEWAY, &p, REGULAR)])] {
                let e = extract_member(&archive, GATEWAY, ArchiveHolds::ProgramOnly).unwrap_err();
                assert!(
                    e.reason.contains(&format!("holds {notice:?}; only the program {GATEWAY:?} is accepted")),
                    "{e}"
                );
            }
        }
        let e = extract_member(&targz(&four_files(&p)), ADAPTER, ArchiveHolds::ProgramOnly).unwrap_err();
        assert!(e.reason.contains(r#"holds "LICENSE""#), "the adapter's own archive, read by the one-member rule: {e}");
    }

    #[test]
    fn an_unknown_file_beside_the_adapter_is_refused() {
        let p = native_program();
        for extra in ["README.md", "license", "LICENSE.txt", "LICENSE ", "NOTICES", "THIRD-PARTY-NOTICES", "ekka"] {
            let mut files = four_files(&p).to_vec();
            files.push((extra, b"text", REGULAR));
            for archive in [targz(&files), targz(&[files[0], (extra, b"text", REGULAR)])] {
                let e = adapter_extract(&archive).unwrap_err();
                assert!(e.reason.contains(&format!("holds {extra:?}; only the program")), "{extra}: {e}");
            }
        }
    }

    #[test]
    fn a_license_file_that_is_not_a_regular_file_is_refused() {
        use tar::EntryType::{Block, Char, Continuous, Directory, Fifo, Link, Symlink};
        let p = native_program();
        for notice in ADAPTER_NOTICES {
            for kind in [Symlink, Link, Directory, Char, Block, Fifo, Continuous] {
                let e = adapter_extract(&targz(&[(ADAPTER, &p, REGULAR), (notice, b"", kind)])).unwrap_err();
                assert!(e.reason.contains(&format!("{notice:?} is not a regular file")), "{notice} as {kind:?}: {e}");
            }
            // A folder as tar names one, with its slash.
            let folder = format!("{notice}/");
            let e = adapter_extract(&targz(&[(ADAPTER, &p, REGULAR), (&folder, b"", Directory)])).unwrap_err();
            assert!(e.reason.contains(&format!("holds {folder:?}")), "{e}");
        }
    }

    #[test]
    fn a_member_held_twice_is_refused() {
        let p = native_program();
        let mut other = p.clone();
        other.extend_from_slice(b" and another");
        let files = four_files(&p);
        let [program, license, notice, third] = files;
        for archive in
            [targz(&[program, license, notice, third, (ADAPTER, &other, REGULAR)]), targz(&[program, program])]
        {
            let e = adapter_extract(&archive).unwrap_err();
            assert!(e.reason.contains(r#""ekka-backend" twice"#), "{e}");
        }
        for twice in [license, notice, third] {
            let e = adapter_extract(&targz(&[program, license, notice, third, twice])).unwrap_err();
            assert!(e.reason.contains(&format!("{:?} twice", twice.0)), "{e}");
            let e = adapter_extract(&targz(&[twice, program, twice])).unwrap_err();
            assert!(e.reason.contains(&format!("{:?} twice", twice.0)), "{e}");
        }
        let e = extract_member(&targz(&[(GATEWAY, p.as_slice(), REGULAR); 2]), GATEWAY, ArchiveHolds::ProgramOnly)
            .unwrap_err();
        assert!(e.reason.contains("twice"), "{e}");
    }

    #[test]
    fn a_license_file_not_stored_at_the_top_under_its_exact_name_is_refused() {
        let p = native_program();
        for ustar in [false, true] {
            for name in
                ["./LICENSE", ".//NOTICE", "dir/LICENSE", "../LICENSE", "../../THIRD-PARTY-NOTICES.md", "/LICENSE"]
            {
                let archive = targz_in(ustar, &[(ADAPTER, &p, REGULAR), (name, b"text", REGULAR)]);
                let e = adapter_extract(&archive).unwrap_err();
                assert!(e.reason.contains(&format!("holds {name:?}; only the program")), "{name}: {e}");
            }
        }
    }

    /// A license file inside a folder, however the archive puts it there: a path with the folder in it (with or
    /// without the folder's own entry), ustar's prefix field, or a PAX path record over a plain name.
    #[test]
    fn a_license_file_inside_a_folder_is_refused() {
        let p = native_program();
        let program = (ADAPTER, p.as_slice(), REGULAR);
        let in_folder = ("notices/NOTICE", b"text".as_slice(), REGULAR);
        let with_entry = targz(&[program, ("notices/", b"", tar::EntryType::Directory), in_folder]);
        assert!(adapter_extract(&with_entry).unwrap_err().reason.contains(r#"holds "notices/""#));
        for ustar in [false, true] {
            let e = adapter_extract(&targz_in(ustar, &[program, in_folder])).unwrap_err();
            assert!(e.reason.contains(r#"holds "notices/NOTICE""#), "{e}");
        }
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        b.append(&header(true, "", ADAPTER, REGULAR, p.len()), p.as_slice()).unwrap();
        b.append(&header(true, "notices", "NOTICE", REGULAR, 4), b"text".as_slice()).unwrap();
        let prefixed = b.into_inner().unwrap().finish().unwrap();
        let e = adapter_extract(&prefixed).unwrap_err();
        assert!(e.reason.contains(r#"holds "notices/NOTICE""#), "ustar's prefix field: {e}");
        let pax = pax_path("notices/LICENSE");
        let archive =
            targz_in(true, &[program, ("PaxHeader", &pax, tar::EntryType::XHeader), ("LICENSE", b"text", REGULAR)]);
        let e = adapter_extract(&archive).unwrap_err();
        assert!(e.reason.contains(r#"holds "notices/LICENSE""#), "a PAX path record: {e}");
    }

    #[test]
    fn an_adapter_archive_without_its_program_is_refused() {
        let p = native_program();
        let files = four_files(&p);
        for archive in [targz(&files[1..]), targz(&files[1..2]), targz(&[])] {
            let e = adapter_extract(&archive).unwrap_err();
            assert!(e.reason.contains(r#"does not hold "ekka-backend""#), "{e}");
        }
        let e =
            adapter_extract(&targz(&[("bin/ekka-backend", &p, REGULAR), files[1], files[2], files[3]])).unwrap_err();
        assert!(e.reason.contains(r#"holds "bin/ekka-backend""#), "{e}");
    }

    #[test]
    fn a_license_file_over_1_mib_is_refused() {
        let p = native_program();
        let over = vec![b'x'; 1024 * 1024 + 1];
        for notice in ADAPTER_NOTICES {
            let e = adapter_extract(&targz(&[(ADAPTER, &p, REGULAR), (notice, &over, REGULAR)])).unwrap_err();
            assert!(e.reason.contains(&format!("{notice:?} is larger than 1 MiB")), "{e}");
        }
    }

    #[test]
    fn only_a_thin_arm64_executable_is_accepted() {
        check_macho_arm64(&macho()).unwrap();
        let mut x86 = macho();
        x86[4] = 0x07;
        assert!(check_macho_arm64(&x86).is_err());
        assert!(check_macho_arm64(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(check_macho_arm64(b"\x7fELF").is_err());
    }

    #[test]
    fn a_half_pinned_adapter_is_refused() {
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        // Half pinned: a version without its hashes, whatever the embedded pins hold for this platform.
        sec(&mut p)["ekka_backend"]["archive_sha256"] = Value::Null;
        sec(&mut p)["ekka_backend"]["binary_sha256"] = Value::Null;
        sec(&mut p)["ekka_backend"]["version"] = "0.2.0".into();
        assert!(Pins::parse(&p.to_string()).is_err());
        sec(&mut p)["ekka_backend"]["archive_sha256"] = "a".repeat(64).into();
        sec(&mut p)["ekka_backend"]["binary_sha256"] = "b".repeat(64).into();
        let pins = Pins::parse(&p.to_string()).unwrap();
        let a = pins.adapter.clone().unwrap();
        assert_eq!(pins.adapter_version.as_deref(), Some("0.2.0"));
        assert_eq!(
            a.archive_url,
            format!("https://github.com/ekka-labs/ekka-backend/releases/download/v0.2.0/{}", adapter_asset())
        );
        assert_ne!(pins.release_id(), Pins::embedded().unwrap().release_id(), "a new pin makes a new release");
    }

    /// The server's ekka pin is whole or absent, and a release version. (A release's name already carries its
    /// `ekka`'s sha256: `apply`.)
    #[test]
    fn a_half_pinned_or_malformed_ekka_is_refused() {
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        sec(&mut p)["ekka"] = serde_json::json!({"version": "1.2.3"});
        assert!(Pins::parse(&p.to_string()).unwrap_err().reason.contains("half pinned"));
        sec(&mut p)["ekka"] = serde_json::json!({"version": "1.2", "archive_sha256": "a".repeat(64)});
        assert!(Pins::parse(&p.to_string()).unwrap_err().reason.contains("ekka.version"));
        sec(&mut p)["ekka"] = serde_json::json!({"version": "1.2.3", "archive_sha256": "A".repeat(64)});
        assert!(Pins::parse(&p.to_string()).is_err(), "not 64 lowercase hex");
        sec(&mut p)["ekka"] = serde_json::json!({"version": "1.2.3", "archive_sha256": "a".repeat(64)});
        let pins = Pins::parse(&p.to_string()).unwrap();
        assert_eq!(pins.ekka, Some(EkkaPin { version: "1.2.3".into(), archive_sha256: "a".repeat(64) }));
    }

    /// A release candidate host may pin a release candidate ekka: X.Y.Z-rc.N exactly, and nothing looser.
    #[test]
    fn a_release_candidate_ekka_may_be_pinned_and_a_malformed_one_is_refused() {
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        sec(&mut p)["ekka"] = serde_json::json!({"version": "0.6.33-rc.1", "archive_sha256": "a".repeat(64)});
        let pins = Pins::parse(&p.to_string()).unwrap();
        assert_eq!(pins.ekka.unwrap().version, "0.6.33-rc.1");
        for bad in
            ["0.6.33-rc1", "0.6.33-rc.", "0.6.33-rc.1-x", "0.6.33-beta.1", "0.6.33-rc.x", "0.6-rc.1", "v0.6.33-rc.1"]
        {
            sec(&mut p)["ekka"] = serde_json::json!({"version": bad, "archive_sha256": "a".repeat(64)});
            assert!(Pins::parse(&p.to_string()).unwrap_err().reason.contains("ekka.version"), "{bad} was accepted");
        }
    }

    #[test]
    fn an_ekka_release_version_is_x_y_z_or_x_y_z_rc_n_and_nothing_else() {
        for good in ["0.6.33", "1.0.0", "0.6.33-rc.1", "1.2.3-rc.12"] {
            assert!(is_ekka_release_version(good), "{good}");
        }
        for bad in
            ["", "1.2", "1.2.3.4", "1.2.3-rc", "1.2.3-rc.", "1.2.3-rc.1.2", "1.2.3-rc.1-rc.2", "1.2.3-RC.1", "1.2.3+b"]
        {
            assert!(!is_ekka_release_version(bad), "{bad}");
        }
    }

    const INDEX: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    const CONFIG: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    fn desk_pin() -> DeskImagePin {
        DeskImagePin { image: format!("ghcr.io/ekka-labs/ekka-desk@{INDEX}"), image_id: CONFIG.into() }
    }

    /// Docker's answer for the pulled desk image, as Docker Desktop gives it.
    fn inspect(id: &str, repo_digests: &[&str], os: &str, arch: &str) -> Value {
        serde_json::json!({"Id": id, "RepoDigests": repo_digests, "Os": os, "Architecture": arch})
    }

    #[test]
    fn a_pinned_desk_image_is_parsed_and_its_index_and_config_are_never_one_digest() {
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        sec(&mut p)["desk_image"]["image"] = format!("ghcr.io/ekka-labs/ekka-desk:v1.2.3@{INDEX}").into();
        sec(&mut p)["desk_image"]["image_id"] = Value::Null;
        assert!(Pins::parse(&p.to_string()).is_err(), "half pinned");
        sec(&mut p)["desk_image"]["image"] = Value::Null;
        assert!(Pins::parse(&p.to_string()).unwrap().desk_image.is_none(), "nothing pinned: desks wait");
        sec(&mut p)["desk_image"]["image"] = format!("ghcr.io/ekka-labs/ekka-desk:v1.2.3@{INDEX}").into();
        sec(&mut p)["desk_image"]["image_id"] = CONFIG.into();
        let pin = Pins::parse(&p.to_string()).unwrap().desk_image.unwrap();
        assert_eq!(pin, desk_pin(), "the tag beside the digest is dropped");
        assert_eq!(pin.index_digest(), INDEX);
        sec(&mut p)["desk_image"]["image_id"] = INDEX.into();
        assert!(Pins::parse(&p.to_string()).is_err(), "the index digest is not the config's");
        sec(&mut p)["desk_image"]["image_id"] = "ekka-desk:local".into();
        assert!(Pins::parse(&p.to_string()).is_err(), "a name is not a content id");
    }

    #[test]
    fn the_pulled_desk_image_is_accepted_by_either_store_and_only_as_the_pinned_one() {
        let pin = desk_pin();
        let held = [pin.image.as_str()];
        let (arch, other_arch) = docker_arch();
        // Docker's containerd store names an image pulled by an index by the index; the classic store by its config.
        assert_eq!(pin.check_pulled(&inspect(INDEX, &held, "linux", arch)).unwrap(), INDEX);
        assert_eq!(pin.check_pulled(&inspect(CONFIG, &held, "linux", arch)).unwrap(), CONFIG);
        // Any other id: a swapped image, or one built on this Mac.
        let other = format!("sha256:{}", "3".repeat(64));
        assert!(pin.check_pulled(&inspect(&other, &held, "linux", arch)).is_err());
        assert!(pin.check_pulled(&inspect("", &held, "linux", arch)).is_err());
        assert!(pin
            .check_pulled(&serde_json::json!({"RepoDigests": held, "Os": "linux", "Architecture": arch}))
            .is_err());
        // Not held under the pinned repository and index digest.
        let elsewhere = format!("ghcr.io/example/desk@{INDEX}");
        assert!(pin.check_pulled(&inspect(INDEX, &[elsewhere.as_str()], "linux", arch)).is_err());
        assert!(pin.check_pulled(&inspect(INDEX, &[], "linux", arch)).is_err());
        assert!(pin.check_pulled(&serde_json::json!({"Id": INDEX, "Os": "linux", "Architecture": arch})).is_err());
        // Another platform.
        assert!(pin.check_pulled(&inspect(CONFIG, &held, "linux", other_arch)).is_err());
        assert!(pin.check_pulled(&inspect(CONFIG, &held, "", "")).is_err());
    }

    #[test]
    fn signin_is_written_only_for_an_adapter_release_that_reads_it() {
        // This release: a Linux server's pinned adapter reads it; a Mac pins no adapter yet.
        let embedded = adapter_signin(&Pins::embedded().unwrap());
        #[cfg(target_os = "linux")]
        assert_eq!(embedded, Ok(()));
        #[cfg(target_os = "macos")]
        assert!(embedded.unwrap_err().starts_with("waiting: no backend adapter is pinned for a Mac"));
        assert_eq!(ADAPTER_SIGNIN_MIN_VERSION, Some("0.1.9"), "the first adapter release with SignInMode::DeskPass");
        let e = signin_support(Some("0.2.0"), None).unwrap_err();
        assert!(e.contains("0.2.0") && e.contains("no adapter release that does is published yet"), "{e}");
        assert!(signin_support(Some("0.2.0"), Some("0.3.0")).unwrap_err().contains("predates 0.3.0"));
        assert!(signin_support(Some("0.10.0"), Some("0.3.0")).is_ok(), "compared as numbers, not text");
        assert!(signin_support(Some("0.3.0"), Some("0.3.0")).is_ok());
        assert!(signin_support(Some("1.0.0"), Some("0.3.0")).is_ok());
        assert!(signin_support(Some("0.3.0-rc.1"), Some("0.3.0")).is_err(), "a pre-release is not a release");
        assert!(signin_support(None, Some("0.3.0")).is_err());
        let mut p: Value = serde_json::from_str(kit::PINS_JSON).unwrap();
        sec(&mut p)["ekka_backend"]["version"] = "v0.2".into();
        sec(&mut p)["ekka_backend"]["archive_sha256"] = "a".repeat(64).into();
        sec(&mut p)["ekka_backend"]["binary_sha256"] = "b".repeat(64).into();
        assert!(Pins::parse(&p.to_string()).is_err(), "a pinned adapter's version must be comparable");
    }

    /// NVIDIA's real v0.1.9 Darwin gateway, downloaded over https (GitHub redirects the asset) into a temporary
    /// folder: the archive matches the pin and NVIDIA's checksum entry, and the program its own pin. Online.
    #[test]
    #[ignore = "online: downloads NVIDIA's release"]
    fn online_nvidias_darwin_gateway_stages_and_verifies() {
        let pins = Pins::embedded().unwrap();
        let t = tempfile::tempdir().unwrap();
        let staged = stage(&pins.gateway, &t.path().join("staging")).unwrap();
        verify_binary(&pins.gateway, &std::fs::read(&staged).unwrap()).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&staged).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600, "staged, never executable in the developer's cache");
    }
}
