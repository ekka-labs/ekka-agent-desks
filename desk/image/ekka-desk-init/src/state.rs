//! The service state snapshot: a public, read-only view of what init is doing, for any program on the desk.
//!
//! Init keeps `/tmp/ekka-desk-init/state.json` current: the whole snapshot, written to a new file and renamed into
//! place on every service transition, so a reader always sees one complete revision. The folder is the desk user's
//! (mode 0700) and the file is mode 0600. The format is documented in `desk/image/ekka-desk-init/STATE.md`.
//!
//! TRUST: every service runs as the same desk user as init, so any of them can change or remove this file. It is for
//! a person or a tool to look at. It never authorizes work, never decides readiness, never triggers a restart, and
//! never certifies that a process is healthy.
//!
//! `ekka-desk-init --state` prints the snapshot and nothing else: it reads the one fixed file, refuses a link or
//! anything that is not a regular file, and refuses one larger than 16 KiB.

use serde::Serialize;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Where the snapshot lives.
pub const DIR: &str = "/tmp/ekka-desk-init";
pub const FILE: &str = "state.json";
/// The largest snapshot `--state` prints; eight services are a small fraction of it.
pub const MAX_BYTES: u64 = 16 * 1024;
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Exit {
    pub at: String,
    /// The exit code, when the process exited; `None` when a signal ended it.
    pub code: Option<i32>,
    /// The signal that ended it; `None` when it exited.
    pub signal: Option<i32>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StartError {
    pub at: String,
    pub errno: Option<i32>,
}

/// One service, as the snapshot shows it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceState {
    pub name: String,
    pub restart_policy: &'static str,
    /// pending | running | backoff | stopping | stopped
    pub state: &'static str,
    pub pid: Option<i32>,
    pub started_at: Option<String>,
    /// Successful launches after the first, in this init.
    pub restarts: u32,
    pub last_exit: Option<Exit>,
    pub last_start_error: Option<StartError>,
    pub next_restart_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Snapshot<'a> {
    pub schema_version: u32,
    pub init_id: &'a str,
    pub sequence: u64,
    pub updated_at: String,
    pub services: &'a [ServiceState],
}

/// Writes the snapshot. A failure never stops supervision: it is said on stderr at most once a minute, and the
/// latest state is written again at the next chance.
pub struct Publisher {
    dir: PathBuf,
    init_id: String,
    sequence: u64,
    pending: bool,
    last_complaint: Option<Instant>,
}

impl Publisher {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Publisher {
            dir: dir.into(),
            init_id: new_id(),
            sequence: 0,
            pending: false,
            last_complaint: None,
        }
    }

    /// Write `services` as the next revision.
    pub fn publish(&mut self, services: &[ServiceState]) {
        self.sequence += 1;
        let snap = Snapshot {
            schema_version: SCHEMA_VERSION,
            init_id: &self.init_id,
            sequence: self.sequence,
            updated_at: utc(SystemTime::now()),
            services,
        };
        match self.write(&snap) {
            Ok(()) => self.pending = false,
            Err(why) => {
                self.pending = true;
                let quiet = self
                    .last_complaint
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(60));
                if !quiet {
                    eprintln!(
                        "ekka-desk-init: service state not written ({why}); supervision continues"
                    );
                    self.last_complaint = Some(Instant::now());
                }
            }
        }
    }

    /// Whether the last write failed, so the caller writes the latest state again.
    pub fn behind(&self) -> bool {
        self.pending
    }

    fn write(&self, snap: &Snapshot<'_>) -> Result<(), String> {
        let body = serde_json::to_vec(snap).map_err(|e| format!("cannot be encoded: {e}"))?;
        self.ensure_dir()?;
        let tmp = self
            .dir
            .join(format!(".{FILE}.{}.{}", std::process::id(), self.sequence));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        let wrote = f.write_all(&body).and_then(|()| f.flush());
        drop(f);
        if let Err(e) = wrote.and_then(|()| std::fs::rename(&tmp, self.dir.join(FILE))) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("{}: {e}", self.dir.display()));
        }
        Ok(())
    }

    /// The folder is a real folder this user owns, mode 0700: made if absent, refused if it is a link or anyone
    /// else's.
    fn ensure_dir(&self) -> Result<(), String> {
        match std::fs::symlink_metadata(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.dir)
                .map_err(|e| format!("{}: {e}", self.dir.display())),
            Err(e) => Err(format!("{}: {e}", self.dir.display())),
            Ok(m) => {
                // SAFETY: getuid has no failure mode.
                let me = unsafe { libc::getuid() };
                if !m.file_type().is_dir() {
                    Err(format!("{} is not a folder", self.dir.display()))
                } else if m.uid() != me {
                    Err(format!("{} belongs to another user", self.dir.display()))
                } else {
                    if m.permissions().mode() & 0o777 != 0o700 {
                        std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| format!("{}: {e}", self.dir.display()))?;
                    }
                    Ok(())
                }
            }
        }
    }
}

/// `ekka-desk-init --state`: the snapshot's bytes, or why it cannot be read. Never follows a link, never waits on a
/// pipe, never reads more than MAX_BYTES.
pub fn read(dir: &Path) -> Result<Vec<u8>, String> {
    let path = dir.join(FILE);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "no service state yet".to_string(),
            _ => format!("{}: {e}", path.display()),
        })?;
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if m.len() > MAX_BYTES {
        return Err(format!(
            "{} is larger than {MAX_BYTES} bytes",
            path.display()
        ));
    }
    let mut body = Vec::new();
    f.take(MAX_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if body.len() as u64 > MAX_BYTES {
        return Err(format!(
            "{} is larger than {MAX_BYTES} bytes",
            path.display()
        ));
    }
    Ok(body)
}

/// A fresh id for this init: the kernel's random UUID, or the time and pid when it cannot be read.
fn new_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| {
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            format!("{}-{}", t.as_nanos(), std::process::id())
        })
}

/// A wall-clock time as UTC RFC 3339, to the second: `2026-11-30T14:03:12Z`.
pub fn utc(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
#[path = "state_tests.rs"]
pub(crate) mod tests;
