//! The services' logs have a fixed upper size on a Linux server. systemd appends to them and never shortens them, and
//! before 0.2.14 nothing else did either: a gateway wrote a line for each of its own status questions, hundreds of
//! megabytes a day, until the disk was full.
//!
//! The gateway no longer writes those lines (`gateway_agent`). `logrotate`, which every Ubuntu server has, starts a new
//! file at `FULL` and keeps `KEPT` old ones. A log that is far over the limit already is cut once, here: logrotate
//! copies a file before it empties it, and a full disk has no room for that copy.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::{failed, refused, Result};
use crate::fsx::Owner;
use crate::platform::os::Layout;

const MIB: u64 = 1024 * 1024;
/// A log of this size is rotated, on the next daily run of logrotate.
const FULL: u64 = 100 * MIB;
const KEPT: u32 = 5;
/// What stays of a log that install cuts: its newest part, as the newest old file.
const TAIL: u64 = 20 * MIB;
pub const RULE: &str = "ekka-desk-host";
const LOGS: [&str; 3] = ["gateway.log", "enclave.log", "backend.log"];

/// The newest old file of a log. It is not compressed, because install reads it (`desks::told`).
pub fn older(log: &Path) -> PathBuf {
    let mut p = log.as_os_str().to_owned();
    p.push(".1");
    p.into()
}

/// logrotate's rule. `copytruncate`, because systemd holds the file open for the service.
fn rule(logs: &Path) -> String {
    let files: Vec<String> = LOGS.iter().map(|n| logs.join(n).display().to_string()).collect();
    format!(
        "# Written by ekka-desk-host; it is replaced on every install. Do not edit.\n{} {{\n    size {}M\n    rotate \
         {KEPT}\n    copytruncate\n    compress\n    delaycompress\n    missingok\n    notifempty\n    nodateext\n}}\n",
        files.join(" "),
        FULL / MIB
    )
}

/// Writes the rule. Its path and sha256 go into install's record, so purge removes it, and what changed.
pub fn limit(l: &Layout, owner: Owner) -> Result<((PathBuf, String), Option<String>)> {
    let bytes = rule(&l.logs());
    let dir = l.top.join("etc/logrotate.d");
    let dfd = crate::fsx::open_trusted_dir(&dir, &l.top, owner.uid, Some(0o755))?;
    let changed = crate::fsx::write_at(&dfd, RULE, bytes.as_bytes(), 0o644, owner)? == crate::fsx::Wrote::Changed;
    let path = dir.join(RULE);
    let said = changed.then(|| format!("wrote {}: each log has at most {} MB", path.display(), FULL / MIB));
    Ok(((path, crate::util::sha256_hex(bytes.as_bytes())), said))
}

/// Cuts each log over the limit to its newest part, while its service writes on. A line written in the same moment can
/// be lost, as with `copytruncate`.
pub fn cut(logs: &Path) -> Result<Vec<String>> {
    let mut done = vec![];
    for name in LOGS {
        let p = logs.join(name);
        let bad = |e: std::io::Error| failed(format!("cutting {}: {e}", p.display()));
        let nofollow = rustix::fs::OFlags::NOFOLLOW.bits() as i32;
        let mut f = match std::fs::OpenOptions::new().read(true).write(true).custom_flags(nofollow).open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(bad(e)),
        };
        let meta = f.metadata().map_err(bad)?;
        if !meta.is_file() {
            return Err(refused(format!("{} is not a file", p.display())));
        }
        if meta.len() <= FULL {
            continue;
        }
        f.seek(SeekFrom::Start(meta.len() - TAIL)).map_err(bad)?;
        let mut tail = Vec::new();
        (&f).take(TAIL).read_to_end(&mut tail).map_err(bad)?;
        // From the first whole line on.
        let from = tail.iter().position(|b| *b == b'\n').map_or(0, |i| i + 1);
        let new = logs.join(format!(".{name}.cut"));
        let _ = std::fs::remove_file(&new);
        let mut o = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new).map_err(bad)?;
        o.write_all(&tail[from..]).and_then(|()| o.sync_all()).map_err(bad)?;
        std::fs::rename(&new, older(&p)).map_err(bad)?;
        f.set_len(0).map_err(bad)?;
        done.push(format!(
            "cut {} from {} MB, its newest {} MB are in {name}.1",
            p.display(),
            meta.len() / MIB,
            TAIL / MIB
        ));
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_over_the_limit_keeps_its_newest_whole_lines_and_its_writer_goes_on() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("gateway.log");
        // The service's own handle, opened to append as systemd opens it.
        let mut service = std::fs::OpenOptions::new().append(true).create(true).open(&p).unwrap();
        let line = format!("{}\n", "x".repeat(1023));
        for _ in 0..(FULL / 1024 / 1024 + 1) {
            service.write_all(line.repeat(1024).as_bytes()).unwrap();
        }
        service.write_all(b"the newest line\n").unwrap();
        std::fs::write(d.path().join("enclave.log"), "small\n").unwrap();
        assert_eq!(cut(d.path()).unwrap().len(), 1);
        let old = std::fs::read_to_string(older(&p)).unwrap();
        assert!(old.len() as u64 <= TAIL && old.len() as u64 > TAIL - 2048);
        assert!(old.starts_with(&line) && old.ends_with("the newest line\n"));
        service.write_all(b"after\n").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "after\n");
        assert_eq!(std::fs::read_to_string(d.path().join("enclave.log")).unwrap(), "small\n");
        assert!(cut(d.path()).unwrap().is_empty());
        // A link is never followed.
        std::os::unix::fs::symlink(&p, d.path().join("backend.log")).unwrap();
        assert!(cut(d.path()).is_err());
    }

    #[test]
    fn the_rule_names_every_log_of_the_services() {
        let r = rule(Path::new("/var/log/ekka-desk-host"));
        for n in LOGS {
            assert!(r.contains(&format!("/var/log/ekka-desk-host/{n} ")), "{r}");
        }
        assert!(r.contains("\n    size 100M\n    rotate 5\n    copytruncate\n"), "{r}");
    }
}
