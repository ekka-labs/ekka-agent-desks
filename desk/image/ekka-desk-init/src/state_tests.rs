use super::*;
use std::time::Duration;

/// A fresh, empty folder for one test, removed when dropped. No test dependency needed.
pub(crate) struct TempDir(std::path::PathBuf);
impl TempDir {
    pub(crate) fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "ekka-desk-init-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn service(name: &str, state: &'static str) -> ServiceState {
    ServiceState {
        name: name.into(),
        restart_policy: "always",
        state,
        pid: None,
        started_at: None,
        restarts: 0,
        last_exit: None,
        last_start_error: None,
        next_restart_at: None,
    }
}

#[test]
fn times_are_utc_rfc3339_to_the_second() {
    assert_eq!(utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    // 2026-11-30T14:03:12Z
    assert_eq!(
        utc(UNIX_EPOCH + Duration::from_secs(1_796_047_392)),
        "2026-11-30T14:03:12Z"
    );
    // A leap day.
    assert_eq!(
        utc(UNIX_EPOCH + Duration::from_secs(1_709_164_800)),
        "2024-02-29T00:00:00Z"
    );
}

#[test]
fn a_published_snapshot_is_one_complete_v1_document() {
    let d = TempDir::new();
    let dir = d.path().join("ekka-desk-init");
    let mut p = Publisher::new(&dir);
    p.publish(&[service("recorder", "pending")]);
    p.publish(&[service("recorder", "running")]);
    assert!(!p.behind());
    let v: serde_json::Value = serde_json::from_slice(&read(&dir).unwrap()).unwrap();
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["sequence"], 2, "each publish is the next revision");
    assert!(v["init_id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(v["services"][0]["name"], "recorder");
    assert_eq!(v["services"][0]["state"], "running");
    let mut keys: Vec<_> = v["services"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "last_exit",
            "last_start_error",
            "name",
            "next_restart_at",
            "pid",
            "restart_policy",
            "restarts",
            "started_at",
            "state"
        ]
    );
    let m = std::fs::metadata(&dir).unwrap();
    assert_eq!(
        m.permissions().mode() & 0o777,
        0o700,
        "the folder is the desk user's alone"
    );
    let f = std::fs::metadata(dir.join(FILE)).unwrap();
    assert_eq!(f.permissions().mode() & 0o777, 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        leftovers.len(),
        1,
        "no temporary file is left behind: {leftovers:?}"
    );
}

#[test]
fn an_empty_service_list_is_published_as_an_empty_list() {
    let d = TempDir::new();
    let mut p = Publisher::new(d.path().join("s"));
    p.publish(&[]);
    let v: serde_json::Value = serde_json::from_slice(&read(&d.path().join("s")).unwrap()).unwrap();
    assert_eq!(v["services"], serde_json::json!([]));
}

#[test]
fn a_link_in_place_of_the_folder_is_refused_and_supervision_goes_on() {
    let d = TempDir::new();
    let elsewhere = d.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let dir = d.path().join("ekka-desk-init");
    std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
    let mut p = Publisher::new(&dir);
    p.publish(&[service("recorder", "running")]);
    assert!(p.behind(), "refused, so it is tried again");
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "nothing written through the link"
    );
}

#[test]
fn reading_refuses_a_link_a_pipe_and_an_oversized_file() {
    let d = TempDir::new();
    assert_eq!(read(d.path()).unwrap_err(), "no service state yet");

    let target = d.path().join("target");
    std::fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(&target, d.path().join(FILE)).unwrap();
    assert!(read(d.path()).is_err(), "a link is never followed");
    std::fs::remove_file(d.path().join(FILE)).unwrap();

    let fifo = std::ffi::CString::new(d.path().join(FILE).to_str().unwrap()).unwrap();
    // SAFETY: a plain mkfifo on a path in a temporary folder.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let e = read(d.path()).unwrap_err();
    assert!(
        e.contains("not a regular file"),
        "a pipe is refused without waiting: {e}"
    );
    std::fs::remove_file(d.path().join(FILE)).unwrap();

    std::fs::write(d.path().join(FILE), vec![b' '; (MAX_BYTES + 1) as usize]).unwrap();
    assert!(read(d.path()).unwrap_err().contains("larger than"));
}
