use super::*;
use crate::manifest::Restart;
use crate::state::tests::TempDir;
use crate::state::Publisher;

/// These tests start real processes and `reap` collects ANY finished child (`waitpid(-1)`), as init must. Tests run
/// on parallel threads of one process, so one test would collect another's children. One at a time.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn desk(services: Vec<(&str, Vec<&str>, Restart)>, dir: &std::path::Path) -> Desk {
    let list = services
        .into_iter()
        .map(|(name, command, restart)| Service {
            name: name.into(),
            command: command.into_iter().map(String::from).collect(),
            restart,
        })
        .collect();
    Desk::new(list, Publisher::new(dir))
}

fn published(dir: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&crate::state::read(dir).unwrap()).unwrap()
}

/// Wait (briefly) for every started service to finish, collecting it.
fn settle(d: &mut Desk) {
    for _ in 0..100 {
        d.reap(Instant::now());
        if d.services.iter().all(|s| s.pid.is_none()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn every_declared_service_is_pending_before_anything_starts() {
    let _serial = one_at_a_time();
    let t = TempDir::new();
    let dir = t.path().join("s");
    let _d = desk(vec![("a", vec!["/bin/true"], Restart::Never)], &dir);
    let v = published(&dir);
    assert_eq!(v["services"][0]["state"], "pending");
    assert_eq!(v["services"][0]["restarts"], 0);
}

#[test]
fn an_exit_is_recorded_with_its_code_and_the_retry_time() {
    let _serial = one_at_a_time();
    let t = TempDir::new();
    let dir = t.path().join("s");
    let mut d = desk(
        vec![("a", vec!["/bin/sh", "-c", "exit 2"], Restart::OnFailure)],
        &dir,
    );
    d.start_all(Instant::now());
    assert_eq!(published(&dir)["services"][0]["state"], "running");
    settle(&mut d);
    let s = &published(&dir)["services"][0];
    assert_eq!(s["state"], "backoff");
    assert_eq!(s["last_exit"]["code"], 2);
    assert!(s["last_exit"]["signal"].is_null());
    assert!(s["next_restart_at"].is_string(), "{s}");
    assert!(s["pid"].is_null());
}

#[test]
fn a_restart_counts_and_keeps_the_last_exit() {
    let _serial = one_at_a_time();
    let t = TempDir::new();
    let dir = t.path().join("s");
    let mut d = desk(
        vec![("a", vec!["/bin/sh", "-c", "exit 1"], Restart::Always)],
        &dir,
    );
    d.start_all(Instant::now());
    settle(&mut d);
    // Run the restart now, as if its backoff had passed.
    d.restart_due(Instant::now() + Duration::from_secs(120));
    let s = &published(&dir)["services"][0];
    assert_eq!(s["state"], "running");
    assert_eq!(s["restarts"], 1);
    assert_eq!(s["last_exit"]["code"], 1, "why it restarted stays visible");
    settle(&mut d);
}

#[test]
fn a_program_that_cannot_start_says_why_and_never_invents_a_pid() {
    let _serial = one_at_a_time();
    let t = TempDir::new();
    let dir = t.path().join("s");
    let mut d = desk(vec![("a", vec!["/no/such/program"], Restart::Never)], &dir);
    d.start_all(Instant::now());
    let s = &published(&dir)["services"][0];
    assert_eq!(s["state"], "stopped");
    assert_eq!(s["last_start_error"]["errno"], libc::ENOENT);
    assert!(s["pid"].is_null());
    assert_eq!(s["restarts"], 0);
}

#[test]
fn a_stop_ends_with_every_service_stopped() {
    let _serial = one_at_a_time();
    let t = TempDir::new();
    let dir = t.path().join("s");
    let mut d = desk(vec![("a", vec!["/bin/sleep", "30"], Restart::Always)], &dir);
    d.start_all(Instant::now());
    d.stop(Duration::from_secs(2));
    let v = published(&dir);
    let s = &v["services"][0];
    assert_eq!(s["state"], "stopped");
    assert_eq!(s["last_exit"]["signal"], libc::SIGTERM);
    assert!(
        v["sequence"].as_u64().unwrap() >= 4,
        "pending, running, stopping, stopped: {v}"
    );
}
