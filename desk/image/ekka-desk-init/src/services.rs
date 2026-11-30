//! Running the services: start, collect, restart with backoff, and stop within the desk's stop window.

use crate::manifest::{Restart, Service};
use crate::state::{self, Exit, Publisher, ServiceState, StartError};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A service that ran this long is healthy again: its next wait starts at FIRST_BACKOFF.
const HEALTHY_AFTER: Duration = Duration::from_secs(60);

/// The signals this program handles synchronously, blocked so they queue for `wait_signal`.
pub struct Signals(libc::sigset_t);

pub fn block_signals() -> Signals {
    // SAFETY: plain libc calls on a local sigset; the mask is this process's own.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGCHLD, libc::SIGTERM, libc::SIGINT] {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        Signals(set)
    }
}

/// The next queued signal, or `None` after `timeout`.
pub fn wait_signal(signals: &Signals, timeout: Duration) -> Option<i32> {
    let ts = libc::timespec {
        tv_sec: timeout.as_secs().min(i32::MAX as u64) as _,
        tv_nsec: timeout.subsec_nanos() as libc::c_long,
    };
    // SAFETY: sigtimedwait reads the set and writes nothing we keep.
    let n = unsafe { libc::sigtimedwait(&signals.0, std::ptr::null_mut(), &ts) };
    (n > 0).then_some(n)
}

struct Running {
    spec: Service,
    pid: Option<libc::pid_t>,
    /// The process group of the last generation started (its leader's pid).
    group: Option<libc::pid_t>,
    started: Instant,
    backoff: Duration,
    next_start: Option<Instant>,
    // What the service state snapshot shows (state.rs).
    started_wall: Option<SystemTime>,
    launches: u32,
    last_exit: Option<Exit>,
    last_start_error: Option<StartError>,
    next_start_wall: Option<SystemTime>,
}

pub struct Desk {
    services: Vec<Running>,
    stopping: bool,
    /// Every process group a service was started in. A service's own children stay in its group even after the
    /// service exits, so a desk stop signals every group ever started, not only the live services.
    groups: Vec<libc::pid_t>,
    publisher: Publisher,
}

impl Desk {
    pub fn new(list: Vec<Service>, publisher: Publisher) -> Self {
        let now = Instant::now();
        let services = list
            .into_iter()
            .map(|spec| Running {
                spec,
                pid: None,
                group: None,
                started: now,
                backoff: FIRST_BACKOFF,
                next_start: Some(now),
                started_wall: None,
                launches: 0,
                last_exit: None,
                last_start_error: None,
                next_start_wall: None,
            })
            .collect();
        let mut desk = Desk {
            services,
            stopping: false,
            groups: Vec::new(),
            publisher,
        };
        // Published before any service starts, so a reader sees every declared service as pending.
        desk.publish();
        desk
    }

    /// The service state snapshot, as of now.
    pub fn snapshot(&self) -> Vec<ServiceState> {
        self.services
            .iter()
            .map(|s| {
                let state = if s.pid.is_some() && self.stopping {
                    "stopping"
                } else if s.pid.is_some() {
                    "running"
                } else if s.next_start.is_some() && s.launches == 0 && s.last_start_error.is_none()
                {
                    "pending"
                } else if s.next_start.is_some() {
                    "backoff"
                } else {
                    "stopped"
                };
                ServiceState {
                    name: s.spec.name.clone(),
                    restart_policy: match s.spec.restart {
                        Restart::Always => "always",
                        Restart::OnFailure => "on-failure",
                        Restart::Never => "never",
                    },
                    state,
                    pid: s.pid,
                    started_at: s.pid.and(s.started_wall).map(state::utc),
                    restarts: s.launches.saturating_sub(1),
                    last_exit: s.last_exit.clone(),
                    last_start_error: s.last_start_error.clone(),
                    next_restart_at: if state == "backoff" {
                        s.next_start_wall.map(state::utc)
                    } else {
                        None
                    },
                }
            })
            .collect()
    }

    fn publish(&mut self) {
        let snap = self.snapshot();
        self.publisher.publish(&snap);
    }

    /// Write the latest state again if the last write failed.
    pub fn publish_if_behind(&mut self) {
        if self.publisher.behind() {
            self.publish();
        }
    }

    pub fn start_all(&mut self, now: Instant) {
        self.restart_due(now);
    }

    /// Start every service whose time has come.
    pub fn restart_due(&mut self, now: Instant) {
        if self.stopping {
            return;
        }
        let mut changed = false;
        for s in &mut self.services {
            if s.pid.is_none() && s.next_start.is_some_and(|t| t <= now) {
                s.next_start = None;
                s.next_start_wall = None;
                changed = true;
                if let Some(old) = s.group {
                    // The last generation had TERM when its leader stopped and at least a second since: a worker
                    // still holding a socket or a job is killed now, so two generations never run together.
                    signal_members(old, libc::SIGKILL);
                }
                match spawn(&s.spec.command) {
                    Ok(pid) => {
                        self.groups.push(pid);
                        s.group = Some(pid);
                        s.pid = Some(pid);
                        s.started = now;
                        s.started_wall = Some(SystemTime::now());
                        s.launches += 1;
                        s.last_start_error = None;
                        eprintln!("ekka-desk-init: started {} (pid {pid})", s.spec.name);
                    }
                    Err(e) if s.spec.restart == Restart::Never => {
                        s.last_start_error = Some(StartError {
                            at: state::utc(SystemTime::now()),
                            errno: e.raw_os_error(),
                        });
                        eprintln!("ekka-desk-init: {} could not start: {e}; not restarted (restart = never)", s.spec.name);
                    }
                    Err(e) => {
                        s.last_start_error = Some(StartError {
                            at: state::utc(SystemTime::now()),
                            errno: e.raw_os_error(),
                        });
                        eprintln!(
                            "ekka-desk-init: {} could not start: {e}; next try in {:?}",
                            s.spec.name, s.backoff
                        );
                        schedule(s, now, true);
                    }
                }
            }
        }
        if changed {
            self.publish();
        }
    }

    /// How long until the next restart is due.
    pub fn next_wake(&self, now: Instant) -> Option<Duration> {
        let restart = self
            .services
            .iter()
            .filter_map(|s| s.next_start)
            .map(|t| t.saturating_duration_since(now))
            .min();
        // A snapshot that could not be written is tried again within 5 s, not only at the next event.
        let retry = self.publisher.behind().then_some(Duration::from_secs(5));
        restart.into_iter().chain(retry).min()
    }

    /// Collect every finished process: services (scheduling their restart) and inherited orphans.
    pub fn reap(&mut self, now: Instant) {
        let mut changed = false;
        loop {
            let mut status = 0;
            // SAFETY: waitpid on any child, non-blocking.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid <= 0 {
                // Forget groups that have no member left, so the list stays as small as the live services.
                let live: Vec<libc::pid_t> = self.services.iter().filter_map(|s| s.pid).collect();
                self.groups
                    .retain(|g| live.contains(g) || !members(*g).is_empty());
                if changed {
                    self.publish();
                }
                return;
            }
            let Some(s) = self.services.iter_mut().find(|s| s.pid == Some(pid)) else {
                continue;
            };
            s.pid = None;
            changed = true;
            s.last_exit = Some(Exit {
                at: state::utc(SystemTime::now()),
                code: libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
                signal: libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)),
            });
            if let Some(g) = s.group {
                signal_members(g, libc::SIGTERM);
            }
            let failed = !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            let how = if libc::WIFSIGNALED(status) {
                format!("killed by signal {}", libc::WTERMSIG(status))
            } else {
                format!("exited {}", libc::WEXITSTATUS(status))
            };
            let again = !self.stopping
                && match s.spec.restart {
                    Restart::Always => true,
                    Restart::OnFailure => failed,
                    Restart::Never => false,
                };
            if again {
                schedule(s, now, false);
                eprintln!(
                    "ekka-desk-init: {} {how}; restarting in {:?}",
                    s.spec.name,
                    s.backoff_used()
                );
            } else {
                eprintln!("ekka-desk-init: {} {how}; not restarted", s.spec.name);
            }
        }
    }

    /// A desk stop: no more restarts, TERM to every service group, KILL after `grace`, collect everything.
    pub fn stop(&mut self, grace: Duration) {
        self.stopping = true;
        for s in &mut self.services {
            s.next_start = None;
            s.next_start_wall = None;
        }
        self.publish();
        self.signal_groups(libc::SIGTERM);
        let deadline = Instant::now() + grace;
        while self.any_group_alive() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
            self.reap(Instant::now());
        }
        self.signal_groups(libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(100));
        self.reap(Instant::now());
        self.publish();
        eprintln!("ekka-desk-init: stopped");
    }

    fn signal_groups(&self, sig: i32) {
        for g in &self.groups {
            signal_members(*g, sig);
        }
    }

    fn any_group_alive(&self) -> bool {
        self.groups.iter().any(|g| !members(*g).is_empty())
    }
}

impl Running {
    fn backoff_used(&self) -> Duration {
        self.next_start
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or_default()
    }
}

/// When to start a service again: a service that ran long enough starts over at FIRST_BACKOFF.
fn schedule(s: &mut Running, now: Instant, never_started: bool) {
    if !never_started && now.duration_since(s.started) >= HEALTHY_AFTER {
        s.backoff = FIRST_BACKOFF;
    }
    s.next_start = Some(now + s.backoff);
    s.next_start_wall = Some(SystemTime::now() + s.backoff);
    s.backoff = (s.backoff * 2).min(MAX_BACKOFF);
}

/// Start a program in its own process group with signals unblocked, no shell, stdin closed.
fn spawn(command: &[String]) -> std::io::Result<libc::pid_t> {
    let mut c = Command::new(&command[0]);
    c.args(&command[1..]).stdin(Stdio::null());
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(|| {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = c.spawn()?;
    Ok(child.id() as libc::pid_t)
}

/// The live processes in process group `pgid`, read from /proc. OpenShell's filter refuses a signal to a whole group
/// (kill with a negative pid), so each member is found and signalled on its own.
fn members(pgid: libc::pid_t) -> Vec<libc::pid_t> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<libc::pid_t>().ok())
        .filter(|pid| process_group(*pid) == Some(pgid))
        .collect()
}

/// A process's group from /proc/<pid>/stat: the fifth field, counted after the command name's closing parenthesis.
fn process_group(pid: libc::pid_t) -> Option<libc::pid_t> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut f = rest.split_whitespace();
    let state = f.next()?;
    if state == "Z" {
        return None; // already finished: nothing to signal, it only waits to be collected
    }
    f.next()?; // parent
    f.next()?.parse().ok()
}

fn signal_members(pgid: libc::pid_t, sig: i32) {
    let me = std::process::id() as libc::pid_t;
    for pid in members(pgid) {
        if pid > 0 && pid != me {
            // SAFETY: a positive pid, one process this program started or one of its descendants.
            unsafe { libc::kill(pid, sig) };
        }
    }
}

#[cfg(test)]
#[path = "services_tests.rs"]
mod tests;
