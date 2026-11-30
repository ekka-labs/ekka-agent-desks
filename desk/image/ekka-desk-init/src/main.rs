//! ekka-desk-init: a desk's main program.
//!
//! OpenShell runs one main program per desk. EKKA makes this that program when a desk declares services, and passes
//! the service list as ONE argument (JSON), never through the environment or a file in the desk.
//!
//! What it promises:
//!   - starts every declared service, each in its own process group, with no shell in between;
//!   - restarts only a service that stopped (by its restart rule), waiting longer each time (1 s, doubling, at most
//!     60 s; back to 1 s after a service ran for 60 s), so a crash never touches a running job or the desk;
//!   - collects every finished process, including orphans it inherits as the desk's first process;
//!   - on TERM or INT (a desk stop): stops restarting, sends TERM to every process of every service (one by one:
//!     OpenShell refuses a signal to a whole group), waits up to 4 s, sends KILL to what is left, and exits inside
//!     OpenShell's 5 s window;
//!   - before a crashed service's replacement starts, its leftover workers are stopped, so two generations never
//!     run together;
//!   - with no services it waits quietly for a stop;
//!   - never runs a service as anyone but itself (OpenShell starts it as the desk user).
//!
//! It writes one line per event to stderr, which the desk's supervisor keeps, and keeps the service state snapshot
//! (state.rs, documented in STATE.md) current at /tmp/ekka-desk-init/state.json. `ekka-desk-init --state` prints
//! that snapshot and does nothing else.

mod manifest;
mod services;
mod state;

use std::time::{Duration, Instant};

fn main() {
    let arg = std::env::args().nth(1);
    if arg.as_deref() == Some("--state") {
        std::process::exit(print_state());
    }
    let list = match manifest::parse(arg.as_deref()) {
        Ok(list) => list,
        Err(why) => {
            eprintln!("ekka-desk-init: refused: {why}");
            std::process::exit(64);
        }
    };
    let signals = services::block_signals();
    let mut desk = services::Desk::new(list, state::Publisher::new(state::DIR));
    desk.start_all(Instant::now());
    loop {
        let timeout = desk
            .next_wake(Instant::now())
            .unwrap_or(Duration::from_secs(3600));
        match services::wait_signal(&signals, timeout) {
            Some(libc::SIGCHLD) => desk.reap(Instant::now()),
            Some(libc::SIGTERM) | Some(libc::SIGINT) => {
                desk.stop(Duration::from_secs(4));
                std::process::exit(0);
            }
            _ => {}
        }
        desk.restart_due(Instant::now());
        desk.publish_if_behind();
    }
}

/// `--state`: the snapshot on stdout and exit 0; why not on stderr and exit 3 (none yet) or 4 (refused).
fn print_state() -> i32 {
    use std::io::Write;
    match state::read(std::path::Path::new(state::DIR)) {
        Ok(body) => {
            let mut out = std::io::stdout().lock();
            if out.write_all(&body).and_then(|()| out.flush()).is_err() {
                return 4;
            }
            0
        }
        Err(why) => {
            eprintln!("ekka-desk-init: {why}");
            if why == "no service state yet" {
                3
            } else {
                4
            }
        }
    }
}
