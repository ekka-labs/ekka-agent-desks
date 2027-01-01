//! What a gateway restart does to desks, and what install may say about them afterwards.
//!
//! OpenShell 0.1.9 notes a desk's start in its own store before Docker does the work, and only the process that began
//! the start takes the note away. A gateway stopped in between keeps the note for good: from then on it refuses to
//! stop, start or delete that desk, and nothing supported repairs it. So install restarts a running gateway only when
//! no desk is part way through a start and no work holds a desk, and afterwards it does not say `ready` while a desk
//! that ran before is not back.
//!
//! Everything here is read with what install already has: Docker's list of containers, `ekka desk locks` from this
//! machine's own Enclave, and the gateway's log. No desk is started, stopped or changed, and the gateway's store is
//! never opened. Docker shows a desk someone stopped and a desk the gateway can no longer start in the same way, so a
//! desk that is not running is named and never counted as recovered.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{failed, refused, Result};
use crate::platform::os::{bootout, bootstrap, service_state, Layout, LABEL_BACKEND, LABEL_ENCLAVE};

pub const LABEL_ID: &str = "openshell.ai/sandbox-id";
const LABEL_NAME: &str = "openshell.ai/sandbox-name";
const LABEL_ROLE: &str = "openshell.ai/isolation-role";
/// The label OpenShell puts its gateway's `sandbox_label` in: which containers are this gateway's desks.
pub const LABEL_GATEWAY: &str = "openshell.ai/sandbox-namespace";

/// A desk, as Docker shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Its container runs and its supervisor is healthy: the start that made it so is over.
    Up,
    /// Its container runs without a healthy supervisor: a start or a stop that is not over.
    Unfinished,
    /// Its container does not run: stopped by someone, or a start that failed. Docker does not say which.
    Down,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desk {
    pub id: String,
    pub name: String,
    pub state: State,
}

/// The desks in Docker's answer to `GET /containers/json` for this gateway's label, by name.
pub fn from_containers(list: &Value) -> Result<Vec<Desk>> {
    let rows = list.as_array().ok_or_else(|| failed("Docker's list of desk containers is not a list"))?;
    let label = |c: &Value, k: &str| c["Labels"][k].as_str().unwrap_or("").to_string();
    let running = |c: &Value| c["State"] == "running";
    let healthy = |c: &Value| running(c) && c["Status"].as_str().is_some_and(|s| s.ends_with("(healthy)"));
    let supervised: BTreeSet<String> = rows
        .iter()
        .filter(|c| label(c, LABEL_ROLE) == "supervisor" && healthy(c))
        .map(|c| label(c, LABEL_ID))
        .collect();
    let mut desks = Vec::new();
    for c in rows {
        // A helper container is not a desk. Anything else is, a container with a role this release does not know
        // included: it is then a desk with no healthy supervisor, and stops a restart instead of passing unseen.
        if matches!(label(c, LABEL_ROLE).as_str(), "supervisor" | "staging" | "identity") {
            continue;
        }
        let (id, name) = (label(c, LABEL_ID), label(c, LABEL_NAME));
        if id.is_empty() || name.is_empty() {
            return Err(failed("Docker shows a desk container without its desk's id or name"));
        }
        let state = match c["State"].as_str() {
            Some("exited" | "created" | "dead") => State::Down,
            Some("running") if supervised.contains(&id) => State::Up,
            _ => State::Unfinished,
        };
        desks.push(Desk { id, name, state });
    }
    desks.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    Ok(desks)
}

/// One desk held at the Enclave, from `ekka desk locks --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Lock {
    pub desk: String,
    pub holder_kind: String,
    pub holder_id: String,
    pub state: String,
}

/// What the Enclave says about work on desks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// The Enclave does not run, so it runs no job and no change.
    NoEnclave,
    Held(Vec<Lock>),
    /// The Enclave runs and did not say.
    Unread(String),
}

/// The locks in the answer of `ekka desk locks --json`.
pub fn locks(stdout: &[u8]) -> Result<Vec<Lock>> {
    #[derive(Deserialize)]
    struct Answer {
        locks: Vec<Lock>,
    }
    serde_json::from_slice::<Answer>(stdout)
        .map(|a| a.locks)
        .map_err(|_| failed("ekka desk locks did not answer with a list of locks"))
}

/// Text another program wrote, on one line and short enough to read.
fn shown(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(120).collect()
}

/// What to do about a start that is not over. Most end within a minute. One the gateway began by itself when it
/// started has no time limit, and can wait for good: OpenShell has no supported way to end it from outside, and a
/// restart is what loses the desk.
fn let_it_end(name: &str) -> String {
    format!(
        "Do not restart the gateway or this {}: the gateway could then never stop, start or delete that desk again. \
         Wait until `ekka desk status {name}` no longer shows it starting, then run install again. If it still does \
         after ten minutes, leave everything as it is and ask EKKA for help",
        crate::platform::os::MACHINE
    )
}

/// Why the gateway must not restart now, or `None`.
pub fn unsafe_now(desks: &[Desk], work: &Work) -> Option<String> {
    if let Some(d) = desks.iter().find(|d| d.state == State::Unfinished) {
        return Some(format!(
            "desk {} is part way through a start or a stop. {}",
            shown(&d.name),
            let_it_end(&shown(&d.name))
        ));
    }
    match work {
        Work::NoEnclave => None,
        Work::Held(locks) => locks
            .iter()
            // A job's hold on a desk that is known to be stopped has nothing running to lose. A change's may be the
            // start of that very desk, which Docker does not show yet.
            .find(|l| l.holder_kind != "job" || !desks.iter().any(|d| d.name == l.desk && d.state == State::Down))
            .map(|l| {
                format!(
                    "desk {} is held by {} {} ({}). A gateway restart would cut that work off. Look at it with `ekka \
                     desk locks`, let it finish or settle it, then run install again",
                    shown(&l.desk),
                    if l.holder_kind == "job" { "job" } else { "change" },
                    shown(&l.holder_id),
                    shown(&l.state)
                )
            }),
        Work::Unread(why) => desks.iter().find(|d| d.state == State::Up).map(|d| {
            format!(
                "desk {} is running and the Enclave did not say whether work holds it ({}). A gateway restart would \
                 cut that work off. If the Enclave cannot answer, stop it yourself (this ends its jobs), then run \
                 install again",
                shown(&d.name),
                shown(why)
            )
        }),
    }
}

/// Why the step hook must not be removed now, or `None`. A desk whose policy names the hook never finishes starting
/// on a gateway without it, which is the unfinished start above. Docker does not show a desk's policy, so every desk
/// is stopped first.
pub fn hook_removal_unsafe(desks: &[Desk]) -> Option<String> {
    let up: Vec<String> = desks.iter().filter(|d| d.state != State::Down).map(|d| shown(&d.name)).collect();
    (!up.is_empty()).then(|| {
        format!(
            "the step hook is not removed while a desk runs ({}). A desk whose policy names the hook cannot start \
             without it, and could then never be stopped, started or deleted. Stop every desk with `ekka desk stop`, \
             then run install again",
            up.join(", ")
        )
    })
}

/// What the gateway's log says of each desk since it last started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Told {
    /// The gateway refuses every stop, start and delete of these desks.
    pub stuck: BTreeSet<String>,
    pub started: BTreeSet<String>,
    /// The gateway has been through every desk it starts by itself. It says so only when there was one.
    pub swept: bool,
    /// When it last started, as it wrote it: another value means it ran again since.
    pub at: String,
    /// It had to stop a desk when it was stopped itself: one ran until then. It says so only when there was one.
    pub ended_desks: bool,
}

/// The step hook is being removed. Kept from before the first change until a gateway runs without the hook, however
/// many installs that takes: until then no restart may meet a desk that is not stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookOff {
    /// The start (`Told::at`) of the gateway that install stopped after every desk was seen stopped. While that is
    /// still the last start, no desk can have started since.
    pub stopped: Option<String>,
}

/// How much of the log's end is read first, and at most. A gateway that ran for long started far back in it.
const LOG_END: u64 = 4 * 1024 * 1024;
const MAX_LOG: u64 = 256 * 1024 * 1024;

/// Reads the gateway's log from its last start. `None` when the log does not hold that start: then it says nothing
/// either way. A log that was rotated since then goes on from its newest old file (`<log>.1`).
pub fn told(log: &Path) -> Result<Option<Told>> {
    let Some((now, found)) = end_of(log, "")? else { return Ok(None) };
    if found.is_some() {
        return Ok(found);
    }
    let mut old = log.as_os_str().to_owned();
    old.push(".1");
    Ok(end_of(Path::new(&old), &now)?.and_then(|(_, found)| found))
}

/// The end of `log` with `after` behind it, and what it tells: as much of the end as holds the last start.
fn end_of(log: &Path, after: &str) -> Result<Option<(String, Option<Told>)>> {
    use rustix::fs::{open, Mode, OFlags};
    let bad = |e: std::io::Error| failed(format!("reading {}: {e}", log.display()));
    let fd = match open(log, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(bad(e.into())),
    };
    let f = std::fs::File::from(fd);
    let meta = f.metadata().map_err(bad)?;
    if !meta.is_file() {
        return Err(refused(format!("{} is not a file", log.display())));
    }
    let mut most = LOG_END;
    loop {
        let mut raw = Vec::new();
        (&f).seek(SeekFrom::Start(meta.len().saturating_sub(most))).map_err(bad)?;
        (&f).take(most).read_to_end(&mut raw).map_err(bad)?;
        let text = String::from_utf8_lossy(&raw).into_owned() + after;
        let told = since_last_start(&text);
        if told.is_some() || most >= meta.len() || most >= MAX_LOG {
            return Ok(Some((text, told)));
        }
        most *= 4;
    }
}

fn since_last_start(log: &str) -> Option<Told> {
    let mut told = None;
    for line in log.lines() {
        // Only the gateway's own lines, which begin with a time and a level. Part of a desk's log can be quoted
        // further along one.
        let mut words = line.split_whitespace();
        let (level, target) = (words.nth(1).unwrap_or(""), words.next().unwrap_or(""));
        if !matches!(level, "INFO" | "WARN") {
            continue;
        }
        let said = line.split_once(target).map_or("", |(_, s)| s.trim_start());
        if target == "openshell_server::cli:" && said.starts_with("Starting OpenShell server") {
            told = Some(Told { at: line.split_whitespace().next().unwrap_or("").into(), ..Told::default() });
        }
        let Some(told) = told.as_mut().filter(|_| target == "openshell_server::compute:") else { continue };
        let id = said
            .split_once("sandbox_id=")
            .map(|(_, s)| s.trim_start_matches('"').split(['"', ' ']).next().unwrap_or("").to_string());
        match id {
            Some(id) if said.starts_with("Retaining pending driver operation during gateway recovery") => {
                told.stuck.insert(id);
            }
            Some(id) if said.starts_with("Started sandbox during gateway startup") => {
                told.started.insert(id);
            }
            _ => {
                told.swept |= said.starts_with("Sandbox start sweep complete");
                told.ended_desks |= said.starts_with("Sandbox shutdown stop sweep complete");
            }
        }
    }
    told
}

/// Root's note across a restart, kept until every desk that ran before is accounted for. It outlives an install that
/// was cut off, and the second pass of the same install.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// A restart this install owes a gateway that still runs on what it read before.
    pub restart_owed: bool,
    /// The ids of the desks that ran before the restart and were not seen running since.
    pub expected: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_off: Option<HookOff>,
}

impl Note {
    /// Only "not there" is no note: one that cannot be read stops install, or a desk that did not come back would be
    /// forgotten.
    pub fn read(path: &Path, owner: u32) -> Result<Note> {
        use rustix::fs::{fstat, open, FileType, Mode, OFlags};
        let bad = |why: String| refused(format!("{} {why}: install's note about desks cannot be used", path.display()));
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(Note::default()),
            Err(e) => return Err(bad(format!("cannot be read ({e})"))),
        };
        let st = fstat(&fd).map_err(|e| bad(e.to_string()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != owner {
            return Err(bad("is not install's own file".into()));
        }
        let mut text = String::new();
        std::fs::File::from(fd).take(1024 * 1024).read_to_string(&mut text).map_err(|e| bad(e.to_string()))?;
        serde_json::from_str(&text).map_err(|_| bad("is damaged".into()))
    }

    /// Writes the note whole, or removes it when there is nothing left to say.
    pub fn write(&self, path: &Path) -> Result<()> {
        let bad = |e: std::io::Error| failed(format!("writing {}: {e}", path.display()));
        if *self == Note::default() {
            return match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(bad(e)),
                _ => Ok(()),
            };
        }
        let text = serde_json::to_string(self).map_err(|e| failed(e.to_string()))?;
        crate::install::write_record(path, &text, 0o600).map_err(bad)
    }
}

/// What this module asks of the machine, so the rules can be checked without one.
pub trait Machine {
    fn desks(&self) -> Result<Vec<Desk>>;
    fn work(&self) -> Work;
    fn told(&self) -> Result<Option<Told>>;
    /// The adapter sends every governed start: while it is stopped, none can begin.
    fn stop_adapter(&self) -> Result<()>;
    fn start_adapter(&self) -> Result<()>;
    fn gateway_runs(&self) -> bool;
    /// Stops the gateway. On a server it stays stopped over a restart of the server; a Mac starts it again at the next
    /// sign-in, which is then another start in its log.
    fn stop_gateway(&self) -> Result<()>;
    /// Starts it on the settings it has.
    fn start_gateway(&self) -> Result<()>;
}

/// The desks and the work a restart could still harm, and why it must wait. A desk the gateway already refuses is left
/// out: another restart costs it nothing more, and it must not keep every later release off this machine.
fn look(m: &dyn Machine) -> Result<(Vec<Desk>, Option<String>)> {
    let told = m.told()?.unwrap_or_default();
    let (lost, desks): (Vec<Desk>, Vec<Desk>) = m.desks()?.into_iter().partition(|d| told.stuck.contains(&d.id));
    let work = match m.work() {
        Work::Held(locks) => Work::Held(locks.into_iter().filter(|l| !lost.iter().any(|d| d.name == l.desk)).collect()),
        other => other,
    };
    let why = match unsafe_now(&desks, &work) {
        // Between two desks of its first round the gateway looks calm, and is about to start the next one.
        None if !told.started.is_empty() && !told.swept => Some(
            "the gateway is still starting its desks. Wait until `ekka desk list` shows them ready, then run install \
             again"
                .into(),
        ),
        why => why,
    };
    Ok((desks, why))
}

/// How long `after_restart` waits: `patience` without one more desk coming back, and `quiet` more once nothing is
/// awaited, for what the gateway says last about a desk it will not start.
#[derive(Debug, Clone, Copy)]
pub struct Wait {
    pub patience: Duration,
    pub quiet: Duration,
}

pub const RESTARTED: Wait = Wait { patience: Duration::from_secs(120), quiet: Duration::from_secs(3) };
pub const NOT_RESTARTED: Wait = Wait { patience: Duration::ZERO, quiet: Duration::ZERO };

/// Before install changes anything: refuses when the restart that follows could cut off a start or other work.
pub fn check_before_changes(m: &dyn Machine) -> Result<()> {
    match look(m)? {
        (_, Some(why)) => Err(refused(format!("{why}. Nothing was changed"))),
        _ => Ok(()),
    }
}

/// `look`, with the stricter rule of a hook that is being removed.
fn look_for(m: &dyn Machine, removes_hook: bool) -> Result<(Vec<Desk>, Option<String>)> {
    let (desks, why) = look(m)?;
    let why = why.or_else(|| if removes_hook { hook_removal_unsafe(&desks) } else { None });
    Ok((desks, why))
}

/// Before the first change of an install that removes the step hook. On `Ok` every desk is stopped and so is the
/// gateway, so no desk can start on settings without its hook while they change; the end of the install starts the
/// gateway again. On an error nothing was changed, and the gateway and the adapter run as before.
///
/// The settings go first and the restart comes last, so a check at the restart would be too late: by then the hook is
/// gone from the settings and from the Enclave, and the next start of the gateway, whoever causes it, loses the desk.
pub fn before_hook_removal(m: &dyn Machine, note: &mut Note, path: &Path) -> Result<()> {
    if !m.gateway_runs() {
        let (desks, told) = (m.desks()?, m.told()?);
        let stopped = note.hook_off.as_ref().and_then(|h| h.stopped.as_ref());
        let same = stopped.is_some_and(|at| told.is_some_and(|t| t.at == *at));
        if desks.is_empty() || (same && desks.iter().all(|d| d.state == State::Down)) {
            note.hook_off.get_or_insert_default();
            return note.write(path);
        }
        // Its desks are down with it, and it starts again those nobody stopped. Docker does not say which.
        return Err(refused(
            "the gateway does not run, so this cannot tell a desk someone stopped from one the gateway would start again \
             without its step hook. Run install --step-hook on until it ends `ready`, stop every desk with `ekka desk \
             stop`, then remove the hook. Nothing was changed",
        ));
    }
    let nothing = |why: String| refused(format!("{why}. Nothing was changed"));
    if let (_, Some(why)) = look_for(m, true)? {
        return Err(nothing(why));
    }
    let before = note.clone();
    note.hook_off = Some(HookOff::default());
    note.write(path)?;
    let ran = |t: Option<Told>| t.is_none_or(|t| t.ended_desks);
    let mut gateway_stopped = false;
    let held = (|| {
        m.stop_adapter()?;
        if let (_, Some(why)) = look_for(m, true)? {
            return Ok(Err(why));
        }
        let at = m.told()?.map(|t| t.at);
        gateway_stopped = true;
        m.stop_gateway()?;
        // Its last word: a desk someone started past the adapter since the look above ran until the gateway ended it.
        // One that was killed instead has no last word, and leaves a desk running.
        let (told, desks) = (m.told()?, m.desks()?);
        if (ran(told) && !desks.is_empty()) || desks.iter().any(|d| d.state != State::Down) {
            return Ok(Err(
                "a desk started while install was about to stop the gateway, or the gateway's log does not \
                           say. Stop every desk with `ekka desk stop`, then run install again"
                    .into(),
            ));
        }
        Ok(Ok(at))
    })();
    match held {
        Ok(Ok(at)) => {
            note.hook_off = Some(HookOff { stopped: at });
            note.write(path)
        }
        other => {
            let back = if gateway_stopped { m.start_gateway() } else { Ok(()) }.and(m.start_adapter());
            *note = before;
            note.write(path)?;
            back?;
            match other {
                Ok(Err(why)) => Err(nothing(why)),
                Err(e) => Err(e),
                Ok(Ok(_)) => unreachable!("taken above"),
            }
        }
    }
}

/// Right before a running gateway is restarted. On `Ok(None)` the adapter is stopped, no start is part way, and the
/// note names every desk that must come back. While the step hook is being removed, no desk may run at all. Otherwise the reason, with the adapter running and the restart owed.
pub fn hold_for_restart(m: &dyn Machine, note: &mut Note, path: &Path) -> Result<Option<String>> {
    let strict = note.hook_off.is_some();
    note.restart_owed = true;
    note.write(path)?;
    if let (_, Some(why)) = look_for(m, strict)? {
        return Ok(Some(why));
    }
    m.stop_adapter()?;
    // Read again now that no governed start can begin: one may have begun since the first look.
    let held = match look_for(m, strict) {
        Ok((desks, None)) => {
            note.expected.extend(desks.into_iter().filter(|d| d.state == State::Up).map(|d| d.id));
            note.write(path).map(|()| None)
        }
        Ok((_, why)) => Ok(why),
        Err(e) => Err(e),
    };
    if !matches!(held, Ok(None)) {
        m.start_adapter()?;
    }
    held
}

/// After the gateway answers: waits for the desks in the note, as long as they keep coming back, and returns a line
/// for each desk install must not call recovered.
pub fn after_restart(m: &dyn Machine, note: &mut Note, path: &Path, wait: Wait) -> Result<Vec<String>> {
    let mut last = Instant::now();
    let mut calm = None;
    let (desks, told) = loop {
        let desks = m.desks()?;
        let told = m.told()?;
        // A gateway killed before it stopped its desks leaves them running, and has yet to take them over. Without
        // its log, Docker's word is all there is.
        let taken_over = |id: &String| told.as_ref().is_none_or(|t| t.swept || t.started.contains(id));
        let back = |id: &String| told.as_ref().is_some_and(|t| t.started.contains(id));
        let before = note.expected.len();
        note.expected.retain(|id| {
            match desks.iter().find(|d| d.id == *id) {
                // Deleted since: it is no longer a desk to bring back.
                None => false,
                Some(d) if d.state == State::Up => !taken_over(id),
                // It came back after the restart and someone stopped it since.
                Some(d) if d.state == State::Down && back(id) => false,
                Some(_) => true,
            }
        });
        if note.expected.len() < before {
            last = Instant::now();
        }
        let told = told.unwrap_or_default();
        let waiting = note.expected.iter().any(|id| !told.stuck.contains(id));
        calm = if waiting { None } else { calm.or_else(|| Some(Instant::now())) };
        if calm.is_some_and(|t| t.elapsed() >= wait.quiet) || last.elapsed() >= wait.patience.max(wait.quiet) {
            break (desks, told);
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    note.write(path)?;
    Ok(desks
        .iter()
        .filter_map(|d| {
            let name = shown(&d.name);
            if told.stuck.contains(&d.id) {
                Some(format!(
                    "desk {name} is not usable: the gateway was stopped while the desk was starting, and it now refuses \
                     to stop, start or delete it. Installing again does not repair it. Its files may still be on this \
                     {}: do not remove its container or change the gateway's files, and ask EKKA for help",
                    crate::platform::os::MACHINE
                ))
            } else if (note.expected.contains(&d.id) || note.hook_off.is_some()) && d.state == State::Unfinished {
                // With the hook just removed no desk should start at all: any that does may need it.
                Some(format!("desk {name} was started when the gateway restarted and is still starting. {}", let_it_end(&name)))
            } else if note.expected.contains(&d.id) {
                Some(format!(
                    "desk {name} ran before the gateway restarted and has not come back. Run `ekka desk status {name}`, \
                     then `ekka desk stop {name}` and `ekka desk start {name}`"
                ))
            } else {
                None
            }
        })
        .collect())
}

/// The line for desks that do not run, when there are any: what `ready` does not cover.
pub fn not_running(desks: &[Desk]) -> Option<String> {
    let down: Vec<String> = desks.iter().filter(|d| d.state == State::Down).map(|d| shown(&d.name)).collect();
    (!down.is_empty()).then(|| {
        format!(
            "not running, and left as they are: {}. `ready` says nothing about them: check each with `ekka desk status`",
            down.join(", ")
        )
    })
}

/// Whether a gateway runs, whatever became of asking the service manager: a question that failed must not read as "no
/// gateway to protect desks from".
pub fn gateway_runs(uid: u32) -> bool {
    use crate::platform::os::{service_state, GATEWAY_PORT, LABEL_GATEWAY};
    let at = std::net::SocketAddr::from((crate::tls::GATEWAY_IP, GATEWAY_PORT));
    service_state(uid, LABEL_GATEWAY).running
        || std::net::TcpStream::connect_timeout(&at, Duration::from_secs(1)).is_ok()
}

/// This machine, as install reaches it.
pub struct Host<'a> {
    docker: &'a crate::runtime::docker::Docker,
    log: PathBuf,
    uid: u32,
    adapter_plist: PathBuf,
    gateway_plist: PathBuf,
    /// The `ekka` that asks the Enclave, and the Enclave's own home, environment and (on a server) user.
    ekka: PathBuf,
    enclave_home: PathBuf,
    env: String,
    service: Option<(u32, u32)>,
    adapter_stopped: Cell<bool>,
}

impl<'a> Host<'a> {
    /// `user` runs the services; `ekka` is the program that asks the Enclave.
    pub fn new(
        docker: &'a crate::runtime::docker::Docker,
        l: &Layout,
        user: (u32, u32),
        ekka: PathBuf,
        env: &str,
    ) -> Self {
        Host {
            docker,
            log: l.logs().join("gateway.log"),
            uid: user.0,
            adapter_plist: l.plist(LABEL_BACKEND),
            gateway_plist: l.plist(crate::platform::os::LABEL_GATEWAY),
            ekka,
            enclave_home: l.enclave_home(),
            env: env.into(),
            service: cfg!(target_os = "linux").then_some(user),
            adapter_stopped: Cell::new(false),
        }
    }

    fn ask_locks(&self) -> Result<Vec<Lock>> {
        let mut cmd = crate::server_install::admin_command(&self.ekka, &self.enclave_home, &self.env, self.service);
        cmd.env("EKKA_HOME", &self.enclave_home).args(["desk", "locks", "--json"]);
        locks(&answer(cmd, Duration::from_secs(20))?)
    }
}

/// What `cmd` printed, or why it did not: a failure, or no answer within `limit`.
fn answer(mut cmd: Command, limit: Duration) -> Result<Vec<u8>> {
    let bad = |e: std::io::Error| failed(format!("ekka desk locks could not run: {e}"));
    let out = tempfile::tempfile().map_err(bad)?;
    let mut child =
        cmd.stdin(Stdio::null()).stdout(out.try_clone().map_err(bad)?).stderr(Stdio::null()).spawn().map_err(bad)?;
    let end = Instant::now() + limit;
    let status = loop {
        match child.try_wait().map_err(bad)? {
            Some(status) => break status,
            None if Instant::now() >= end => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(format!("ekka desk locks did not answer in {} s", limit.as_secs())));
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    if !status.success() {
        return Err(failed(format!("ekka desk locks failed ({status})")));
    }
    let mut said = Vec::new();
    let mut out = out;
    out.rewind().map_err(bad)?;
    out.take(1024 * 1024).read_to_end(&mut said).map_err(bad)?;
    Ok(said)
}

/// Install can end at any step after `stop_adapter`, on an error too: the adapter it stopped never stays down for that.
impl Drop for Host<'_> {
    fn drop(&mut self) {
        if self.adapter_stopped.get() && !service_state(self.uid, LABEL_BACKEND).running {
            if let Err(e) = self.start_adapter() {
                eprintln!("the adapter was stopped for the restart and did not start again: {}", e.reason);
            }
        }
    }
}

impl Machine for Host<'_> {
    fn desks(&self) -> Result<Vec<Desk>> {
        from_containers(&self.docker.labelled(LABEL_GATEWAY, crate::platform::os::GATEWAY_NAME)?)
    }
    fn work(&self) -> Work {
        match self.ask_locks() {
            Ok(locks) => Work::Held(locks),
            Err(_) if !service_state(self.uid, LABEL_ENCLAVE).running => Work::NoEnclave,
            Err(e) => Work::Unread(e.reason),
        }
    }
    fn told(&self) -> Result<Option<Told>> {
        told(&self.log)
    }
    fn stop_adapter(&self) -> Result<()> {
        let state = service_state(self.uid, LABEL_BACKEND);
        if state.loaded || state.running {
            bootout(self.uid, LABEL_BACKEND)?;
            self.adapter_stopped.set(true);
        }
        Ok(())
    }
    fn start_adapter(&self) -> Result<()> {
        if self.adapter_stopped.replace(false) {
            bootstrap(self.uid, LABEL_BACKEND, &self.adapter_plist, false)?;
        }
        Ok(())
    }
    fn gateway_runs(&self) -> bool {
        gateway_runs(self.uid)
    }
    fn stop_gateway(&self) -> Result<()> {
        use crate::platform::os::LABEL_GATEWAY;
        bootout(self.uid, LABEL_GATEWAY)?;
        let end = Instant::now() + Duration::from_secs(30);
        while self.gateway_runs() {
            if Instant::now() >= end {
                return Err(failed("the service manager did not confirm that the gateway stopped"));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    }
    fn start_gateway(&self) -> Result<()> {
        bootstrap(self.uid, crate::platform::os::LABEL_GATEWAY, &self.gateway_plist, false)
    }
}

#[cfg(test)]
#[path = "desks_tests.rs"]
mod tests;
