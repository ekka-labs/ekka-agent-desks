use super::*;
use serde_json::json;
use std::cell::RefCell;

const A: &str = "11111111-0000-4000-8000-00000000000a";
const B: &str = "22222222-0000-4000-8000-00000000000b";

fn container(id: &str, name: &str, role: &str, state: &str, status: &str) -> Value {
    json!({"State": state, "Status": status,
           "Labels": {LABEL_ID: id, LABEL_NAME: name, LABEL_ROLE: role, LABEL_GATEWAY: "ekka-desks"}})
}

fn desk(id: &str, name: &str, state: State) -> Desk {
    Desk { id: id.into(), name: name.into(), state }
}

fn lock(desk: &str, kind: &str, state: &str) -> Lock {
    Lock { desk: desk.into(), holder_kind: kind.into(), holder_id: "op-1".into(), state: state.into() }
}

#[test]
fn a_desk_is_up_only_with_its_own_healthy_supervisor() {
    let up = |id, name| container(id, name, "sandbox", "running", "Up 2 minutes");
    let sup = |id, status| container(id, "x", "supervisor", "running", status);
    let state = |list: Value| from_containers(&list).unwrap().iter().map(|d| d.state).collect::<Vec<_>>();
    assert_eq!(state(json!([up(A, "a"), sup(A, "Up 2 minutes (healthy)")])), [State::Up]);
    assert_eq!(state(json!([up(A, "a"), sup(A, "Up 2 seconds (health: starting)")])), [State::Unfinished]);
    assert_eq!(state(json!([up(A, "a"), sup(A, "Up 2 minutes (unhealthy)")])), [State::Unfinished]);
    assert_eq!(state(json!([up(A, "a")])), [State::Unfinished]);
    assert_eq!(state(json!([up(A, "a"), sup(B, "Up 2 minutes (healthy)")])), [State::Unfinished], "another desk's");
    for down in ["exited", "created", "dead"] {
        assert_eq!(state(json!([container(A, "a", "sandbox", down, "Exited (1)")])), [State::Down], "{down}");
    }
    for odd in ["restarting", "paused", "removing", "new-in-docker"] {
        assert_eq!(state(json!([container(A, "a", "sandbox", odd, "x")])), [State::Unfinished], "{odd}");
    }
    assert_eq!(state(json!([container(A, "a", "new-role", "running", "Up")])), [State::Unfinished]);
    assert_eq!(state(json!([])), []);
    assert!(from_containers(&json!({"message": "no"})).is_err());
    assert!(from_containers(&json!([{"State": "running", "Labels": {}}])).is_err(), "a desk that cannot be named");
}

#[test]
fn an_unfinished_start_and_held_work_stop_a_restart_and_a_quiet_server_does_not() {
    let up = desk(A, "a", State::Up);
    let down = desk(B, "b", State::Down);
    let none = Work::Held(vec![]);
    assert_eq!(unsafe_now(&[], &Work::NoEnclave), None, "a clean install");
    assert_eq!(unsafe_now(&[up.clone(), down.clone()], &none), None);
    let why = unsafe_now(&[up.clone(), desk(B, "b", State::Unfinished)], &none).unwrap();
    assert!(why.starts_with("desk b is part way") && why.contains("`ekka desk status b`"), "{why}");
    for (kind, state) in [("job", "held"), ("admin", "held"), ("admin", "unknown"), ("job", "unreadable")] {
        let why = unsafe_now(std::slice::from_ref(&up), &Work::Held(vec![lock("a", kind, state)])).unwrap();
        assert!(why.starts_with("desk a is held by"), "{why}");
    }
    // A create holds a desk Docker does not show yet.
    assert!(unsafe_now(&[], &Work::Held(vec![lock("new", "admin", "held")])).is_some());
    // An interrupted job's hold on a desk that was stopped has nothing running to lose.
    assert_eq!(unsafe_now(std::slice::from_ref(&down), &Work::Held(vec![lock("b", "job", "held")])), None);
    let unread = Work::Unread("no\nanswer".into());
    let why = unsafe_now(&[up], &unread).unwrap();
    assert!(why.contains("(noanswer)"), "one line only: {why}");
    assert_eq!(unsafe_now(&[down], &unread), None);
}

#[test]
fn the_hook_is_removed_only_when_no_desk_runs() {
    assert_eq!(hook_removal_unsafe(&[desk(B, "b", State::Down)]), None);
    let why = hook_removal_unsafe(&[desk(A, "a", State::Up), desk(B, "b", State::Down)]).unwrap();
    assert!(why.contains("(a)") && why.contains("`ekka desk stop`"), "{why}");
}

/// Lines as OpenShell 0.1.9's gateway writes them.
fn log(lines: &[&str]) -> String {
    lines.iter().map(|l| format!("2026-01-02T03:04:05.678901Z  {l}\n")).collect()
}
const START: &str = "INFO openshell_server::cli: Starting OpenShell server bind=127.0.0.1:8080";
fn stuck(id: &str) -> String {
    format!(
        "WARN openshell_server::compute: Retaining pending driver operation during gateway recovery sandbox_id=\"{id}\""
    )
}
fn started(id: &str) -> String {
    format!(
        "INFO openshell_server::compute: Started sandbox during gateway startup sandbox_id={id} sandbox_name=a \
         phase=Provisioning recovered=false"
    )
}
const SWEPT: &str = "INFO openshell_server::compute: Sandbox start sweep complete started=1 recovered=0 \
                     missing_backend=0 failed=0";

#[test]
fn the_log_counts_only_from_the_last_start_and_only_the_gateways_own_lines() {
    assert_eq!(since_last_start(&log(&[&stuck(A)])), None, "no start in it");
    let old = log(&[START, &stuck(A), START, &started(B), SWEPT]);
    let told = since_last_start(&old).unwrap();
    assert!(told.stuck.is_empty() && told.swept, "{told:?}");
    assert_eq!(told.started, BTreeSet::from([B.to_string()]));
    let quoted = format!(
        "WARN openshell_server::compute: Failed to start sandbox during gateway startup log tail: {}",
        stuck(B)
    );
    let told = since_last_start(&log(&[START, &stuck(A), &quoted, &stuck(B).replace("::compute", "::other")])).unwrap();
    assert_eq!(told.stuck, BTreeSet::from([A.to_string()]));
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("gateway.log");
    assert_eq!(super::told(&p).unwrap(), None);
    // The last start is further back than the first look.
    let mut long = log(&[START, &stuck(A)]);
    long.push_str(&log(&["INFO openshell_server::other: x"]).repeat(100_000));
    assert!(long.len() as u64 > LOG_END);
    std::fs::write(&p, &long).unwrap();
    assert_eq!(super::told(&p).unwrap().unwrap().stuck.len(), 1);
    // Rotated since the last start: the start is in the newest old file, and what came later in the log.
    std::fs::write(d.path().join("gateway.log.1"), log(&[START, &stuck(A)])).unwrap();
    std::fs::write(&p, log(&[&stuck(B)])).unwrap();
    assert_eq!(super::told(&p).unwrap().unwrap().stuck, BTreeSet::from([A.to_string(), B.to_string()]));
    // A start in the log itself is the last one, whatever the old file says.
    std::fs::write(&p, log(&[START, &stuck(B)])).unwrap();
    assert_eq!(super::told(&p).unwrap().unwrap().stuck, BTreeSet::from([B.to_string()]));
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert!(super::told(&link).is_err());
}

#[test]
fn locks_are_read_or_refused_and_a_silent_program_is_cut_off() {
    let one = br#"{"locks":[{"desk":"a","holder_kind":"job","holder_id":"r.s.1","state":"held"}]}"#;
    assert_eq!(locks(one).unwrap()[0].desk, "a");
    assert!(locks(br#"{"error":"x"}"#).is_err());
    assert!(locks(b"").is_err());
    let sh = |s: &str| {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", s]);
        c
    };
    assert_eq!(answer(sh("printf hi"), Duration::from_secs(5)).unwrap(), b"hi");
    assert!(answer(sh("printf hi; exit 3"), Duration::from_secs(5)).is_err());
    let begun = Instant::now();
    assert!(answer(sh("exec sleep 30"), Duration::from_millis(300)).is_err());
    assert!(begun.elapsed() < Duration::from_secs(5));
}

/// A server in memory: what each look at it answers (the last answer repeats), and what was done to it, in order.
#[derive(Default)]
struct Fake {
    desks: RefCell<Vec<Vec<Desk>>>,
    work: RefCell<Vec<Work>>,
    told: RefCell<Vec<Option<Told>>>,
    calls: RefCell<Vec<&'static str>>,
    gateway_down: Cell<bool>,
    /// The desk that starts, past every look, just before the gateway is stopped.
    late_start: bool,
    stop_fails: bool,
}
fn next<T: Clone>(all: &RefCell<Vec<T>>) -> Option<T> {
    let mut all = all.borrow_mut();
    if all.len() > 1 {
        Some(all.remove(0))
    } else {
        all.first().cloned()
    }
}
impl Machine for Fake {
    fn desks(&self) -> Result<Vec<Desk>> {
        Ok(next(&self.desks).unwrap_or_default())
    }
    fn work(&self) -> Work {
        next(&self.work).unwrap_or(Work::Held(vec![]))
    }
    fn told(&self) -> Result<Option<Told>> {
        Ok(next(&self.told).unwrap_or_default())
    }
    fn stop_adapter(&self) -> Result<()> {
        self.calls.borrow_mut().push("stop adapter");
        Ok(())
    }
    fn start_adapter(&self) -> Result<()> {
        self.calls.borrow_mut().push("start adapter");
        Ok(())
    }
    fn gateway_runs(&self) -> bool {
        !self.gateway_down.get()
    }
    fn stop_gateway(&self) -> Result<()> {
        self.calls.borrow_mut().push("stop gateway");
        if self.stop_fails {
            return Err(failed("no answer"));
        }
        self.gateway_down.set(true);
        for t in self.told.borrow_mut().iter_mut().flatten() {
            t.ended_desks = self.late_start;
        }
        Ok(())
    }
    fn start_gateway(&self) -> Result<()> {
        self.calls.borrow_mut().push("start gateway");
        self.gateway_down.set(false);
        Ok(())
    }
}
fn fake(desks: Vec<Vec<Desk>>, told: Vec<Option<Told>>) -> Fake {
    Fake { desks: desks.into(), told: told.into(), ..Fake::default() }
}
fn swept(ids: &[&str]) -> Told {
    Told { started: ids.iter().map(|s| s.to_string()).collect(), swept: true, ..Told::default() }
}
const SHORT: Wait = Wait { patience: Duration::from_millis(600), quiet: Duration::ZERO };

struct Dir(tempfile::TempDir);
impl Dir {
    fn new() -> Self {
        Dir(tempfile::tempdir().unwrap())
    }
    fn note(&self) -> PathBuf {
        self.0.path().join("desks-restart.json")
    }
    fn read(&self) -> Note {
        Note::read(&self.note(), rustix::process::geteuid().as_raw()).unwrap()
    }
}

#[test]
fn a_refusal_before_changes_says_so_and_touches_nothing() {
    let m = fake(vec![vec![desk(A, "a", State::Unfinished)]], vec![]);
    let e = check_before_changes(&m).unwrap_err();
    assert!(e.reason.ends_with("Nothing was changed"), "{e}");
    assert!(m.calls.borrow().is_empty());
    let m = fake(vec![vec![desk(A, "a", State::Up)]], vec![]);
    check_before_changes(&m).unwrap();
    // The gateway is between two desks of its first round.
    let round = Told { swept: false, ..swept(&[A]) };
    let m = fake(vec![vec![desk(A, "a", State::Up), desk(B, "b", State::Down)]], vec![Some(round)]);
    assert!(check_before_changes(&m).unwrap_err().reason.contains("still starting"));
}

#[test]
fn a_restart_goes_ahead_only_with_the_adapter_stopped_and_every_running_desk_noted() {
    let d = Dir::new();
    let m = fake(vec![vec![desk(A, "a", State::Up), desk(B, "b", State::Down)]], vec![]);
    let mut note = Note::default();
    assert_eq!(hold_for_restart(&m, &mut note, &d.note()).unwrap(), None);
    assert_eq!(*m.calls.borrow(), ["stop adapter"]);
    assert_eq!(
        d.read(),
        Note { restart_owed: true, expected: BTreeSet::from([A.into()]), ..Note::default() },
        "never the stopped desk"
    );
}

#[test]
fn a_start_that_begins_after_the_first_look_puts_the_restart_off_and_it_stays_owed() {
    let d = Dir::new();
    let calm = vec![desk(A, "a", State::Up)];
    let m = fake(vec![calm.clone(), vec![desk(A, "a", State::Unfinished)]], vec![]);
    let mut note = Note::default();
    assert!(hold_for_restart(&m, &mut note, &d.note()).unwrap().is_some());
    assert_eq!(*m.calls.borrow(), ["stop adapter", "start adapter"]);
    assert_eq!(d.read(), Note { restart_owed: true, ..Note::default() });
    // Work seen at the first look: the adapter, which may be doing it, is left alone.
    let m = fake(vec![calm], vec![]);
    *m.work.borrow_mut() = vec![Work::Held(vec![lock("a", "admin", "held")])];
    assert!(hold_for_restart(&m, &mut note, &d.note()).unwrap().is_some());
    assert!(m.calls.borrow().is_empty());
}

#[test]
fn a_desk_already_lost_does_not_keep_every_later_release_off_the_machine() {
    let lost = Told { stuck: BTreeSet::from([B.into()]), ..Told::default() };
    let there = vec![desk(A, "a", State::Up), desk(B, "b", State::Unfinished)];
    let m = fake(vec![there.clone()], vec![Some(lost.clone())]);
    *m.work.borrow_mut() = vec![Work::Held(vec![lock("b", "admin", "unknown")])];
    check_before_changes(&m).unwrap();
    let d = Dir::new();
    let mut note = Note::default();
    assert_eq!(hold_for_restart(&m, &mut note, &d.note()).unwrap(), None);
    assert_eq!(note.expected, BTreeSet::from([A.to_string()]));
    // Work on any other desk, and any other desk's start, still stop it.
    *m.work.borrow_mut() = vec![Work::Held(vec![lock("a", "job", "held")])];
    assert!(check_before_changes(&m).is_err());
    let m = fake(vec![vec![desk(A, "a", State::Unfinished), there[1].clone()]], vec![Some(lost)]);
    assert!(check_before_changes(&m).is_err());
}

fn expecting(ids: &[&str]) -> Note {
    Note { restart_owed: false, expected: ids.iter().map(|s| s.to_string()).collect(), ..Note::default() }
}

#[test]
fn every_desk_that_comes_back_leaves_nothing_to_say() {
    let d = Dir::new();
    let (a, b) = (|s| desk(A, "a", s), |s| desk(B, "b", s));
    let m = fake(
        vec![
            vec![a(State::Down), b(State::Down)],
            vec![a(State::Unfinished), b(State::Down)],
            vec![a(State::Up), b(State::Unfinished)],
            vec![a(State::Up), b(State::Up)],
        ],
        vec![None, None, Some(Told { swept: false, ..swept(&[A]) }), Some(swept(&[A, B]))],
    );
    let mut note = expecting(&[A, B]);
    note.write(&d.note()).unwrap();
    assert_eq!(after_restart(&m, &mut note, &d.note(), SHORT).unwrap(), Vec::<String>::new());
    assert!(!d.note().exists(), "nothing is left to remember");
}

#[test]
fn a_desk_that_does_not_come_back_is_named_by_this_install_and_the_next() {
    let d = Dir::new();
    let down = vec![desk(A, "a", State::Down)];
    let mut note = expecting(&[A]);
    let m = fake(vec![down.clone()], vec![Some(Told::default())]);
    let said = after_restart(&m, &mut note, &d.note(), SHORT).unwrap();
    assert!(said.len() == 1 && said[0].contains("has not come back"), "{said:?}");
    let m2 = fake(vec![vec![desk(A, "a", State::Unfinished)]], vec![Some(Told::default())]);
    let said = after_restart(&m2, &mut note, &d.note(), SHORT).unwrap();
    assert!(said.len() == 1 && said[0].contains("still starting. Do not restart"), "{said:?}");
    let mut again = d.read();
    assert_eq!(after_restart(&m, &mut again, &d.note(), NOT_RESTARTED).unwrap().len(), 1, "the next install");
    // Started by a person since: Docker shows it up, the log of the gateway's first round never named it.
    let round = Told { swept: true, ..Told::default() };
    let m = fake(vec![vec![desk(A, "a", State::Up)]], vec![Some(round)]);
    assert!(after_restart(&m, &mut again, &d.note(), NOT_RESTARTED).unwrap().is_empty());
    assert!(!d.note().exists());
}

#[test]
fn a_desk_the_gateway_refuses_is_named_with_or_without_a_note_and_never_waited_for() {
    let d = Dir::new();
    let told = Told { stuck: BTreeSet::from([A.into()]), ..Told::default() };
    let m = fake(vec![vec![desk(A, "a", State::Down)]], vec![Some(told)]);
    for mut note in [Note::default(), expecting(&[A])] {
        let begun = Instant::now();
        let long = Wait { patience: Duration::from_secs(60), quiet: Duration::ZERO };
        let said = after_restart(&m, &mut note, &d.note(), long).unwrap();
        assert!(said.len() == 1 && said[0].contains("a is not usable"), "{said:?}");
        assert!(begun.elapsed() < Duration::from_secs(5));
    }
}

#[test]
fn a_desk_left_running_by_a_killed_gateway_is_not_back_until_the_new_one_took_it_over() {
    let d = Dir::new();
    let mut note = expecting(&[A]);
    let m = fake(vec![vec![desk(A, "a", State::Up)]], vec![Some(Told::default())]);
    assert_eq!(after_restart(&m, &mut note, &d.note(), SHORT).unwrap().len(), 1);
}

#[test]
fn a_deleted_desk_and_one_stopped_after_it_came_back_are_not_missing() {
    let d = Dir::new();
    let mut note = expecting(&[A, B]);
    let m = fake(vec![vec![desk(A, "a", State::Down)]], vec![Some(swept(&[A]))]);
    assert!(after_restart(&m, &mut note, &d.note(), SHORT).unwrap().is_empty());
    assert!(not_running(&[desk(A, "a", State::Down)]).unwrap().contains(": a."));
    assert_eq!(not_running(&[desk(A, "a", State::Up)]), None);
}

#[test]
fn a_note_that_cannot_be_trusted_stops_install_instead_of_forgetting_a_desk() {
    let d = Dir::new();
    let me = rustix::process::geteuid().as_raw();
    assert_eq!(d.read(), Note::default());
    std::fs::write(d.note(), "{").unwrap();
    assert!(Note::read(&d.note(), me).is_err());
    expecting(&[A]).write(&d.note()).unwrap();
    assert!(Note::read(&d.note(), me + 1).is_err(), "someone else's file");
    std::fs::remove_file(d.note()).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", d.note()).unwrap();
    assert!(Note::read(&d.note(), me).is_err());
}

fn ran(at: &str) -> Option<Told> {
    Some(Told { at: at.into(), swept: true, ..Told::default() })
}
const BACK: [&str; 2] = ["stop adapter", "start adapter"];

#[test]
fn removing_the_hook_looks_again_with_the_adapter_stopped_and_before_any_change() {
    let d = Dir::new();
    let down = vec![desk(A, "a", State::Down)];
    for (now, held) in
        [(State::Up, vec![]), (State::Unfinished, vec![]), (State::Down, vec![lock("a", "admin", "held")])]
    {
        // Stopped at the first look; its start ends, or begins, before the second.
        let m = fake(vec![down.clone(), vec![desk(A, "a", now)]], vec![ran("t1")]);
        *m.work.borrow_mut() = vec![Work::Held(vec![]), Work::Held(held)];
        let mut note = Note::default();
        let e = before_hook_removal(&m, &mut note, &d.note()).unwrap_err();
        assert!(e.reason.ends_with("Nothing was changed"), "{e}");
        assert_eq!(*m.calls.borrow(), BACK, "the gateway never stopped: {now:?}");
        assert_eq!((note, d.note().exists()), (Note::default(), false), "nothing is owed");
    }
    let m = fake(vec![vec![desk(A, "a", State::Up)]], vec![ran("t1")]);
    assert!(before_hook_removal(&m, &mut Note::default(), &d.note()).is_err());
    assert!(m.calls.borrow().is_empty(), "refused at the first look");
}

#[test]
fn a_desk_started_past_the_adapter_or_a_gateway_that_will_not_stop_puts_everything_back() {
    let d = Dir::new();
    let down = || vec![vec![desk(A, "a", State::Down)]];
    let late = Fake { late_start: true, ..fake(down(), vec![ran("t1")]) };
    let stays = Fake { stop_fails: true, ..fake(down(), vec![ran("t1")]) };
    // A log that does not say is no proof that nothing ran.
    let silent = fake(down(), vec![None]);
    // Killed before it could stop the desk, or say so.
    let up = vec![desk(A, "a", State::Up)];
    let killed = fake(vec![down().remove(0), down().remove(0), up], vec![ran("t1")]);
    for m in [late, stays, silent, killed] {
        let mut note = Note::default();
        before_hook_removal(&m, &mut note, &d.note()).unwrap_err();
        assert_eq!(*m.calls.borrow(), ["stop adapter", "stop gateway", "start gateway", "start adapter"]);
        assert_eq!((note, d.note().exists()), (Note::default(), false));
    }
}

#[test]
fn an_interrupted_hook_removal_keeps_its_rule_until_a_gateway_runs_without_the_hook() {
    let d = Dir::new();
    let down = vec![desk(A, "a", State::Down)];
    let m = fake(vec![down.clone()], vec![ran("t1")]);
    let mut note = Note::default();
    before_hook_removal(&m, &mut note, &d.note()).unwrap();
    assert_eq!(*m.calls.borrow(), ["stop adapter", "stop gateway"], "stopped until the install ends");
    let owed = d.read();
    assert_eq!(owed.hook_off, Some(HookOff { stopped: Some("t1".into()) }));

    // The next install, with the gateway as this one left it, goes on.
    let mut again = owed.clone();
    before_hook_removal(&m, &mut again, &d.note()).unwrap();
    // A gateway that ran since, and is down again, took its desks down with it: Docker's word is not enough.
    let ran_since = Fake { gateway_down: Cell::new(true), ..fake(vec![down.clone()], vec![ran("t2")]) };
    assert!(before_hook_removal(&ran_since, &mut owed.clone(), &d.note())
        .unwrap_err()
        .reason
        .contains("--step-hook on"));
    let first = Fake { gateway_down: Cell::new(true), ..fake(vec![down], vec![ran("t1")]) };
    assert!(before_hook_removal(&first, &mut Note::default(), &d.note()).is_err(), "nor without an earlier stop");
    let empty = Fake { gateway_down: Cell::new(true), ..fake(vec![vec![]], vec![None]) };
    before_hook_removal(&empty, &mut Note::default(), &d.note()).unwrap();

    // Someone started the gateway meanwhile, and a desk runs: the restart is put off, and stays strict.
    let up = fake(vec![vec![desk(A, "a", State::Up)]], vec![ran("t2")]);
    let mut late = owed.clone();
    let why = hold_for_restart(&up, &mut late, &d.note()).unwrap().unwrap();
    assert!(why.contains("the step hook is not removed while a desk runs"), "{why}");
    assert!(d.read().hook_off.is_some() && d.read().restart_owed);
    // The same desk, in an install that keeps the hook, is an ordinary restart.
    assert_eq!(hold_for_restart(&up, &mut Note::default(), &d.note()).unwrap(), None);
}

#[test]
fn a_desk_that_starts_on_a_gateway_that_just_lost_the_hook_is_named() {
    let d = Dir::new();
    let m = fake(vec![vec![desk(A, "a", State::Unfinished)]], vec![ran("t2")]);
    let mut note = Note { hook_off: Some(HookOff::default()), ..Note::default() };
    let said = after_restart(&m, &mut note, &d.note(), SHORT).unwrap();
    assert!(said.len() == 1 && said[0].contains("still starting"), "{said:?}");
}

#[test]
fn a_start_that_docker_does_not_show_yet_stops_a_restart() {
    let down = [desk(B, "b", State::Down)];
    assert!(unsafe_now(&down, &Work::Held(vec![lock("b", "admin", "held")])).is_some());
}

#[test]
fn the_log_says_when_the_gateway_started_and_whether_it_ended_a_desk() {
    let ended = "INFO openshell_server::compute: Sandbox shutdown stop sweep complete stopped=1 failed=0";
    let told = since_last_start(&log(&[START, ended, START])).unwrap();
    assert!(!told.ended_desks && told.at == "2026-01-02T03:04:05.678901Z", "{told:?}");
    assert!(since_last_start(&log(&[START, ended])).unwrap().ended_desks);
}

#[test]
fn install_asks_before_its_first_change() {
    use crate::install::{before_root_step, Hook};
    let d = Dir::new();
    let ask = |hook, ahead, m: &Fake| before_root_step(hook, ahead, m, &mut Note::default(), &d.note());
    let up = || fake(vec![vec![desk(A, "a", State::Up)]], vec![ran("t1")]);
    // A running desk stops the removal of the hook, also when nothing else would restart the gateway.
    for ahead in [true, false] {
        let m = up();
        assert!(ask(Hook::Removed, ahead, &m).is_err());
        assert!(m.calls.borrow().is_empty() && !d.note().exists());
    }
    // The same desk does not stop an ordinary restart, and nothing is stopped for one here.
    for hook in [Hook::There, Hook::Never] {
        let m = up();
        ask(hook, true, &m).unwrap();
        assert!(m.calls.borrow().is_empty());
        let starting = fake(vec![vec![desk(A, "a", State::Unfinished)]], vec![ran("t1")]);
        assert!(ask(hook, true, &starting).is_err());
        ask(hook, false, &starting).unwrap();
    }
    // Every desk stopped: the removal goes on, with the gateway stopped before anything changes.
    let m = fake(vec![vec![desk(A, "a", State::Down)]], vec![ran("t1")]);
    ask(Hook::Removed, true, &m).unwrap();
    assert_eq!(*m.calls.borrow(), ["stop adapter", "stop gateway"]);
}
