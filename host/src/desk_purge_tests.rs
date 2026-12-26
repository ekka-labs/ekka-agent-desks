use super::*;
use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};

const GW: &str = "ekka-desks";

/// A Docker that holds what a test gives it, answers lists by label, and fails where the test says.
#[derive(Default)]
struct Engine {
    containers: Vec<Value>,
    volumes: Vec<Value>,
    warning: bool,
    /// A name whose removal is refused, and one whose removal is accepted and does nothing.
    refuses: String,
    keeps: String,
    /// Every `DELETE`, in order.
    deleted: Vec<String>,
}

/// What a test changes in an engine, and its name.
type Put = (&'static str, fn(&mut Engine));

struct Rig(tempfile::TempDir, Arc<Mutex<Engine>>);

fn rig(e: Engine) -> Rig {
    let d = tempfile::tempdir().unwrap();
    let l = std::os::unix::net::UnixListener::bind(d.path().join("docker.sock")).unwrap();
    let engine = Arc::new(Mutex::new(e));
    let e = engine.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut line = String::new();
            BufReader::new(s.try_clone().unwrap()).read_line(&mut line).unwrap();
            let (status, body) = answer(&mut e.lock().unwrap(), &line);
            let length = if status == 204 { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
            let _ = write!(s, "HTTP/1.1 {status} x\r\n{length}Connection: close\r\n\r\n{body}");
        }
    });
    Rig(d, engine)
}

fn answer(e: &mut Engine, line: &str) -> (u16, String) {
    let mut words = line.split(' ');
    let (method, path) = (words.next().unwrap(), words.next().unwrap());
    let has = |row: &&Value| {
        let labels = row["Labels"].as_object();
        labels.is_some_and(|l| {
            l.iter().any(|(k, v)| v == GW && path.contains(&crate::http1::query_escape(&format!("\"{k}={GW}\""))))
        })
    };
    if method == "GET" && path.contains("/containers/json") {
        return (200, json!(e.containers.iter().filter(has).collect::<Vec<_>>()).to_string());
    }
    if method == "GET" {
        let rows: Vec<_> = e.volumes.iter().filter(has).collect();
        let warnings = if e.warning { json!(["a volume driver did not answer"]) } else { Value::Null };
        // Docker writes an empty list as null.
        let rows = if rows.is_empty() { Value::Null } else { json!(rows) };
        return (200, json!({"Volumes": rows, "Warnings": warnings}).to_string());
    }
    let name = path.rsplit('/').next().unwrap().split('?').next().unwrap().to_string();
    e.deleted.push(name.clone());
    if name == e.refuses {
        return (409, json!({"message": "in use"}).to_string());
    }
    if name != e.keeps {
        e.containers.retain(|c| c["Id"] != name.as_str());
        e.volumes.retain(|v| v["Name"] != name.as_str());
    }
    (204, String::new())
}

impl Rig {
    fn remove(&self) -> Result<Found> {
        remove_within(&Docker::new(&self.0.path().join("docker.sock")), GW, Duration::from_millis(50))
    }
    fn deleted(&self) -> Vec<String> {
        self.1.lock().unwrap().deleted.clone()
    }
}

fn labels(desk: &str) -> Value {
    json!({LABEL_GATEWAY: GW, LABEL_MANAGED_BY: "openshell", LABEL_ID: desk})
}
fn two_desks() -> Engine {
    Engine {
        containers: vec![
            json!({"Id": "c1", "Labels": labels("d1")}),
            json!({"Id": "c1s", "Labels": labels("d1")}),
            json!({"Id": "c2", "Labels": labels("d2")}),
            json!({"Id": "theirs", "Labels": {"app": "shop"}}),
            json!({"Id": "other-gateway", "Labels": {LABEL_GATEWAY: "another", LABEL_MANAGED_BY: "openshell", LABEL_ID: "x"}}),
        ],
        volumes: vec![
            json!({"Name": "v1", "Labels": labels("d1")}),
            json!({"Name": "v2", "Labels": labels("d2")}),
            json!({"Name": "their-data", "Labels": null}),
        ],
        ..Engine::default()
    }
}

#[test]
fn every_desk_goes_containers_first_and_nothing_else() {
    let r = rig(two_desks());
    let found = r.remove().unwrap();
    assert_eq!(found.counts(), "2 desks (3 containers, 2 volumes)");
    assert_eq!(r.deleted(), ["c1", "c1s", "c2", "v1", "v2"]);
    let e = r.1.lock().unwrap();
    assert_eq!((e.containers.len(), e.volumes.len()), (2, 1), "what is not ours stays");
    drop(e);
    assert!(r.remove().unwrap().is_empty(), "and a verified nothing is not an error");
}

#[test]
fn a_list_that_may_be_short_or_names_no_owner_stops_before_anything_is_removed() {
    let broken: [Put; 7] = [
        ("a warning", |e| e.warning = true),
        ("a volume without a name", |e| e.volumes.push(json!({"Labels": labels("d3")}))),
        ("a container without an id", |e| e.containers.push(json!({"Id": "", "Labels": labels("d3")}))),
        ("a name that is a path", |e| e.volumes.push(json!({"Name": "../x", "Labels": labels("d3")}))),
        ("a volume of no desk", |e| {
            e.volumes.push(json!({"Name": "v3", "Labels": {LABEL_GATEWAY: GW, LABEL_MANAGED_BY: "openshell"}}))
        }),
        ("a container OpenShell did not make", |e| {
            e.containers.push(json!({"Id": "c3", "Labels": {LABEL_GATEWAY: GW, LABEL_ID: "d3"}}))
        }),
        ("the older label alone", |e| e.volumes.push(json!({"Name": "v3", "Labels": {LABEL_GATEWAY_BEFORE: GW}}))),
    ];
    for (what, put) in broken {
        let mut e = two_desks();
        put(&mut e);
        let r = rig(e);
        assert!(r.remove().is_err(), "{what}");
        assert!(r.deleted().is_empty(), "{what}: {:?}", r.deleted());
    }
}

#[test]
fn a_removal_that_fails_or_does_nothing_is_an_error_and_the_next_one_finishes_it() {
    let put: [Put; 3] = [
        ("refused container", |e| e.refuses = "c1s".into()),
        ("refused volume", |e| e.refuses = "v2".into()),
        ("accepted and still there", |e| e.keeps = "v1".into()),
    ];
    for (what, put) in put {
        let mut e = two_desks();
        put(&mut e);
        let r = rig(e);
        assert!(r.remove().is_err(), "{what}");
        {
            let mut e = r.1.lock().unwrap();
            (e.refuses, e.keeps) = (String::new(), String::new());
        }
        assert!(!r.remove().unwrap().is_empty(), "{what}");
        assert!(r.remove().unwrap().is_empty(), "{what}");
    }
}

#[test]
fn the_older_label_counts_when_the_rest_proves_a_desk() {
    let mut e = two_desks();
    e.volumes.push(
        json!({"Name": "old", "Labels": {LABEL_GATEWAY_BEFORE: GW, LABEL_MANAGED_BY: "openshell", LABEL_ID: "d0"}}),
    );
    assert_eq!(rig(e).remove().unwrap().counts(), "3 desks (3 containers, 3 volumes)");
}

#[test]
fn no_docker_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    assert!(inventory(&Docker::new(&d.path().join("none.sock")), GW).is_err());
}
