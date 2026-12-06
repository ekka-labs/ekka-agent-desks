//! The provider profiles this host puts in the gateway: the ones this release ships (`kit::PROVIDERS`), and an
//! organization's own, from the YAML files an administrator puts in `ORG_DIR`.
//!
//! An organization's file becomes the same protobuf JSON a shipped profile is kept in, field for field as OpenShell's
//! own profile reader makes it (`json_of`; a test reproduces every shipped profile's JSON from its YAML byte for
//! byte). Then both kinds go the same way: the same checks (`check`), the same ceiling record, and the same import at
//! the gateway's setup. Only what a profile needs is read: a field this server does not read is refused by name,
//! never skipped, so a misspelt `enforcement` can never leave an endpoint audit-only.
//!
//! The folder and every file are root's, writable by nobody else, readable by everyone (the `ekka` service user
//! reads them at setup), and read without following a link. A name that is a shipped profile's is refused: a
//! shipped profile cannot be replaced. One file that is not right refuses them all, by name, before anything is
//! changed.

use std::collections::BTreeSet;
use std::path::Path;

use rustix::fs::{fstat, Dir, FileType};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::bootstrap::ProviderProfile;
use crate::error::{refused, Result};
use crate::fsx::{self, mode_bits, Walk};
use crate::kit;
use crate::yaml::Yaml;

/// Where an organization's own profiles are, one `<name>.yaml` each, by the real path (on a Mac `/etc` is a link).
#[cfg(target_os = "linux")]
pub const ORG_DIR: &str = "/etc/ekka-desk-host/profiles";
#[cfg(target_os = "macos")]
pub const ORG_DIR: &str = "/private/etc/ekka-desk-host/profiles";

/// The most organization profiles one server takes, and the largest file read.
pub const MAX_ORG_PROFILES: usize = 32;
pub const MAX_FILE: u64 = 64 * 1024;

/// An organization profile, read and checked.
#[derive(Debug, Clone, PartialEq)]
pub struct OrgProfile {
    pub name: String,
    /// The SHA-256 of the file as it was read, as `sha256sum` prints it.
    pub sha256: String,
    /// Its protobuf JSON, as the gateway takes it.
    pub definition: Value,
}

/// Where an organization profile stands at the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgState {
    /// At the gateway exactly as its file.
    Loaded,
    /// At the gateway by this name, but not as its file: the file changed after it was loaded, or the gateway holds a
    /// profile of its own by this name.
    Differs,
    /// Its file is gone, and it is still at the gateway: setup removes it once no provider is made from it.
    Leaving,
    /// Not seen at the gateway as its file yet: setup has not run since the file came, or stopped before it read the
    /// profiles back.
    Waiting,
}

impl OrgState {
    /// As `status` says it.
    pub fn word(self) -> &'static str {
        match self {
            OrgState::Loaded => "loaded",
            OrgState::Differs => "differs from its file at the gateway",
            OrgState::Leaving => "its file is gone, still at the gateway",
            OrgState::Waiting => "waiting for install and setup",
        }
    }
}

/// An organization profile by name, the SHA-256 of its file, and where it stands at the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgRecord {
    pub name: String,
    pub sha256: String,
    pub state: OrgState,
}

impl OrgProfile {
    pub fn record(&self, state: OrgState) -> OrgRecord {
        OrgRecord { name: self.name.clone(), sha256: self.sha256.clone(), state }
    }
}

/// The organization's profiles as `status` shows them: each file in the folder (`folder`), and each one the last
/// setup left at the gateway (`recorded`) whose file is gone. Sorted by name.
pub fn shown(folder: &[OrgProfile], recorded: &[OrgRecord]) -> Vec<OrgRecord> {
    let mut out: Vec<OrgRecord> = folder
        .iter()
        .map(|f| {
            let state = match recorded.iter().find(|r| r.name == f.name) {
                Some(r) if r.state == OrgState::Loaded && r.sha256 == f.sha256 => OrgState::Loaded,
                Some(r) if r.state == OrgState::Differs => OrgState::Differs,
                _ => OrgState::Waiting,
            };
            f.record(state)
        })
        .collect();
    out.extend(
        recorded
            .iter()
            .filter(|r| !folder.iter().any(|f| f.name == r.name))
            .map(|r| OrgRecord { state: OrgState::Leaving, ..r.clone() }),
    );
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// A profile name the runner accepts: what a file is called, less `.yaml`.
pub fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_builtin(name: &str) -> bool {
    kit::PROVIDERS.iter().any(|p| p.name == name)
}

/// The protocols OpenShell inspects whose rules this server reads; `tcp` (or none) passes a connection through
/// uninspected, so it may carry no rules at all.
const INSPECTED: [&str; 2] = ["rest", "graphql"];

/// The rules every profile this host loads keeps, shipped or the organization's, so the gateway enforces no less than
/// the file reads: its id is its name; it names the programs that may use it; and every endpoint
/// - is enforced (an endpoint that only audits lets its traffic through, and OpenShell then refuses every desk whose
///   profile enforces the same host);
/// - names one host the desks' limits can hold, and a port;
/// - is inspected (`rest` or `graphql`) whenever it names access, rules or deny rules, since an uninspected endpoint
///   reads none of them; is `tcp` or names no protocol otherwise;
/// - names access or rules when inspected, never both (OpenShell takes them as one or the other);
/// - leaves `tls` out (`skip` relays the connection without inspection, so its rules would not apply);
/// - names, in every rule and deny rule, what it matches, and only what its protocol's matching reads: a method and a
///   path for `rest`; an operation type, and at most an operation name and fields, for `graphql`.
///
/// Returns the hosts, sorted, each once.
pub fn check(name: &str, definition: &Value) -> std::result::Result<Vec<String>, String> {
    if definition["id"] != name {
        return Err(format!("its id is {}, not {name}: a profile's id is its file's name", definition["id"]));
    }
    if definition["binaries"].as_array().is_none_or(Vec::is_empty) {
        return Err("it names no binaries: name the programs that may use it".into());
    }
    let mut hosts = BTreeSet::new();
    for (i, e) in definition["endpoints"].as_array().into_iter().flatten().enumerate() {
        let at = format!("endpoints[{i}]");
        if e["enforcement"] != "NETWORK_ENFORCEMENT_MODE_ENFORCE" {
            return Err(format!(
                "{at} is not `enforcement: enforce`; an endpoint that only audits lets its traffic through, and \
                 OpenShell then refuses every desk whose profile enforces the same host"
            ));
        }
        let host = e["host"].as_str().unwrap_or_default();
        if !crate::records::is_host(host) {
            return Err(format!(
                "{at} names {host:?}, not one host the desks' limits can hold (lowercase letters, digits, dots and \
                 hyphens, no pattern)"
            ));
        }
        if e["port"].as_u64().unwrap_or(0) == 0 && e["ports"].as_array().is_none_or(Vec::is_empty) {
            return Err(format!("{at} names no port"));
        }
        if e.get("tls").is_some() {
            return Err(format!(
                "{at} sets tls; skip relays the connection without inspection, so no rule would apply: leave tls out"
            ));
        }
        let protocol = e["protocol"].as_str().unwrap_or_default();
        let inspected = INSPECTED.contains(&protocol);
        if !inspected && !matches!(protocol, "" | "tcp") {
            return Err(format!("{at} has protocol {protocol:?}; this server reads rest, graphql or tcp"));
        }
        let access = e.get("access").is_some();
        let rules = e["rules"].as_array().map(Vec::as_slice).unwrap_or_default();
        let deny = e["denyRules"].as_array().map(Vec::as_slice).unwrap_or_default();
        if !inspected && (access || !rules.is_empty() || !deny.is_empty()) {
            return Err(format!(
                "{at} names access or rules, but its protocol is {}; an uninspected endpoint reads no rule, so it \
                 would allow every request: use rest or graphql",
                if protocol.is_empty() { "not named" } else { protocol }
            ));
        }
        let both = access && !rules.is_empty();
        let neither = !access && rules.is_empty();
        if inspected && (both || neither) {
            return Err(format!(
                "{at} must name access or rules, and only one of them (OpenShell takes them as one or the other)"
            ));
        }
        // What each protocol's matching reads: a rule naming anything else would be enforced as if it did not.
        let (needs, reads): (&[&str], &[&str]) = match protocol {
            "rest" => (&["method", "path"], &["method", "path"]),
            _ => (&["operationType"], &["operationType", "operationName", "fields"]),
        };
        let matches = |m: &Value, what: String| -> std::result::Result<(), String> {
            let named = |k: &&str| m[*k].as_str().is_some_and(|v| !v.is_empty());
            if !needs.iter().all(named) {
                return Err(format!(
                    "{what} must name what it matches: {} for {protocol}",
                    if protocol == "rest" { "a method and a path" } else { "an operation type" }
                ));
            }
            if let Some(k) = m.as_object().into_iter().flat_map(|o| o.keys()).find(|k| !reads.contains(&k.as_str())) {
                return Err(format!("{what} names {k}, which {protocol} matching does not read; leave it out"));
            }
            Ok(())
        };
        for (j, r) in rules.iter().enumerate() {
            matches(&r["allow"], format!("{at}.rules[{j}].allow"))?;
        }
        for (j, d) in deny.iter().enumerate() {
            matches(d, format!("{at}.deny_rules[{j}]"))?;
        }
        hosts.insert(host.to_string());
    }
    Ok(hosts.into_iter().collect())
}

/// The profiles this release ships, from their reviewed JSON, each checked.
pub fn builtins() -> std::result::Result<Vec<ProviderProfile>, String> {
    kit::PROVIDERS
        .iter()
        .map(|p| {
            let definition: Value =
                serde_json::from_str(p.json).map_err(|e| format!("the {} profile is not JSON: {e}", p.name))?;
            check(p.name, &definition).map_err(|why| format!("the {} profile: {why}", p.name))?;
            Ok(ProviderProfile { name: p.name.to_string(), definition, source: None })
        })
        .collect()
}

/// Every profile this host puts in the gateway: the shipped ones, then the organization's.
pub fn all(org: &[OrgProfile]) -> std::result::Result<Vec<ProviderProfile>, String> {
    let mut out = builtins()?;
    out.extend(org.iter().map(|o| ProviderProfile {
        name: o.name.clone(),
        definition: o.definition.clone(),
        source: None,
    }));
    Ok(out)
}

/// A profile file's text as the gateway's protobuf JSON, checked against OpenShell v0.1.9's own definition (a field
/// it does not have is refused), with what is left out when it is empty left out.
pub fn from_yaml(text: &str) -> std::result::Result<Value, String> {
    let m = message(text)?;
    crate::gateway_grpc::canonical(m)
}

fn message(text: &str) -> std::result::Result<prost_reflect::DynamicMessage, String> {
    let tree = crate::yaml::parse(text)?;
    let json = json_of(&tree)?;
    let descriptor = crate::gateway_grpc::profile_descriptor().map_err(|e| e.reason)?;
    crate::gateway_grpc::profile_message(&descriptor, &json)
}

/// The organization's profiles in `dir`, reached from `top` through folders `root` owns that nobody else may write
/// and that are never links. A missing folder holds none. Refused, naming the file, when any one is not right.
pub fn read_org(top: &Path, dir: &Path, root: u32) -> Result<Vec<OrgProfile>> {
    let nothing = "nothing was changed";
    let fd = match fsx::walk_trusted(dir, top, root, None) {
        Ok(Walk::Found(fd, _)) => fd,
        Ok(Walk::Missing(_)) => return Ok(Vec::new()),
        Err(e) => return Err(refused(format!("the organization's profiles: {}; {nothing}", e.reason))),
    };
    let st = fstat(&fd).map_err(|e| refused(format!("reading {}: {e}; {nothing}", dir.display())))?;
    if mode_bits(st.st_mode) & 0o005 != 0o005 {
        return Err(refused(format!(
            "{} is mode {:o}: the ekka service user reads it at setup, so it must be 0755; {nothing}",
            dir.display(),
            mode_bits(st.st_mode)
        )));
    }
    let mut files = Vec::new();
    let mut entries = Dir::read_from(&fd).map_err(|e| refused(format!("listing {}: {e}; {nothing}", dir.display())))?;
    let mut seen = 0;
    while let Some(entry) = entries.read() {
        let entry = entry.map_err(|e| refused(format!("listing {}: {e}; {nothing}", dir.display())))?;
        seen += 1;
        if seen > 4096 {
            return Err(refused(format!("{} holds more than 4096 entries; {nothing}", dir.display())));
        }
        let Ok(file) = std::str::from_utf8(entry.file_name().to_bytes()) else { continue };
        if file.starts_with('.') {
            continue;
        }
        if file.ends_with(".yml") {
            return Err(refused(format!(
                "{}/{file}: a profile's file ends in .yaml, not .yml; rename it. Nothing was changed",
                dir.display()
            )));
        }
        if file.ends_with(".yaml") {
            files.push(file.to_string());
        }
    }
    if files.len() > MAX_ORG_PROFILES {
        return Err(refused(format!(
            "{} holds {} profiles; at most {MAX_ORG_PROFILES} are read. {nothing}",
            dir.display(),
            files.len()
        )));
    }
    files.sort();
    let mut out = Vec::new();
    for file in files {
        let name = file.strip_suffix(".yaml").unwrap_or_default().to_string();
        let bad = |why: String| refused(format!("{}/{file}: {why}. Nothing was changed", dir.display()));
        if !is_name(&name) {
            return Err(bad(
                "a profile's name is 1 to 63 lowercase letters, digits, dots, underscores and hyphens, starting with \
                 a letter or digit"
                    .into(),
            ));
        }
        if is_builtin(&name) {
            return Err(bad(format!(
                "{name} is a profile this release ships, and it cannot be replaced; give the file another name"
            )));
        }
        let f = fsx::open_file_at(&fd, &file).map_err(|e| bad(e.reason))?.ok_or_else(|| bad("it went away".into()))?;
        let st = fstat(&f).map_err(|e| bad(format!("reading it: {e}")))?;
        let regular = FileType::from_raw_mode(st.st_mode) == FileType::RegularFile;
        if let Some(why) = file_problem(regular, st.st_uid, mode_bits(st.st_mode), root) {
            return Err(bad(why));
        }
        if let Some(why) = crate::acl::unsafe_grant(&f, crate::acl::Guard::Writes).map_err(|e| bad(e.reason))? {
            return Err(bad(why));
        }
        let bytes = fsx::read_regular(f, &file, MAX_FILE).map_err(|e| bad(e.reason))?;
        let text = std::str::from_utf8(&bytes).map_err(|_| bad("it is not UTF-8 text".into()))?;
        let definition = from_yaml(text).map_err(bad)?;
        check(&name, &definition).map_err(bad)?;
        out.push(OrgProfile { name, sha256: crate::util::sha256_hex(&bytes), definition });
    }
    Ok(out)
}

/// Why a profile file, as found (a regular file or not, its owner, its mode), must not be read; `None` when it may.
fn file_problem(regular: bool, uid: u32, mode: u32, root: u32) -> Option<String> {
    if !regular {
        return Some("it is not a regular file".into());
    }
    if uid != root {
        return Some(format!("it is owned by uid {uid}, not root"));
    }
    if mode & 0o022 != 0 {
        return Some(format!("users other than root can change it (mode {mode:o}); make it 0644"));
    }
    if mode & 0o004 == 0 {
        return Some(format!("the ekka service user cannot read it (mode {mode:o}); make it 0644"));
    }
    None
}

// From here: a profile file as OpenShell's reader takes it (its `ProviderTypeProfile`), as protobuf JSON. Only the
// fields a profile here needs are read; anything else is refused by its place in the file.

type Obj = Map<String, Value>;

fn fields<'a>(v: &'a Yaml, at: &str) -> std::result::Result<&'a [(String, Yaml)], String> {
    match v {
        Yaml::Map(m) => Ok(m),
        _ => Err(format!("{at} must be `name: value` lines")),
    }
}

fn text(v: &Yaml, at: &str) -> std::result::Result<String, String> {
    match v {
        Yaml::Str(s) => Ok(s.clone()),
        _ => Err(format!("{at} must be text (in quotes if it looks like a number)")),
    }
}

fn flag(v: &Yaml, at: &str) -> std::result::Result<bool, String> {
    match v {
        Yaml::Bool(b) => Ok(*b),
        _ => Err(format!("{at} must be true or false")),
    }
}

fn port(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    match v {
        Yaml::Int(n) if (1..=65535).contains(n) => Ok(json!(n)),
        _ => Err(format!("{at} must be a port, 1 to 65535")),
    }
}

fn list(
    v: &Yaml,
    at: &str,
    each: impl Fn(&Yaml, &str) -> std::result::Result<Value, String>,
) -> std::result::Result<Value, String> {
    match v {
        Yaml::List(items) => items.iter().enumerate().map(|(i, item)| each(item, &format!("{at}[{i}]"))).collect(),
        _ => Err(format!("{at} must be a list")),
    }
}

fn texts(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    list(v, at, |item, at| text(item, at).map(Value::String))
}

/// A list that must name something: OpenShell leaves an empty list out, and what a missing one means is wider (no
/// `fields` matches every field) or the gateway's default.
fn some(v: Value, at: &str) -> std::result::Result<Value, String> {
    if v.as_array().is_some_and(Vec::is_empty) {
        return Err(format!("{at} is an empty list; leave it out or name what it holds"));
    }
    Ok(v)
}

/// Text that must not be empty: an empty one is left out, and matches everything.
fn filled(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let t = text(v, at)?;
    if t.is_empty() {
        return Err(format!("{at} is empty; leave it out or name what it matches"));
    }
    Ok(Value::String(t))
}

fn not_read(at: &str, key: &str) -> String {
    let place = if at.is_empty() { key.to_string() } else { format!("{at}.{key}") };
    format!("{place} is not a field this server reads in a provider profile")
}

fn required(o: &Obj, key: &str, at: &str, yaml_key: &str) -> std::result::Result<(), String> {
    match o.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Ok(()),
        _ => Err(format!(
            "{} is required",
            if at.is_empty() { yaml_key.to_string() } else { format!("{at}.{yaml_key}") }
        )),
    }
}

/// The whole profile.
pub fn json_of(y: &Yaml) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    // OpenShell's own default when a profile names no category.
    let mut category = "PROVIDER_PROFILE_CATEGORY_OTHER";
    for (k, v) in fields(y, "the profile")? {
        let (key, value) = match k.as_str() {
            "id" => ("id", Value::String(text(v, k)?)),
            "display_name" => ("displayName", Value::String(text(v, k)?)),
            "description" => ("description", Value::String(text(v, k)?)),
            "category" => {
                category = category_of(&text(v, k)?)?;
                continue;
            }
            "inference_capable" => ("inferenceCapable", Value::Bool(flag(v, k)?)),
            "credentials" => ("credentials", list(v, k, credential)?),
            "discovery" => ("discovery", discovery(v, k)?),
            "endpoints" => ("endpoints", list(v, k, endpoint)?),
            "binaries" => ("binaries", some(list(v, k, binary)?, k)?),
            _ => return Err(not_read("", k)),
        };
        o.insert(key.into(), value);
    }
    required(&o, "id", "", "id")?;
    required(&o, "displayName", "", "display_name")?;
    o.insert("category".into(), category.into());
    Ok(Value::Object(o))
}

/// OpenShell's categories, as its reader takes them (any case, `-` for `_`).
fn category_of(raw: &str) -> std::result::Result<&'static str, String> {
    Ok(match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "" | "other" => "PROVIDER_PROFILE_CATEGORY_OTHER",
        "inference" => "PROVIDER_PROFILE_CATEGORY_INFERENCE",
        "agent" => "PROVIDER_PROFILE_CATEGORY_AGENT",
        "source_control" => "PROVIDER_PROFILE_CATEGORY_SOURCE_CONTROL",
        "messaging" => "PROVIDER_PROFILE_CATEGORY_MESSAGING",
        "data" => "PROVIDER_PROFILE_CATEGORY_DATA",
        "knowledge" => "PROVIDER_PROFILE_CATEGORY_KNOWLEDGE",
        _ => {
            return Err(format!(
                "category {raw} is not one of other, inference, agent, source_control, messaging, data, knowledge"
            ))
        }
    })
}

fn credential(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    for (k, v) in fields(v, at)? {
        let here = format!("{at}.{k}");
        let (key, value) = match k.as_str() {
            "name" => ("name", Value::String(text(v, &here)?)),
            "description" => ("description", Value::String(text(v, &here)?)),
            "env_vars" => ("envVars", texts(v, &here)?),
            "required" => ("required", Value::Bool(flag(v, &here)?)),
            "stable_placeholder" => ("stablePlaceholder", Value::Bool(flag(v, &here)?)),
            "auth_style" => ("authStyle", Value::String(text(v, &here)?)),
            "header_name" => ("headerName", Value::String(text(v, &here)?)),
            "query_param" => ("queryParam", Value::String(text(v, &here)?)),
            "path_template" => ("pathTemplate", Value::String(text(v, &here)?)),
            _ => return Err(not_read(at, k)),
        };
        o.insert(key.into(), value);
    }
    required(&o, "name", at, "name")?;
    Ok(Value::Object(o))
}

fn discovery(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    for (k, v) in fields(v, at)? {
        match k.as_str() {
            "credentials" => o.insert("credentials".into(), texts(v, &format!("{at}.{k}"))?),
            _ => return Err(not_read(at, k)),
        };
    }
    Ok(Value::Object(o))
}

fn endpoint(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    for (k, v) in fields(v, at)? {
        let here = format!("{at}.{k}");
        // Each of the three modes as OpenShell's policy reader spells it; an empty one is the same as none.
        let mode = |table: &[(&str, &'static str)], what: &str| -> std::result::Result<Option<Value>, String> {
            let raw = text(v, &here)?;
            if raw.is_empty() {
                return Ok(None);
            }
            table
                .iter()
                .find(|(yaml, _)| *yaml == raw)
                .map(|(_, proto)| Some(Value::String(proto.to_string())))
                .ok_or_else(|| format!("{here} {raw} is not {what}"))
        };
        let (key, value) = match k.as_str() {
            "host" => ("host", Value::String(text(v, &here)?)),
            "port" => ("port", port(v, &here)?),
            "ports" => ("ports", some(list(v, &here, port)?, &here)?),
            "path" => ("path", Value::String(text(v, &here)?)),
            "protocol" => ("protocol", Value::String(text(v, &here)?)),
            "tls" => match mode(&[("skip", "NETWORK_TLS_MODE_SKIP")], "skip (or leave tls out)")? {
                Some(m) => ("tls", m),
                None => continue,
            },
            "enforcement" => match mode(
                &[("enforce", "NETWORK_ENFORCEMENT_MODE_ENFORCE"), ("audit", "NETWORK_ENFORCEMENT_MODE_AUDIT")],
                "enforce or audit",
            )? {
                Some(m) => ("enforcement", m),
                None => continue,
            },
            "access" => match mode(
                &[
                    ("read-only", "NETWORK_ACCESS_PRESET_READ_ONLY"),
                    ("read-write", "NETWORK_ACCESS_PRESET_READ_WRITE"),
                    ("full", "NETWORK_ACCESS_PRESET_FULL"),
                ],
                "read-only, read-write or full",
            )? {
                Some(m) => ("access", m),
                None => continue,
            },
            "rules" => ("rules", some(list(v, &here, rule)?, &here)?),
            "deny_rules" => ("denyRules", some(list(v, &here, allow)?, &here)?),
            "allowed_ips" => ("allowedIps", texts(v, &here)?),
            "allow_encoded_slash" => ("allowEncodedSlash", Value::Bool(flag(v, &here)?)),
            "websocket_credential_rewrite" => ("websocketCredentialRewrite", Value::Bool(flag(v, &here)?)),
            "request_body_credential_rewrite" => ("requestBodyCredentialRewrite", Value::Bool(flag(v, &here)?)),
            _ => return Err(not_read(at, k)),
        };
        o.insert(key.into(), value);
    }
    required(&o, "host", at, "host")?;
    Ok(Value::Object(o))
}

fn rule(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    for (k, v) in fields(v, at)? {
        match k.as_str() {
            "allow" => o.insert("allow".into(), allow(v, &format!("{at}.allow"))?),
            _ => return Err(not_read(at, k)),
        };
    }
    if o.is_empty() {
        return Err(format!("{at} names no allow"));
    }
    Ok(Value::Object(o))
}

/// What one rule allows, or one deny rule refuses: the same fields.
fn allow(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let mut o = Obj::new();
    for (k, v) in fields(v, at)? {
        let here = format!("{at}.{k}");
        let (key, value) = match k.as_str() {
            "method" => ("method", filled(v, &here)?),
            "path" => ("path", filled(v, &here)?),
            "command" => ("command", filled(v, &here)?),
            "operation_type" => ("operationType", filled(v, &here)?),
            "operation_name" => ("operationName", filled(v, &here)?),
            "fields" => ("fields", some(list(v, &here, filled)?, &here)?),
            _ => return Err(not_read(at, k)),
        };
        o.insert(key.into(), value);
    }
    if o.is_empty() {
        return Err(format!("{at} names nothing to match; name a method and a path"));
    }
    Ok(Value::Object(o))
}

/// A program, by its path: `/usr/bin/git`, or `path: /usr/bin/git`.
fn binary(v: &Yaml, at: &str) -> std::result::Result<Value, String> {
    let path = match v {
        Yaml::Map(m) => match m.as_slice() {
            [(k, p)] if k == "path" => text(p, &format!("{at}.path"))?,
            _ => return Err(format!("{at} takes only a path")),
        },
        other => text(other, at)?,
    };
    if path.is_empty() {
        return Err(format!("{at} is empty"));
    }
    Ok(json!({ "path": path }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Every profile this release ships, from its YAML, is its reviewed JSON byte for byte: the reader that takes an
    /// organization's files makes exactly the form OpenShell's own made for these.
    #[test]
    fn every_shipped_profile_s_yaml_becomes_its_json_byte_for_byte() {
        for p in &kit::PROVIDERS {
            let m = message(p.yaml).unwrap_or_else(|e| panic!("{}: {e}", p.name));
            let pretty = serde_json::to_string_pretty(&m).unwrap();
            assert_eq!(pretty, p.json.trim_end_matches('\n'), "{}", p.name);
            let shipped: Value = serde_json::from_str(p.json).unwrap();
            assert_eq!(from_yaml(p.yaml).unwrap(), shipped, "{}", p.name);
        }
    }

    /// The starter rules in `examples/desks-repo/rules` are read and checked exactly as a server reads an
    /// organization's files, so the example can never stop loading. Each is also held to what the starter promises:
    /// it reads, clones, fetches, pushes and opens a pull request, and nothing else; exact programs; one credential.
    #[test]
    fn every_example_rule_loads_on_a_server_and_allows_only_what_the_starter_says() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/desks-repo/rules");
        let mut seen = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
                continue;
            }
            let name = path.file_stem().unwrap().to_str().unwrap().to_string();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(text.len() as u64 <= MAX_FILE, "{name}");
            assert!(is_name(&name) && !is_builtin(&name), "{name}: a name a server takes, and not a shipped one");
            let definition = from_yaml(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
            let hosts = check(&name, &definition).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(hosts.len(), 2, "{name}: the API host and the Git host");
            assert_eq!(
                definition["credentials"].as_array().unwrap().len(),
                1,
                "{name}: one key, so a create can ask for it"
            );
            for b in definition["binaries"].as_array().unwrap() {
                let b = b["path"].as_str().unwrap();
                assert!(b.starts_with('/') && !b.contains('*'), "{name}: {b} is not one exact program");
            }
            // Every write a rule allows, by method and path. Nothing but POST, and only these three.
            let mut writes = Vec::new();
            for e in definition["endpoints"].as_array().unwrap() {
                if e["protocol"] == "graphql" {
                    assert_eq!(e["access"], "NETWORK_ACCESS_PRESET_READ_ONLY", "{name}: GraphQL stays read only");
                    continue;
                }
                assert!(e.get("access").is_none(), "{name}: a REST endpoint lists its rules");
                assert!(e["denyRules"].as_array().is_none_or(Vec::is_empty), "{name}");
                for r in e["rules"].as_array().unwrap() {
                    let (method, path) = (r["allow"]["method"].as_str().unwrap(), r["allow"]["path"].as_str().unwrap());
                    match method {
                        "GET" | "HEAD" | "OPTIONS" => {}
                        "POST" => writes.push(path.to_string()),
                        other => panic!("{name}: {other} {path} is not something the starter allows"),
                    }
                }
            }
            writes.sort();
            let pull_request = writes.iter().filter(|w| w.ends_with("/pulls") || w.ends_with("/pullrequests")).count();
            assert_eq!(pull_request, 1, "{name}: opening a pull request, once: {writes:?}");
            assert!(writes.contains(&"/**/git-receive-pack".to_string()), "{name}: push");
            assert!(writes.contains(&"/**/git-upload-pack".to_string()), "{name}: clone and fetch");
            assert_eq!(writes.len(), 3, "{name}: no other write: {writes:?}");
            assert!(!writes.iter().any(|w| w.contains("merge") || w.ends_with("**")), "{name}: {writes:?}");
            seen.push(name);
        }
        seen.sort();
        assert_eq!(seen, ["bitbucket-push", "github-push"]);
    }

    #[test]
    fn a_field_this_server_does_not_read_is_refused_by_its_place() {
        let base = "id: x\ndisplay_name: X\nendpoints:\n  - host: a.example.com\n    enforcement: enforce\n";
        for (extra, place) in [
            ("enforcment: enforce\n", "enforcment"),
            ("credentials:\n  - name: k\n    refresh:\n      strategy: static\n", "credentials[0].refresh"),
            ("files:\n  - path: a\n", "files"),
        ] {
            let e = from_yaml(&format!("{base}{extra}")).unwrap_err();
            assert!(e.starts_with(place) && e.contains("not a field"), "{extra}: {e}");
        }
        let e = from_yaml("id: x\ndisplay_name: X\nendpoints:\n  - host: a.example.com\n    mcp: {}\n").unwrap_err();
        assert!(e.starts_with("endpoints[0].mcp"), "{e}");
        let e =
            from_yaml("id: x\ndisplay_name: X\nendpoints:\n  - host: a.example.com\n    access: write\n").unwrap_err();
        assert!(e.contains("read-only, read-write or full"), "{e}");
        assert!(from_yaml("display_name: X\n").unwrap_err().contains("id is required"));
        assert!(from_yaml("id: x\ncategory: tools\n").unwrap_err().contains("category tools"));
    }

    #[test]
    fn a_profile_naming_no_category_is_other_as_openshell_makes_it() {
        let d = from_yaml("id: x\ndisplay_name: X\nbinaries: [{ path: /usr/bin/x }]\n").unwrap();
        assert_eq!(d["category"], "PROVIDER_PROFILE_CATEGORY_OTHER");
        assert_eq!(d["binaries"], json!([{"path": "/usr/bin/x"}]));
    }

    /// The rest of an endpoint the cases below vary one part of: inspected, enforced, read only.
    pub(crate) const REST: &str = "protocol: rest, enforcement: enforce, access: read-only";

    /// A profile of one endpoint, `{endpoint}` written in braces, and one program.
    fn one(endpoint: &str) -> Value {
        from_yaml(&format!("id: x\ndisplay_name: X\nbinaries: [/usr/bin/curl]\nendpoints:\n  - {endpoint}\n")).unwrap()
    }

    #[test]
    fn every_endpoint_is_enforced_and_names_one_host_the_ceiling_can_hold() {
        let ok = format!("{{host: a.example.com, port: 443, {REST}}}");
        assert_eq!(check("x", &one(&ok)).unwrap(), ["a.example.com"]);
        let p = |host: &str, enforcement: &str| {
            one(&format!("{{host: {host}, port: 443, protocol: rest, access: read-only{enforcement}}}"))
        };
        assert!(check("x", &p("a.example.com", "")).unwrap_err().contains("not `enforcement: enforce`"));
        assert!(check("x", &p("a.example.com", ", enforcement: audit")).unwrap_err().contains("only audits"));
        assert!(check("x", &p("\"*.example.com\"", ", enforcement: enforce")).unwrap_err().contains("no pattern"));
        assert!(check("x", &p("Example.COM", ", enforcement: enforce")).is_err());
        assert!(check("y", &one(&ok)).unwrap_err().contains("its id is"));
        for b in builtins().unwrap() {
            assert!(check(&b.name, &b.definition).is_ok(), "{}", b.name);
        }
    }

    /// One case per form that would let the gateway enforce less than the file reads, each refused by its own reason.
    macro_rules! refused {
        ($name:ident, $endpoint:expr, $why:expr) => {
            #[test]
            fn $name() {
                let e = from_yaml(&format!(
                    "id: x\ndisplay_name: X\nbinaries: [/usr/bin/curl]\nendpoints:\n  - {}\n",
                    $endpoint
                ))
                .and_then(|d| check("x", &d));
                let e = e.unwrap_err();
                assert!(e.contains($why), "{e}");
            }
        };
    }

    refused!(
        a_protocol_this_server_does_not_read_is_refused,
        format!("{{host: a.example.com, port: 443, protocol: http, enforcement: enforce, access: read-only}}"),
        "has protocol \"http\""
    );
    refused!(rules_on_a_tcp_endpoint_are_refused, "{host: a.example.com, port: 443, protocol: tcp, enforcement: enforce, rules: [{allow: {method: GET, path: \"**\"}}]}", "its protocol is tcp");
    refused!(
        access_with_no_protocol_is_refused,
        "{host: a.example.com, port: 443, enforcement: enforce, access: read-only}",
        "its protocol is not named"
    );
    refused!(deny_rules_on_an_uninspected_endpoint_are_refused, "{host: a.example.com, port: 443, protocol: tcp, enforcement: enforce, deny_rules: [{method: POST, path: \"**\"}]}", "an uninspected endpoint reads no rule");
    refused!(tls_skip_is_refused, format!("{{host: a.example.com, port: 443, tls: skip, {REST}}}"), "sets tls");
    refused!(
        access_and_rules_together_are_refused,
        format!("{{host: a.example.com, port: 443, {REST}, rules: [{{allow: {{method: GET, path: \"**\"}}}}]}}"),
        "only one of them"
    );
    refused!(
        an_inspected_endpoint_naming_neither_access_nor_rules_is_refused,
        "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce}",
        "must name access or rules"
    );
    refused!(an_endpoint_with_no_port_is_refused, format!("{{host: a.example.com, {REST}}}"), "names no port");
    refused!(
        an_empty_list_of_ports_is_refused,
        format!("{{host: a.example.com, ports: [], {REST}}}"),
        "ports is an empty list"
    );
    refused!(
        an_empty_list_of_rules_is_refused,
        "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: []}",
        "rules is an empty list"
    );
    refused!(
        an_empty_list_of_deny_rules_is_refused,
        format!("{{host: a.example.com, port: 443, {REST}, deny_rules: []}}"),
        "deny_rules is an empty list"
    );
    refused!(an_empty_list_of_fields_is_refused, "{host: a.example.com, port: 443, protocol: graphql, enforcement: enforce, rules: [{allow: {operation_type: query, fields: []}}]}", "fields is an empty list");
    refused!(
        an_empty_allow_is_refused,
        "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: [{allow: {}}]}",
        "names nothing to match"
    );
    refused!(an_empty_method_is_refused, "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: [{allow: {method: \"\", path: \"**\"}}]}", "method is empty");
    refused!(an_empty_path_is_refused, "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: [{allow: {method: GET, path: \"\"}}]}", "path is empty");
    refused!(
        a_graphql_rule_with_no_operation_type_is_refused,
        "{host: a.example.com, port: 443, protocol: graphql, enforcement: enforce, rules: [{allow: {operation_name: \"Viewer\"}}]}",
        "must name what it matches: an operation type for graphql"
    );
    refused!(
        a_graphql_rule_naming_what_graphql_does_not_read_is_refused,
        "{host: a.example.com, port: 443, protocol: graphql, enforcement: enforce, rules: [{allow: {operation_type: query, path: \"**\"}}]}",
        "names path, which graphql matching does not read"
    );
    refused!(
        a_graphql_deny_rule_with_only_a_command_is_refused,
        "{host: a.example.com, port: 443, protocol: graphql, enforcement: enforce, access: read-only, deny_rules: [{command: DROP}]}",
        "an operation type for graphql"
    );
    refused!(
        a_rest_rule_naming_what_rest_does_not_read_is_refused,
        "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: [{allow: {method: GET, path: \"**\", command: SELECT}}]}",
        "names command, which rest matching does not read"
    );
    refused!(
        a_rest_rule_with_no_path_is_refused,
        "{host: a.example.com, port: 443, protocol: rest, enforcement: enforce, rules: [{allow: {method: GET}}]}",
        "a method and a path"
    );

    #[test]
    fn a_profile_naming_no_binaries_or_an_empty_list_of_them_is_refused() {
        let endpoint = format!("endpoints:\n  - {{host: a.example.com, port: 443, {REST}}}\n");
        let none = from_yaml(&format!("id: x\ndisplay_name: X\n{endpoint}")).unwrap();
        assert!(check("x", &none).unwrap_err().contains("names no binaries"));
        let e = from_yaml(&format!("id: x\ndisplay_name: X\nbinaries: []\n{endpoint}")).unwrap_err();
        assert!(e.contains("binaries is an empty list"), "{e}");
    }

    pub(crate) const GOOD: &str = "# An organization's own: push to its Git host.\nid: acme-push\n\
        display_name: Acme Git (push)\ncategory: source_control\ncredentials:\n  - name: api_token\n\
        \x20   env_vars: [ACME_TOKEN]\n    required: true\n    auth_style: bearer\n    header_name: authorization\n\
        endpoints:\n  - host: git.acme.example.com\n    port: 443\n    protocol: rest\n    enforcement: enforce\n\
        \x20   rules:\n      - allow: { method: GET, path: \"**\" }\n      - allow: { method: POST, path: \"/**/git-receive-pack\" }\n\
        binaries: [/usr/bin/git]\n";

    /// A folder as an administrator makes it: `top/<dir>`, 0755, with each file 0644. Everything is the test's own
    /// user's, which stands in for root.
    pub(crate) fn folder(files: &[(&str, &str)]) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(t.path()).unwrap();
        let dir = top.join("etc/ekka-desk-host/profiles");
        plant(&top, &dir, files);
        (t, top, dir)
    }

    /// Makes `dir` under `top` (each folder on the way 0755) holding `files`, each 0644.
    pub(crate) fn plant(top: &Path, dir: &Path, files: &[(&str, &str)]) {
        std::fs::create_dir_all(dir).unwrap();
        let mut d = dir.to_path_buf();
        while d != top {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            d.pop();
        }
        for (name, text) in files {
            std::fs::write(dir.join(name), text).unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    pub(crate) fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    #[test]
    fn an_organization_profile_is_read_as_a_shipped_one_of_the_same_text_would_be() {
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD), ("notes.txt", "not a profile"), (".x.yaml.swp", "")]);
        let got = read_org(&top, &dir, me()).unwrap();
        assert_eq!(got.len(), 1, "only *.yaml, never a hidden file");
        assert_eq!(got[0].name, "acme-push");
        assert_eq!(got[0].sha256, crate::util::sha256_hex(GOOD.as_bytes()));
        assert_eq!(got[0].definition, from_yaml(GOOD).unwrap());
        assert_eq!(got[0].definition["category"], "PROVIDER_PROFILE_CATEGORY_SOURCE_CONTROL");
        // A shipped profile's own text, put in the folder under another name, is read to its shipped JSON.
        let bitbucket = kit::PROVIDERS.iter().find(|p| p.name == "bitbucket").unwrap();
        let (_t, top, dir) = folder(&[("bb.yaml", &bitbucket.yaml.replace("id: bitbucket", "id: bb"))]);
        let mut shipped: Value = serde_json::from_str(bitbucket.json).unwrap();
        shipped["id"] = "bb".into();
        assert_eq!(read_org(&top, &dir, me()).unwrap()[0].definition, shipped);
        // No folder: no organization profiles, and nothing is refused.
        let (_t, top, dir) = folder(&[]);
        std::fs::remove_dir(&dir).unwrap();
        assert_eq!(read_org(&top, &dir, me()).unwrap(), []);
    }

    /// A file not root's cannot be made without root, so the rule is checked on the facts `read_org` reads.
    #[test]
    fn a_file_not_roots_or_that_others_may_change_is_never_read() {
        assert_eq!(file_problem(true, 0, 0o644, 0), None);
        assert_eq!(file_problem(true, 1000, 0o644, 0).unwrap(), "it is owned by uid 1000, not root");
        assert!(file_problem(true, 0, 0o664, 0).unwrap().contains("users other than root can change it"));
        assert!(file_problem(true, 0, 0o646, 0).unwrap().contains("users other than root can change it"));
        assert!(file_problem(true, 0, 0o640, 0).unwrap().contains("cannot read it"));
        assert_eq!(file_problem(false, 0, 0o644, 0).unwrap(), "it is not a regular file");
    }

    /// Changes a test makes in an organization's profile folder.
    type Plant = Box<dyn Fn(&Path)>;

    /// One wrong file refuses them all, naming it: nothing is read from the folder at all.
    #[test]
    fn a_file_that_is_not_right_refuses_every_profile_by_its_name() {
        let cases: Vec<(&str, Plant, &str)> = vec![
            (
                "group-writable",
                Box::new(|d| {
                    std::fs::set_permissions(d.join("zz.yaml"), std::fs::Permissions::from_mode(0o664)).unwrap()
                }),
                "users other than root can change it",
            ),
            (
                "a link",
                Box::new(|d| {
                    // To a good file of the same name, outside the folder: followed, it would be read as it.
                    let elsewhere = d.parent().unwrap().join("zz.yaml");
                    std::fs::rename(d.join("zz.yaml"), &elsewhere).unwrap();
                    std::os::unix::fs::symlink(&elsewhere, d.join("zz.yaml")).unwrap();
                }),
                "is a link",
            ),
            ("invalid", Box::new(|d| std::fs::write(d.join("zz.yaml"), "id: zz\nendpoints: [\n").unwrap()), "line 2"),
            (
                "a shipped name",
                Box::new(|d| {
                    std::fs::remove_file(d.join("zz.yaml")).unwrap();
                    std::fs::write(d.join("github.yaml"), GOOD.replace("acme-push", "github")).unwrap();
                    std::fs::set_permissions(d.join("github.yaml"), std::fs::Permissions::from_mode(0o644)).unwrap();
                }),
                "github is a profile this release ships, and it cannot be replaced",
            ),
            (
                "unreadable",
                Box::new(|d| {
                    std::fs::set_permissions(d.join("zz.yaml"), std::fs::Permissions::from_mode(0o600)).unwrap()
                }),
                "cannot read it",
            ),
            (
                "audit-only",
                Box::new(|d| {
                    std::fs::write(
                        d.join("zz.yaml"),
                        GOOD.replace("acme-push", "zz").replace("enforcement: enforce", "enforcement: audit"),
                    )
                    .unwrap()
                }),
                "only audits",
            ),
        ];
        for (what, plant, why) in cases {
            let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD), ("zz.yaml", &GOOD.replace("acme-push", "zz"))]);
            plant(&dir);
            let e = read_org(&top, &dir, me()).unwrap_err();
            assert_eq!(e.kind, crate::error::Kind::Refused, "{what}");
            let file = if what == "a shipped name" { "github.yaml" } else { "zz.yaml" };
            assert!(e.reason.contains(&format!("profiles/{file}: ")) && e.reason.contains(why), "{what}: {e}");
            assert!(e.reason.ends_with("Nothing was changed"), "{what}: {e}");
        }
    }

    #[test]
    fn a_yml_file_is_refused_by_name_never_skipped() {
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD), ("zz.yml", &GOOD.replace("acme-push", "zz"))]);
        let e = read_org(&top, &dir, me()).unwrap_err();
        assert!(e.reason.contains("profiles/zz.yml: a profile's file ends in .yaml, not .yml"), "{e}");
    }

    #[test]
    fn a_folder_anyone_may_change_or_that_is_a_link_is_refused() {
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD)]);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(read_org(&top, &dir, me())
            .unwrap_err()
            .reason
            .contains("can be written by users other than its owner"));
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD)]);
        let real = top.join("real");
        std::fs::rename(&dir, &real).unwrap();
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        assert!(read_org(&top, &dir, me()).unwrap_err().reason.contains("is a link or not a folder"));
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD)]);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_org(&top, &dir, me()).unwrap_err().reason.contains("must be 0755"));
        let (_t, top, dir) = folder(&[("acme-push.yaml", GOOD)]);
        assert!(read_org(&top, &dir, me() + 1).is_err(), "folders not root's are refused");
    }
}
