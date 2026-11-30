//! The service list: one JSON argument, checked whole before anything starts. Anything not exactly right is refused.
//! {"version":1,"services":[{"name":"recorder","command":["/usr/local/bin/x","--flag"],"restart":"on-failure"}]}

use serde::Deserialize;

/// The largest service list accepted, in bytes.
pub const MAX_BYTES: usize = 16 * 1024;
/// The most services one desk may declare.
pub const MAX_SERVICES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    /// Restart whenever it stops.
    Always,
    /// Restart only when it exits non-zero or is killed by a signal.
    OnFailure,
    /// Never restart.
    Never,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub name: String,
    pub command: Vec<String>,
    pub restart: Restart,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    services: Vec<Service>,
}

fn plain_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The checked service list. No argument at all means no services.
pub fn parse(arg: Option<&str>) -> Result<Vec<Service>, String> {
    let Some(text) = arg else {
        return Ok(Vec::new());
    };
    if text.len() > MAX_BYTES {
        return Err(format!("the service list is larger than {MAX_BYTES} bytes"));
    }
    let m: Manifest =
        serde_json::from_str(text).map_err(|e| format!("the service list is not valid: {e}"))?;
    if m.version != 1 {
        return Err(format!(
            "service list version {} is not known (1 is)",
            m.version
        ));
    }
    if m.services.len() > MAX_SERVICES {
        return Err(format!("at most {MAX_SERVICES} services"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in &m.services {
        if !plain_name(&s.name) {
            return Err(format!(
                "'{}' is not a service name (lowercase letters, digits and '-')",
                s.name
            ));
        }
        if !seen.insert(s.name.clone()) {
            return Err(format!("service '{}' is declared twice", s.name));
        }
        let Some(program) = s.command.first() else {
            return Err(format!("service '{}' has no command", s.name));
        };
        if !program.starts_with('/') {
            return Err(format!(
                "service '{}': the program must be an absolute path (no shell, no PATH lookup)",
                s.name
            ));
        }
        if s.command.len() > 32 || s.command.iter().any(|a| a.len() > 1024 || a.contains('\0')) {
            return Err(format!(
                "service '{}': at most 32 arguments, each at most 1024 bytes",
                s.name
            ));
        }
    }
    Ok(m.services)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The argument the adapter sends, byte for byte (the adapter's tests pin
    /// the same text): quotes, a backslash, shell characters and non-ASCII text
    /// arrive as the program and arguments the desk file declared, untouched.
    const ADAPTER_ARGUMENT: &str = r#"{"version":1,"services":[{"name":"x1","command":["/bin/sh","-c","echo \"a\\b\" 'c' $HOME é"],"restart":"always"}]}"#;

    #[test]
    fn the_adapters_argument_reads_as_its_exact_program_and_arguments() {
        let l = parse(Some(ADAPTER_ARGUMENT)).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].name, "x1");
        assert_eq!(l[0].command, ["/bin/sh", "-c", r#"echo "a\b" 'c' $HOME é"#]);
        assert_eq!(l[0].restart, Restart::Always);
    }

    #[test]
    fn no_argument_means_no_services() {
        assert!(parse(None).unwrap().is_empty());
    }

    #[test]
    fn a_good_list_parses() {
        let l = parse(Some(r#"{"version":1,"services":[{"name":"rec","command":["/bin/sleep","9"],"restart":"on-failure"}]}"#)).unwrap();
        assert_eq!(l[0].restart, Restart::OnFailure);
    }

    #[test]
    fn bad_lists_are_refused() {
        for bad in [
            r#"{"version":2,"services":[]}"#,
            r#"{"version":1,"services":[{"name":"x","command":["sleep"],"restart":"always"}]}"#,
            r#"{"version":1,"services":[{"name":"X","command":["/bin/x"],"restart":"always"}]}"#,
            r#"{"version":1,"services":[{"name":"x","command":[],"restart":"always"}]}"#,
            r#"{"version":1,"services":[{"name":"x","command":["/bin/x"],"restart":"sometimes"}]}"#,
            r#"{"version":1,"services":[{"name":"x","command":["/bin/x"],"restart":"always","user":"root"}]}"#,
            r#"{"version":1,"services":[{"name":"x","command":["/bin/x"],"restart":"always"},{"name":"x","command":["/bin/y"],"restart":"always"}]}"#,
        ] {
            assert!(parse(Some(bad)).is_err(), "{bad}");
        }
    }
}
