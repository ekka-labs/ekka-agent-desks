//! What differs per operating system: where things live, who runs what, and how services start. `os` is this
//! build's platform; the shared steps (records, release, certificates, bootstrap, status) call it and nothing else.
//! macOS: a developer's own Mac (LaunchAgents, Docker Desktop, development class). Linux: an org-controlled server
//! (systemd services, Docker Engine, two service users, production class).

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub use linux as os;
#[cfg(target_os = "macos")]
pub use macos as os;

pub const GATEWAY_USER: &str = "ekka-gateway";

/// Commands that inspect or change a system service get only the system executable path.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn system_command(program: &str) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").stdin(std::process::Stdio::null());
    cmd
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn show_service(program: &str, label: &str) -> std::io::Result<std::process::Output> {
    system_command(program)
        .args(["show", "--property=UnitFileState,ActiveState,MainPID", "--", &format!("{label}.service")])
        .output()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn service_state_probe_receives_only_the_system_path() {
        let dir = tempfile::tempdir().unwrap();
        let probe = dir.path().join("systemctl");
        std::fs::write(
            &probe,
            "#!/bin/sh\nprintf '%s\\n' \"$*\" \"$PATH\" \"${HOME-unset}\" \"${DBUS_SYSTEM_BUS_ADDRESS-unset}\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let out = show_service(probe.to_str().unwrap(), "example").unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap(),
            "show --property=UnitFileState,ActiveState,MainPID -- example.service\n/usr/sbin:/usr/bin:/sbin:/bin\nunset\nunset\n");
    }
}
