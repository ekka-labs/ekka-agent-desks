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

/// A server's state folder, `D`: where the Linux layout keeps everything, and what `ekka` opens on a server.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub const SERVER_STATE: &str = "/var/lib/ekka-desk-host";
/// The folder in a server's `D` where root keeps the machine's records: the binding, the install lock, and the tenant
/// reservation `ekka enclave key` and `ekka enclave enroll` read before they act.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub const MACHINE_FOLDER: &str = "machine";
/// The folder in a server's `D` where the Enclave publishes its non-secret grant facts (`grant-facts.json`) for an
/// admin's `ekka` to read.
pub const PUBLIC_DIR: &str = "public";
/// The folders in a server's `D` its Enclave service may write (systemd's `ReadWritePaths=`; the rest of the system
/// is read-only to it): its home, its run folder, the interceptor's folder, the adapter's permits it hands over, and
/// the public folder it publishes its grant facts in.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub const ENCLAVE_WRITES: [&str; 5] = ["enclave", "run", "interceptor", "backend/permits", PUBLIC_DIR];

/// The folder install makes in `D` for the Enclave's public grant facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicFolder {
    pub name: &'static str,
    pub mode: u32,
    pub owner: crate::fsx::Owner,
}

/// On a server, `D/public`: the Enclave's user's, mode 0755, so an admin's `ekka` reads the grant facts and nobody but
/// the Enclave writes them. A Mac's Enclave publishes none, so a Mac has no such folder.
pub fn public_folder(server: bool, enclave: crate::fsx::Owner) -> Option<PublicFolder> {
    server.then_some(PublicFolder { name: PUBLIC_DIR, mode: 0o755, owner: enclave })
}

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
