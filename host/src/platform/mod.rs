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
