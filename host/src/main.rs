//! `ekka-desk-host`: installs and checks one EKKA desk host. With `ekka`, it is one of the two programs an
//! installation runs: no shell script, no Python, no Compose and no OpenShell command line. It installs NVIDIA's
//! OpenShell gateway and EKKA's backend adapter as verified programs, writes the root-owned records EKKA's desk
//! commands read, and runs the Enclave, the gateway and the adapter as the developer's own services.

mod acl;
mod adapter;
mod adapter_key;
mod apply;
mod binding;
mod bootstrap;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod desk_purge;
mod desks;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod docker_install;
mod ekka;
mod error;
mod fsx;
mod gateway_access;
mod gateway_config;
mod gateway_grpc;
mod gateway_setup;
mod http1;
mod identity;
mod install;
mod kit;
mod local_build;
#[cfg(target_os = "linux")]
mod logs;
mod meter;
mod net;
mod openshell;
mod platform;
mod profiles;
mod records;
mod registration;
mod release;
mod runtime;
#[cfg(test)]
mod schema_check;
#[cfg(target_os = "linux")]
mod server;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod server_install;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod server_ready;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod service_setup;
#[cfg_attr(target_os = "macos", allow(dead_code))]
mod session_cleanup;
mod sigstore;
mod status;
mod tls;
mod util;
mod yaml;

#[cfg(target_os = "macos")]
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use error::{refused, usage, Error, Result};

#[cfg(target_os = "linux")]
const HELP: &str =
    "ekka-desk-host: installs and checks one EKKA desk server on Linux. With `ekka`, it is one of the two
programs an EKKA server runs: no shell script, no Python, no Compose.

  sudo ekka-desk-host install [--env <env>] [--org <slug or id>] [--admin-email <address>] [--local-build <dir>] [--no-setup] [--no-docker-install] [--sessions-revoked] [--step-hook on|off]
      Signs you in as the person who ran sudo. Install uses the organization where you are an owner or admin.
      If you manage several, choose one or pass --org. A retry uses the reserved organization and environment.
      A new server uses prod. Direct root sign-in uses a temporary private home.
      Installs Docker Engine if needed, the service accounts, the pinned programs and the system services.
      --no-setup stops after the machine part. --no-docker-install requires an existing Engine.
      --sessions-revoked: an earlier root sign-in did not finish and its session may still be live. Revoke at Govern
      every session of the account it used, then pass this so install removes that sign-in's local record.
      --step-hook on: the Enclave serves the step hook on 127.0.0.1:8082 and the gateway registers it, so a desk
      whose policy names ekka-step has each web request checked. Off unless asked for; kept until changed. The
      gateway then starts only while the Enclave runs. The installed ekka must know the hook. It does not by itself
      make a job need a grant.
      --local-build <dir> (--env dev only) installs the builds <dir>/local-build.json names, by their sha256.

  Who may read the desks is Govern's: an owner or admin runs `ekka desk access add <email>` (or `remove`), on
  any machine, and the next `sudo ekka-desk-host install` makes the gateway's members exactly the Enclave, the
  adapter and the people granted. A revoked person gets no new desk pass from Govern even before that.

  <one-time setup authorization and Govern's access> | ekka-desk-host gateway-access [--json]
      Run by the Enclave's user, not by a person: makes the gateway's members Govern's access for this server,
      reads them back, and only then answers the revision the Enclave may confirm to Govern. No install needed.
      Exit 0 applied, 4 waiting, 3 refused, 1 failed.

  sudo ekka-desk-host status [--json]   what this server observes, with a reason for each failure
  sudo ekka-desk-host doctor [--json]   status, and live probes that change nothing
      Root (or the ekka service user): the server's keys and the Enclave's files are theirs alone, so anyone else
      is told to use sudo rather than shown checks it cannot read.
  sudo ekka-desk-host uninstall [--purge]
      Stops and removes the services and programs, keeping the Enclave, keys, gateway state and desks; --purge
      removes those too, and the service users.
  ekka-desk-host version

A person on this server uses desks as themselves, never with sudo:
  ekka login;  ekka desk backend set /etc/ekka-desk-host/backend.json;  ekka desk login --gateway <id>
";

#[cfg(target_os = "macos")]
const HELP: &str = "ekka-desk-host: installs and checks one EKKA desk host (this release: a native Apple Silicon Mac).

  ekka-desk-host install --profile developer-native --runtime docker-desktop \\
      --env <env> --org <tenant id> --identity-profile <file> \\
      [--ekka <absolute path>] [--rotate-ca] [--rotate-adapter-key] [--local-build <dir>]
      Installs for the developer running it, run from /usr/local/libexec/ekka-desk-host/ekka-desk-host (root's).
      Asks for the password once, and only when something root owns must change. One installation per Mac:
      another organization, developer or environment is refused before any change. --rotate-ca replaces an
      installation CA whose key is no longer root's alone, and the gateway certificate with it. Desks on a
      developer's Mac have no CPU or memory limit of their own in this release; Docker Desktop's VM bounds them.
      The adapter's signing key is made once and never replaced, except with --rotate-adapter-key (then register
      the new key again). --local-build <dir> (--env dev only) installs the builds <dir>/local-build.json names
      in place of releases, by their sha256; status and doctor say LOCAL BUILD for each.

  <one-time setup authorization> | ekka-desk-host gateway-setup [--json]
      The gateway's setup, as yourself: the authorization (ekds_...) comes on stdin only, from
      ekka desk setup --this-mac, then the people Govern grants, one person/<id> per line (none on a Mac).
      Exit 0 set up, 4 waiting (run again), 3 refused, 1 failed.

  ekka-desk-host status [--json]     what this host observes, with a reason for each failure
  ekka-desk-host doctor [--json]     status, and live probes that change nothing
  ekka-desk-host version

Not in this release: doctor --exercise and recover.
";

fn value(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i).cloned().ok_or_else(|| usage(format!("{flag} needs a value")))
}

fn number(args: &[String], i: &mut usize, flag: &str) -> Result<u64> {
    value(args, i, flag)?.parse().map_err(|_| usage(format!("{flag} takes a whole number")))
}

fn parse_install(args: &[String]) -> Result<install::Args> {
    parse_install_for(args, cfg!(target_os = "linux"))
}

fn parse_install_for(args: &[String], server: bool) -> Result<install::Args> {
    let mut a = install::Args::default();
    let mut identity = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--profile" => a.profile = value(args, &mut i, "--profile")?,
            "--runtime" => a.runtime = value(args, &mut i, "--runtime")?,
            "--env" => a.env = value(args, &mut i, "--env")?,
            "--org" => a.org = value(args, &mut i, "--org")?,
            "--identity-profile" => identity = Some(PathBuf::from(value(args, &mut i, "--identity-profile")?)),
            "--ekka" => a.ekka = Some(PathBuf::from(value(args, &mut i, "--ekka")?)),
            "--desk-cpu-millicores" => a.cpu_millicores = Some(number(args, &mut i, "--desk-cpu-millicores")?),
            "--desk-memory-mib" => a.memory_mib = Some(number(args, &mut i, "--desk-memory-mib")?),
            "--rotate-ca" => a.rotate_ca = true,
            "--step-hook" => {
                a.step_hook = Some(match value(args, &mut i, "--step-hook")?.as_str() {
                    "on" if !server => return Err(refused(tls::NO_STEP_HOOK_ON_A_MAC)),
                    "on" => true,
                    "off" => false,
                    _ => return Err(usage("--step-hook takes on or off")),
                })
            }
            "--rotate-adapter-key" => a.rotate_adapter_key = true,
            "--local-build" => a.local_build = Some(PathBuf::from(value(args, &mut i, "--local-build")?)),
            "--raise-ceiling" => a.raise_ceiling = true,
            "--no-docker-install" if server => a.no_docker_install = true,
            "--no-setup" if server => a.no_setup = true,
            "--admin-email" if server => {
                a.admin_email = Some(value(args, &mut i, "--admin-email")?);
            }
            "--sessions-revoked" if server => a.sessions_revoked = true,
            other => return Err(usage(format!("install does not take {other:?}"))),
        }
        i += 1;
    }
    let required: &[(&str, &String)] = if server {
        &[]
    } else {
        &[("--profile", &a.profile), ("--runtime", &a.runtime), ("--env", &a.env), ("--org", &a.org)]
    };
    for (flag, v) in required {
        if v.is_empty() {
            return Err(usage(format!("install needs {flag}")));
        }
    }
    if a.local_build.is_some() && !a.env.is_empty() {
        local_build::only_dev(&a.env)?;
    }
    a.identity_profile = match identity {
        Some(p) => p,
        None if server => PathBuf::new(),
        None => return Err(usage("install needs --identity-profile <file>")),
    };
    Ok(a)
}

fn public_status_args(args: &[String], server: bool) -> bool {
    server && matches!(args, [a,b] if (a == "--json" && b == "--public") || (a == "--public" && b == "--json"))
}

fn json_flag(args: &[String], cmd: &str) -> Result<bool> {
    match args {
        [] => Ok(false),
        [j] if j == "--json" => Ok(true),
        [x, ..] if x == "--exercise" => Err(refused("doctor --exercise comes with the next release")),
        _ => Err(usage(format!("{cmd} takes only --json"))),
    }
}

/// On a server, `status` and `doctor` read state that is root's and the `ekka` service user's alone (the adapter's
/// key, the Enclave's files, the gateway's setup record). Anyone else could only report those checks as failed,
/// with a remedy that would do harm (rotating a key that is fine), so they are told to use sudo instead.
#[cfg(target_os = "linux")]
fn may_read_server_state(cmd: &str) -> Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    if euid == 0 || platform::os::user_by_name(platform::os::SERVICE_USER)?.is_some_and(|u| u.uid == euid) {
        return Ok(());
    }
    Err(usage(format!(
        "run it as root: sudo ekka-desk-host {cmd}. This server's keys and the Enclave's files are root's and the \
         ekka service user's alone, so nothing about them can be checked as another user"
    )))
}

/// On a Mac, the developer owns the installation's state and reads it as themselves.
#[cfg(target_os = "macos")]
fn may_read_server_state(_cmd: &str) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
fn developer_layout() -> Result<platform::os::Layout> {
    let uid = rustix::process::getuid().as_raw();
    let user = platform::os::user_by_uid(uid)?;
    Ok(platform::os::Layout::system(uid, user.home))
}

/// A Linux server's layout, for any user: the service user's.
#[cfg(target_os = "linux")]
fn developer_layout() -> Result<platform::os::Layout> {
    let user = platform::os::user_by_name(platform::os::SERVICE_USER)?.unwrap_or_else(platform::os::future_developer);
    Ok(platform::os::Layout::system(user.uid, user.home))
}

fn print_outcome(out: &install::Outcome) {
    println!("== done");
    for c in &out.changes {
        println!("   changed: {c}");
    }
    if out.changes.is_empty() {
        println!("   nothing changed");
    }
    for p in &out.pending {
        println!("   waiting: {p}");
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn install_ready(s: &status::Status, pending: &[String]) -> Result<()> {
    if let Some(c) = s.checks.iter().chain([&s.bootstrap]).find(|c| !c.ok) {
        return Err(refused(format!(
            "{}: {}. Correct this check and run sudo ekka-desk-host install.",
            c.id,
            c.reason.as_deref().unwrap_or("check failed")
        )));
    }
    if let Some(why) = pending.first() {
        return Err(refused(format!("{why}. Resolve this step and run sudo ekka-desk-host install.")));
    }
    Ok(())
}

fn check_exit(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_checks(ok: bool, checks: &[status::Check]) {
    for c in checks {
        if let Some(warning) = c.warning {
            println!("  warning: {warning}");
            continue;
        }
        match &c.reason {
            None => println!("  ok    {}", c.id),
            Some(r) => println!("  FAIL  {}: {r}", c.id),
        }
    }
    println!("{}", if ok { "ready" } else { "not ready" });
}

/// The root step: only through `install`'s own sudo, for the developer who ran it. A Linux server's install runs as
/// root already and makes this step in-process: there is no separate root step to call.
#[cfg(target_os = "linux")]
fn apply_root() -> Result<()> {
    Err(refused("the root step runs only as root, from install"))
}

#[cfg(target_os = "macos")]
fn apply_root() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(refused("the root step runs only as root, from install"));
    }
    let exe = std::env::current_exe().map_err(|e| refused(format!("finding this program: {e}")))?;
    platform::os::trusted_self(&exe, std::path::Path::new(platform::os::HOST_BINARY), std::path::Path::new("/"), 0)?;
    let mut input = Vec::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut input)
        .map_err(|e| refused(format!("reading the root plan: {e}")))?;
    let plan: apply::RootPlan =
        serde_json::from_slice(&input).map_err(|e| refused(format!("the root plan is not one: {e}")))?;
    let caller: Option<u32> = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok());
    if caller != Some(plan.want.uid) {
        return Err(refused("the root step is for the developer who ran install with sudo, and no one else"));
    }
    let user = platform::os::user_by_uid(plan.want.uid)?;
    let layout = platform::os::Layout::system(user.uid, user.home.clone());
    let owners = apply::Owners {
        root: fsx::Owner { uid: 0, gid: 0 },
        dev: fsx::Owner { uid: user.uid, gid: user.gid },
        gateway: fsx::Owner { uid: user.uid, gid: user.gid },
    };
    let roots =
        std::fs::read(net::system_roots_path()).map_err(|e| refused(format!("the system's public roots: {e}")))?;
    let pins = release::Pins::embedded()?;
    let mut ctx = apply::Ctx::apply();
    let result = apply::root_apply(&plan, &layout, owners, &pins, &roots, &mut ctx);
    for c in &ctx.changes {
        eprintln!("   root: {c}");
    }
    let binding = result?;
    let report = serde_json::json!({"changes": ctx.changes, "installation_id": binding.installation_id});
    println!("{report}");
    Ok(())
}

fn run(args: Vec<String>) -> Result<ExitCode> {
    let (cmd, rest) = args.split_first().map(|(c, r)| (c.as_str(), r)).unwrap_or(("help", &[]));
    match cmd {
        "install" => {
            let a = parse_install(rest)?;
            #[cfg(target_os = "linux")]
            return server::install(a);
            #[cfg(target_os = "macos")]
            {
                let out = install::run(&a)?;
                print_outcome(&out);
                Ok(if out.pending.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(4) })
            }
        }
        #[cfg(target_os = "linux")]
        "uninstall" => {
            let purge = match rest {
                [] => false,
                [p] if p == "--purge" => true,
                _ => return Err(usage("uninstall takes only --purge")),
            };
            for c in server::uninstall(purge)? {
                println!("   {c}");
            }
            Ok(ExitCode::SUCCESS)
        }
        "status" if public_status_args(rest, cfg!(target_os = "linux")) => {
            let value = service_setup::public_status(&developer_layout()?, fsx::Owner { uid: 0, gid: 0 })?;
            println!("{value}");
            Ok(ExitCode::SUCCESS)
        }
        "status" => {
            let json = json_flag(rest, "status")?;
            may_read_server_state("status")?;
            let s = status::status(&developer_layout()?, &release::Pins::embedded()?, None);
            if json {
                println!("{}", serde_json::to_string_pretty(&s).map_err(|e| refused(e.to_string()))?);
            } else {
                for line in s.local_build.iter().flat_map(|lb| lb.lines()) {
                    println!("{line}");
                }
                let mut all = s.checks.clone();
                all.push(s.bootstrap.clone());
                print_checks(s.ok, &all);
                for p in &s.organization_profiles {
                    println!("organization profile: {} (sha256 {}): {}", p.name, p.sha256, p.state.word());
                }
                println!("note: {}", s.desk_limits);
            }
            Ok(check_exit(s.ok || cfg!(target_os = "macos")))
        }
        "doctor" => {
            let json = json_flag(rest, "doctor")?;
            may_read_server_state("doctor")?;
            let d = status::doctor(&developer_layout()?, &release::Pins::embedded()?);
            if json {
                println!("{}", serde_json::to_string_pretty(&d).map_err(|e| refused(e.to_string()))?);
            } else {
                for line in d.local_build.iter().flat_map(|lb| lb.lines()) {
                    println!("{line}");
                }
                print_checks(d.ok, &d.checks);
                println!("note: {}", d.desk_limits);
            }
            Ok(check_exit(d.ok))
        }
        "gateway-setup" => gateway_setup::command(rest),
        "gateway-access" => gateway_access::command(rest),
        "recover" => Err(refused("recover comes with the next release")),
        "__apply-root" => apply_root().map(|_| ExitCode::SUCCESS),
        "version" | "--version" => {
            println!("ekka-desk-host {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(ExitCode::SUCCESS)
        }
        other => Err(usage(format!("unknown command {other:?}; see ekka-desk-host help"))),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(code) => code,
        Err(Error { kind, reason }) => {
            let e = Error { kind, reason };
            eprintln!("ekka-desk-host: {}", e.reason);
            ExitCode::from(e.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn bare_install_is_valid_on_a_server() {
        assert!(parse_install_for(&[], true).is_ok());
        assert!(parse_install_for(&[], false).is_err());
    }

    #[test]
    fn only_server_install_takes_the_revoked_sessions_word() {
        let args = s(&["--sessions-revoked"]);
        assert!(parse_install_for(&args, true).unwrap().sessions_revoked);
        assert!(!parse_install_for(&[], true).unwrap().sessions_revoked);
        assert!(parse_install_for(&args, false).is_err());
    }

    #[test]
    fn only_server_install_takes_the_docker_opt_out() {
        let args = s(&["--env", "prod", "--org", "org", "--no-docker-install"]);
        assert!(parse_install_for(&args, true).unwrap().no_docker_install);
        assert!(parse_install_for(&args, false).is_err());
        assert!(!parse_install_for(&args[..4], true).unwrap().no_docker_install);
    }

    #[test]
    fn install_takes_exactly_its_flags() {
        let a = parse_install(&s(&[
            "--profile",
            "developer-native",
            "--runtime",
            "docker-desktop",
            "--env",
            "prod",
            "--org",
            "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7",
            "--identity-profile",
            "/tmp/p.json",
        ]))
        .unwrap();
        assert_eq!(a.identity_profile, PathBuf::from("/tmp/p.json"));
        assert!(!a.rotate_adapter_key, "the adapter key is replaced only when asked by name");
        assert!(parse_install_for(&s(&["--profile", "developer-native"]), false).is_err());
        assert!(parse_install(&s(&["--yes"])).is_err());
        assert!(parse_install(&s(&["--desk-cpu-millicores", "lots"])).is_err());
    }

    #[test]
    fn rotating_the_adapter_key_is_asked_for_by_name() {
        let mut v = vec![
            "--profile",
            "developer-native",
            "--runtime",
            "docker-desktop",
            "--env",
            "prod",
            "--org",
            "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7",
            "--identity-profile",
            "/tmp/p.json",
        ];
        v.push("--rotate-adapter-key");
        assert!(parse_install(&s(&v)).unwrap().rotate_adapter_key);
    }

    #[test]
    fn a_local_build_is_refused_outside_dev_before_anything_else() {
        let t = tempfile::tempdir().unwrap();
        for env in ["staging", "prod"] {
            let e = run(s(&[
                "install",
                "--profile",
                "developer-native",
                "--runtime",
                "docker-desktop",
                "--env",
                env,
                "--org",
                "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7",
                "--identity-profile",
                "/tmp/p.json",
                "--local-build",
                &t.path().display().to_string(),
            ]))
            .unwrap_err();
            assert_eq!(e.kind, error::Kind::Refused, "{env}: {e}");
            assert!(e.reason.contains("--local-build is for --env dev only"), "{env}: {e}");
        }
    }

    #[test]
    fn gateway_setup_never_takes_the_authorization_from_the_command_line_nor_echoes_it() {
        let secret = "ekds_Q2xhdWRlIGRvZXMgbm90IGtub3cgdGhpcyBvbmUuIEd";
        let e = run(s(&["gateway-setup", secret])).unwrap_err();
        assert_eq!(e.kind, error::Kind::Refused);
        assert!(e.reason.contains("stdin only") && !e.reason.contains(secret), "{e}");
        assert_eq!(run(s(&["gateway-setup", "--json", "--force"])).unwrap_err().kind, error::Kind::Usage);
    }

    /// The gateway follows Govern's access through its own command, which never takes the authorization from the
    /// command line nor echoes it.
    #[test]
    fn gateway_access_is_a_command_that_takes_the_authorization_on_stdin_only() {
        let secret = "ekds_Q2xhdWRlIGRvZXMgbm90IGtub3cgdGhpcyBvbmUuIEd";
        let e = run(s(&["gateway-access", secret])).unwrap_err();
        assert_eq!(e.kind, error::Kind::Refused, "{e}");
        assert!(e.reason.contains("stdin only") && !e.reason.contains(secret), "{e}");
        assert_eq!(run(s(&["gateway-access", "--json", "--force"])).unwrap_err().kind, error::Kind::Usage);
    }

    #[test]
    fn exercise_and_recover_are_named_as_the_next_release() {
        assert!(json_flag(&s(&["--exercise", "--json"]), "doctor").unwrap_err().reason.contains("next release"));
        assert!(run(s(&["recover"])).unwrap_err().reason.contains("next release"));
        assert_eq!(run(s(&["bogus"])).unwrap_err().kind, error::Kind::Usage);
    }

    #[test]
    fn the_root_step_refuses_anyone_but_root() {
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(apply_root().unwrap_err().reason.contains("only as root"));
        }
    }
}
