//! Evidence of completed server setup, shared by install, status and doctor.
use crate::{
    adapter,
    binding::Binding,
    error::{refused, Result},
    fsx,
    platform::os::Layout,
};
use serde_json::Value;

/// What one run of `ekka desk setup --this-server --json` said.
#[derive(Debug, PartialEq, Eq)]
pub enum Setup {
    /// Everything is set up: the gateway, the agent, its plans and grants and the connection. The host does not wait
    /// for any desk: desks come from desk files (`ekka desk create -f`).
    Complete,
    /// Govern's registration (or another change) must be applied by the host first: run install again.
    InstallAgain,
    /// Setup finished a step and has more to do on its next run.
    Again,
}

pub fn read_setup(v: &Value) -> Setup {
    if !v["install"].is_null() {
        Setup::InstallAgain
    } else if v["complete"] == true && matches!(v["gateway_setup"].as_str(), Some("done" | "already done")) {
        Setup::Complete
    } else {
        Setup::Again
    }
}

const RECEIPT: &str = "server-setup.json";

fn identity(
    l: &Layout,
    root: fsx::Owner,
    binding: Option<&Binding>,
    enrolled: Option<&adapter::EnclaveValues>,
) -> Result<Vec<u8>> {
    let b = binding.ok_or_else(|| refused("The host has no installation binding. Run sudo ekka-desk-host install."))?;
    let e = enrolled.ok_or_else(|| refused("The Enclave has no enrollment. Run sudo ekka-desk-host install."))?;
    if e.tenant_id != b.org || crate::identity::govern_origin(&b.env)? != e.govern_url.trim_end_matches('/') {
        return Err(refused("The enrolled organization or environment differs from the host binding. Restore the enrollment for this host."));
    }
    let dir = fsx::open_trusted_dir(&l.d(), &l.top, root.uid, None)?;
    let registration = fsx::read_at(&dir, crate::registration::RECORD, 64 * 1024)?
        .ok_or_else(|| refused("The gateway registration is missing. Run sudo ekka-desk-host install."))?;
    serde_json::to_vec(&(b, &e.node_id, crate::util::sha256_hex(&registration))).map_err(|e| refused(e.to_string()))
}

pub fn record(l: &Layout, owner: fsx::Owner, complete: bool) -> Result<()> {
    let data = if complete {
        let binding =
            Binding::read(&l.binding())?.ok_or_else(|| refused("The host binding is missing. Run install again."))?;
        let enrolled = adapter::read_enclave_values(&adapter::enclave_env_path(l, &binding.env))?;
        identity(l, owner, Some(&binding), enrolled.as_ref())?
    } else {
        b"null".to_vec()
    };
    let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, owner.uid, None)?;
    fsx::write_at(&dir, RECEIPT, &data, 0o644, owner)?;
    Ok(())
}

pub fn check(
    l: &Layout,
    root: fsx::Owner,
    binding: Option<&Binding>,
    enrolled: Option<&adapter::EnclaveValues>,
) -> Result<()> {
    if !crate::session_cleanup::pending(l)?.is_empty() {
        return Err(refused("Root sign-in cleanup is pending. Run sudo ekka-desk-host install."));
    }
    let expected = identity(l, root, binding, enrolled)?;
    let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, root.uid, None)?;
    if !fsx::holds(&dir, RECEIPT, &expected, 0o644, root)? {
        return Err(refused("Setup has not reported complete for this installation and Enclave. Run sudo ekka-desk-host install without --no-setup."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_completed_setup_for_the_current_installation_and_enrollment_is_ready() {
        use crate::apply::tests::{owners, registered, rig};
        let mut r = rig();
        let root = owners().root;
        let b = registered(&mut r, owners());
        let node = "00000000-0000-4000-8000-000000000001";
        let env = format!(
            "EKKA_TENANT_ID={}\nEKKA_NODE_ID={node}\nEKKA_GOVERN_URL={}\n",
            b.org,
            crate::identity::govern_origin(&b.env).unwrap()
        );
        std::fs::write(adapter::enclave_env_path(&r.layout, &b.env), &env).unwrap();
        let e = adapter::enclave_values(&env).unwrap();
        let ready = || check(&r.layout, root, Some(&b), Some(&e));
        assert!(ready().is_err(), "a fresh --no-setup cannot be ready");
        record(&r.layout, root, true).unwrap();
        ready().unwrap();
        std::fs::create_dir_all(r.layout.top.join("var/lib")).unwrap();
        let session = crate::session_cleanup::begin(&r.layout, "prod").unwrap();
        std::fs::create_dir(session.join(".ekka")).unwrap();
        std::fs::write(session.join(".ekka/refresh.jwt"), "fixture").unwrap();
        assert!(
            crate::session_cleanup::cleanup(&session, "prod", root, false, |_, _| Ok((503, vec![].into()))).is_err()
        );
        assert!(ready().unwrap_err().reason.contains("cleanup is pending"));
        std::fs::remove_dir_all(session).unwrap();
        ready().unwrap();
        for other in [
            adapter::EnclaveValues { tenant_id: "wrong".into(), ..e.clone() },
            adapter::EnclaveValues { govern_url: "https://other.example.org".into(), ..e.clone() },
            adapter::EnclaveValues { node_id: "another".into(), ..e.clone() },
        ] {
            assert!(check(&r.layout, root, Some(&b), Some(&other)).is_err());
        }
        assert!(check(&r.layout, root, Some(&b), None).is_err());
        let registration = r.layout.d().join(crate::registration::RECORD);
        let original = std::fs::read(&registration).unwrap();
        std::fs::write(&registration, b"another gateway").unwrap();
        assert!(ready().is_err());
        std::fs::write(registration, original).unwrap();
        ready().unwrap();
        record(&r.layout, root, false).unwrap();
        assert!(ready().is_err(), "unfinished setup invalidates earlier success");
    }

    #[test]
    fn setup_is_complete_only_when_the_gateway_is_set_up_and_setup_says_it_is_finished() {
        let v = |j: &str| serde_json::from_str::<Value>(j).unwrap();
        assert_eq!(
            read_setup(&v(r#"{"install":"sudo ekka-desk-host install ...","gateway_setup":"after the install"}"#)),
            Setup::InstallAgain
        );
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","provided":{"desk":"made"}}"#)),
            Setup::Again
        );
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"already done","provided":{"desk":"already there"}}"#)),
            Setup::Again
        );
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"waiting: x","provided":null}"#)), Setup::Again);
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","provided":{"desk":"waiting"}}"#)),
            Setup::Again
        );
        // Setup says it is finished: no desk is needed (every desk comes from a desk file).
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":true,"provided":{"agent":"kept"}}"#)),
            Setup::Complete
        );
        // A `complete` that is present wins: an old desk field cannot finish a setup that says it is not done.
        assert_eq!(
            read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":false,"provided":{"desk":"made"}}"#)),
            Setup::Again
        );
        // Finished only with the gateway set up, whatever `complete` says.
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"waiting: x","complete":true}"#)), Setup::Again);
        assert_eq!(read_setup(&v(r#"{"gateway_setup":"not done","complete":true}"#)), Setup::Again);
        // Only the JSON true finishes it.
        assert_eq!(read_setup(&v(r#"{"install":null,"gateway_setup":"done","complete":"true"}"#)), Setup::Again);
    }
}
