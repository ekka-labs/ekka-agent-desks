//! The files and commands shared by the administrator, root installer and Enclave.
use crate::apply::Ctx;
use crate::binding::{Binding, Tenant};
use crate::error::{failed, refused, Result};
use crate::fsx::{self, Owner};
use crate::platform::os::Layout;
use crate::{gateway_setup, registration};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::io::{Seek, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub const PROFILE: &str = "identity-profile.json";
pub const KEY: &str = "service-key.json";
const CLAIM: &str = "enrollment-claim.json";
pub const SETTINGS: &str = "service-setup.json";
const PUBLIC_STATUS: &str = "public-status.json";
const MAX: u64 = 64 * 1024;

pub fn public_key(v: &Value) -> Result<Value> {
    let jwk = &v["public_jwk"];
    if v.as_object().is_none_or(|o| o.len() != 2)
        || jwk.as_object().is_none_or(|o| o.len() != 4)
        || jwk["kty"] != "OKP"
        || jwk["crv"] != "Ed25519"
        || jwk["alg"] != "EdDSA"
        || !jwk["x"].as_str().is_some_and(|x| URL_SAFE_NO_PAD.decode(x).is_ok_and(|raw| raw.len() == 32))
        || !v["machine_id"]
            .as_str()
            .is_some_and(|s| (1..=256).contains(&s.len()) && s.trim() == s && !s.contains(char::is_control))
    {
        return Err(refused("The Enclave returned an invalid public key."));
    }
    Ok(v.clone())
}

pub enum ServiceOp {
    Key,
    Enroll,
}

pub fn service_command(program: &Path, home: &Path, tier: &str, owner: Owner, op: ServiceOp) -> Command {
    let mut cmd = crate::server_install::admin_command(program, home, tier, Some((owner.uid, owner.gid)));
    cmd.env("EKKA_HOME", home).arg("enclave");
    match op {
        ServiceOp::Key => cmd.args(["key", "--json"]),
        ServiceOp::Enroll => cmd.args(["enroll", "--claim", "/dev/stdin", "--json"]),
    };
    cmd
}

pub struct Service<'a> {
    pub program: &'a Path,
    pub home: &'a Path,
    pub owner: Owner,
    pub tenant: &'a Tenant,
}

impl Service<'_> {
    fn run(&self, op: ServiceOp, input: Stdio) -> Result<Output> {
        service_command(self.program, self.home, &self.tenant.env, self.owner, op)
            .stdin(input)
            .output()
            .map_err(|e| failed(format!("Running the Enclave command failed ({e}).")))
    }

    pub fn key(&self, machine: &OwnedFd, root: Owner) -> Result<()> {
        let output = self.run(ServiceOp::Key, Stdio::null())?;
        if !output.status.success() {
            return Err(refused("The Enclave could not prepare its public key."));
        }
        keep_key(machine, root, &output.stdout)
    }

    pub fn enroll(&self, claim: &Value) -> Result<Redemption> {
        // The runner reopens a regular file by name. Give it an anonymous inode owned
        // by the service on stdin. The named retry copy stays root-only throughout.
        let file = claim_input(claim, self.owner)?;
        let output = self.run(ServiceOp::Enroll, file.into())?;
        redemption(&output, claim)
    }
}

fn keep_key(machine: &OwnedFd, root: Owner, stdout: &[u8]) -> Result<()> {
    let key = serde_json::from_slice(stdout).map_err(|_| failed("The Enclave did not return a public key."))?;
    let public = public_key(&key)?;
    if json_at(machine, KEY)?.is_some_and(|held| held != public) {
        return Err(refused("The service key changed during enrollment."));
    }
    write_json(machine, KEY, &public, 0o644, root)
}

fn claim_input(claim: &Value, owner: Owner) -> Result<std::fs::File> {
    let mut file = tempfile::tempfile().map_err(|e| failed(e.to_string()))?;
    file.write_all(claim.to_string().as_bytes()).and_then(|()| file.rewind()).map_err(|e| failed(e.to_string()))?;
    rustix::fs::fchown(
        &file,
        Some(rustix::process::Uid::from_raw(owner.uid)),
        Some(rustix::process::Gid::from_raw(owner.gid)),
    )
    .and_then(|()| rustix::fs::fchmod(&file, rustix::fs::Mode::RUSR))
    .map_err(|e| failed(e.to_string()))?;
    Ok(file)
}

#[derive(Debug, PartialEq)]
pub enum Redemption {
    Enrolled,
    Refresh,
}

fn redemption(output: &Output, claim: &Value) -> Result<Redemption> {
    if output.status.success() {
        let v: Value =
            serde_json::from_slice(&output.stdout).map_err(|_| failed("The Enclave did not confirm enrollment."))?;
        if v["claimed"] == true && v["enclave_id"] == claim["enclave_id"] && v["tenant_id"] == claim["tenant_id"] {
            return Ok(Redemption::Enrolled);
        }
        return Err(refused("The Enclave confirmed a different enrollment."));
    }
    let why = crate::server_install::said(&output.stderr);
    // Even an expired claim gets presented once. The service may have enrolled
    // before the installer was interrupted and can confirm that locally.
    if output.status.code() == Some(2) && why == "Govern refused the service enrollment." {
        return Ok(Redemption::Refresh);
    }
    Err(failed(format!(
        "The Enclave could not confirm enrollment. {} The claim is saved for the next install.",
        enclave_said(&why, output.status.code())
    )))
}

/// What the Enclave said when it did not enroll, for the person reading install's last line: its own words, without
/// anything a terminal would act on, and short. `ekka enclave enroll` answers a failure with one fixed sentence that
/// names no secret, so the words are safe to show; the cap and the filter are for a line that is not one of those.
fn enclave_said(why: &str, code: Option<i32>) -> String {
    const MOST: usize = 300;
    let plain: String = why.chars().filter(|c| !c.is_control()).collect();
    let plain = plain.trim();
    if plain.is_empty() {
        return match code {
            Some(code) => format!("It said nothing (exit code {code})."),
            None => "It said nothing, and was stopped by a signal.".into(),
        };
    }
    let mut shown: String = plain.chars().take(MOST).collect();
    if plain.chars().count() > MOST {
        shown.push_str("...");
    }
    format!("It said: {shown}")
}

pub fn write_json(dir: &OwnedFd, name: &str, value: &Value, mode: u32, owner: Owner) -> Result<()> {
    let bytes = value.to_string();
    if bytes.len() as u64 > MAX {
        return Err(refused(format!("The setup file {name} exceeds 64 KiB.")));
    }
    fsx::write_at(dir, name, bytes.as_bytes(), mode, owner).map(|_| ())
}

pub fn json_at(dir: &OwnedFd, name: &str) -> Result<Option<Value>> {
    fsx::read_at(dir, name, MAX)?
        .map(|b| serde_json::from_slice(&b).map_err(|_| refused(format!("Cannot read {name}."))))
        .transpose()
}

pub struct Claims<'a> {
    pub dir: &'a OwnedFd,
    pub path: &'a Path,
    pub tenant: &'a Tenant,
    pub owner: Owner,
}

impl Claims<'_> {
    fn check(&self, v: &Value) -> Result<()> {
        if v["tier"] != self.tenant.env
            || v["tenant_id"] != self.tenant.org
            || !["enclave_id", "claim_id"].iter().all(|k| v[k].as_str().is_some_and(crate::util::is_uuid))
            || v["expires_at"].as_str().is_none_or(str::is_empty)
            || v.as_object().is_none_or(|o| o.len() != 5)
        {
            return Err(refused("The enrollment claim does not match this server's reservation."));
        }
        Ok(())
    }

    pub fn pending(&self) -> Result<Option<Value>> {
        let Some(fd) = fsx::open_file_at(self.dir, CLAIM)? else { return Ok(None) };
        fsx::check_secret(&fd, CLAIM, self.owner.uid, 0o600)?;
        let v = serde_json::from_slice(&fsx::read_regular(fd, CLAIM, MAX)?)
            .map_err(|_| refused("Cannot read the saved enrollment claim."))?;
        self.check(&v)?;
        Ok(Some(v))
    }

    pub fn save(&self, v: &Value) -> Result<()> {
        self.check(v)?;
        if self.pending()?.is_some_and(|old| old["enclave_id"] != v["enclave_id"]) {
            return Err(refused("The replacement claim names a different Enclave."));
        }
        write_json(self.dir, CLAIM, v, 0o600, self.owner)
    }

    pub fn clear(&self) -> Result<()> {
        Ctx::apply().remove(Some(self.dir), self.path, CLAIM)
    }
}

pub fn workspace(uid: u32) -> String {
    format!("setup-{uid}")
}

pub fn public_status(l: &Layout, root: Owner) -> Result<Value> {
    let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, root.uid, None)?;
    json_at(&dir, PUBLIC_STATUS)?.ok_or_else(|| refused("The installer has not published the server settings yet."))
}

pub fn publish_status(
    dir: &OwnedFd,
    root: Owner,
    binding: &Binding,
    key: &crate::adapter_key::KeyState,
    people: Option<Vec<String>>,
) -> Result<()> {
    write_json(
        dir,
        PUBLIC_STATUS,
        &json!({
            "binding": binding, "adapter_public_jwk":key.jwk(), "adapter_kid":key.kid(),
            "gateway_class":registration::GATEWAY_CLASS, "gateway_endpoint":registration::gateway_endpoint(),
            "gateway_workspace":registration::GATEWAY_WORKSPACE, "gateway_tls_domain":registration::GATEWAY_TLS_DOMAIN,
            "bootstrap":{"ok":people.is_some()}, "gateway_people":people.unwrap_or_default()
        }),
        0o644,
        root,
    )
}

pub fn settings_match(v: &Value, binding: &Binding, node: &str, gateway: &str) -> Result<()> {
    if v["tenant_id"] != binding.org
        || v["tier"] != binding.env
        || v["installation_id"] != binding.installation_id
        || v["node_id"] != node
        || !crate::util::is_uuid(node)
        || v["gateway_id"] != gateway
    {
        return Err(refused("The service settings belong to another installation, Enclave or gateway."));
    }
    Ok(())
}

/// The OIDC subject the enrolled Enclave signs in to this gateway as (`user:oidc:enclave/<node>`, the form `ekka`
/// gives its executor), from root's own record of the enrolled node (`machine/service-setup.json`), and only while
/// that record is this installation's, for this gateway. `None` before the node is known.
pub fn enclave_subject(l: &Layout, root: Owner, binding: &Binding, gateway: &str) -> Result<Option<String>> {
    let machine = match fsx::walk_trusted(&l.ekka_dev(), &l.top, root.uid, None)? {
        fsx::Walk::Found(fd, _) => fd,
        fsx::Walk::Missing(_) => return Ok(None),
    };
    let Some(settings) = json_at(&machine, SETTINGS)? else { return Ok(None) };
    let Some(node) = settings["node_id"].as_str() else { return Ok(None) };
    Ok(settings_match(&settings, binding, node, gateway).ok().map(|()| format!("user:oidc:enclave/{node}")))
}

/// The previous installer's default profile, in the service account's run folder (`D/run`, which the service
/// owns): read by root through folder handles, never through a link, without waiting on a FIFO, only as a regular
/// file the service owns, and at most 64 KiB. `None` when it is not there.
fn legacy_profile(l: &Layout, root: Owner) -> Result<Option<Vec<u8>>> {
    let d = match fsx::walk_trusted(&l.d(), &l.top, root.uid, None)? {
        fsx::Walk::Found(fd, _) => fd,
        fsx::Walk::Missing(_) => return Ok(None),
    };
    let Some(run) = fsx::private_dir(&d, "run", &l.run_dir(), l.uid)? else { return Ok(None) };
    let what = l.run_dir().join(PROFILE).display().to_string();
    let Some(fd) = fsx::open_file_at(&run, PROFILE)? else { return Ok(None) };
    let st = rustix::fs::fstat(&fd).map_err(|e| failed(format!("reading {what}: {e}")))?;
    if st.st_uid != l.uid {
        return Err(refused(format!("{what} is not the service account's file.")));
    }
    fsx::read_regular(fd, &what, MAX).map(Some)
}

/// Prefer the machine's saved profile. The previous installer kept its default
/// in the service account's run directory, which the admin cannot open.
pub fn install_profile(
    l: &Layout,
    machine: &OwnedFd,
    requested: &mut PathBuf,
    tenant: &Tenant,
    root: Owner,
) -> Result<crate::identity::Profile> {
    use crate::identity::Profile;
    let profile = if requested.as_os_str().is_empty() {
        if let Some(value) = json_at(machine, PROFILE)? {
            Profile::parse(&value.to_string())?
        } else if let Some(bytes) = legacy_profile(l, root)? {
            let text =
                std::str::from_utf8(&bytes).map_err(|_| refused("The previous identity profile is not text."))?;
            Profile::parse(text)?
        } else {
            Profile { schema: crate::identity::SCHEMA.into(), org: tenant.org.clone(), registration: None }
        }
    } else {
        *requested =
            requested.canonicalize().map_err(|e| refused(format!("Cannot open the identity profile ({e}).")))?;
        if requested.starts_with(l.enclave_home()) {
            return Err(refused("Use an identity profile outside the Enclave home."));
        }
        Profile::load(requested)?
    };
    if profile.org != tenant.org {
        return Err(refused("The identity profile belongs to another organization."));
    }
    Ok(profile)
}

pub struct Workspace {
    pub dir: OwnedFd,
    pub path: PathBuf,
}

impl Workspace {
    pub fn open(machine: &OwnedFd, l: &Layout, owner: Owner) -> Result<Self> {
        let name = workspace(owner.uid);
        let path = l.ekka_dev().join(&name);
        let (dir, _) = fsx::ensure_dir(machine, &name, 0o700, owner, "admin setup folder")?;
        // Only a receipt produced by this install may replace the service's receipt.
        Ctx::apply().remove(Some(&dir), &path, gateway_setup::RECORD)?;
        Ok(Self { dir, path })
    }

    pub fn prepare_profile(
        &self,
        machine: &OwnedFd,
        profile: &crate::identity::Profile,
        root: Owner,
        admin: Owner,
    ) -> Result<PathBuf> {
        let value = serde_json::to_value(profile).map_err(|e| failed(e.to_string()))?;
        write_json(machine, PROFILE, &value, 0o600, root)?;
        write_json(&self.dir, PROFILE, &value, 0o600, admin)?;
        Ok(self.path.join(PROFILE))
    }

    pub fn save_profile(&self, machine: &OwnedFd, tenant: &Tenant, root: Owner) -> Result<()> {
        let value = json_at(&self.dir, PROFILE)?.ok_or_else(|| refused("The setup profile is missing."))?;
        if crate::identity::Profile::parse(&value.to_string())?.org != tenant.org {
            return Err(refused("The setup profile changed organization."));
        }
        write_json(machine, PROFILE, &value, 0o600, root)
    }

    pub fn collect_receipt(&self, l: &Layout, owners: crate::apply::Owners) -> Result<()> {
        if let Some(bytes) = fsx::read_at(&self.dir, gateway_setup::RECORD, 256 * 1024)? {
            let receipt =
                serde_json::from_slice(&bytes).map_err(|_| refused("Cannot read the gateway setup receipt."))?;
            gateway_setup::keep_record(l, owners, &receipt)?;
            Ctx::apply().remove(Some(&self.dir), &self.path, gateway_setup::RECORD)?;
        }
        Ok(())
    }
}

pub fn save_settings(machine: &OwnedFd, l: &Layout, profile: &Path, node: &str, v: &Value, root: Owner) -> Result<()> {
    let binding = Binding::read(&l.binding())?.ok_or_else(|| refused("The server binding is missing."))?;
    let profile = crate::identity::Profile::load(profile)?;
    let reg = registration::Registration::from_answer(
        &profile.registration.ok_or_else(|| refused("The gateway registration is missing."))?,
    )?;
    reg.verify(&binding)?;
    settings_match(v, &binding, node, &reg.gateway_id)?;
    public_connection(v, &l.adapter_socket())?;
    write_json(machine, SETTINGS, v, 0o644, root)
}

fn public_connection(v: &Value, socket: &Path) -> Result<()> {
    let c = &v["connection"];
    let allowed = ["base_url", "auth_template", "rules", "inputs", "network"];
    let public_rule = |r: &Value| {
        r.as_object().is_some_and(|o| o.len() == 2) && r["method"].is_string() && r["path_prefix"].is_string()
    };
    if v.as_object().is_none_or(|o| o.len() != 7)
        || !v["catalog_version"].is_string()
        || !c.as_object().is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
        || c["base_url"] != format!("unix:{}", socket.display())
        || c["inputs"] != json!({"socket":socket})
        || c["network"] != json!(["loopback"])
        || c["auth_template"] != json!({"kind":"backend-signs-in"})
        || c.get("rules").is_some_and(|r| !r.as_array().is_some_and(|rules| rules.iter().all(public_rule)))
    {
        return Err(refused("The service settings must use this host's local adapter connection."));
    }
    Ok(())
}

const APPLIED: &str = "service-setup.sha256";

pub fn restart_needed(dir: &OwnedFd, root: Owner) -> Result<Option<String>> {
    let Some(settings) = fsx::read_at(dir, SETTINGS, MAX)? else { return Ok(None) };
    let digest = crate::util::sha256_hex(&settings);
    Ok((!fsx::holds(dir, APPLIED, digest.as_bytes(), 0o644, root)?).then_some(digest))
}

pub fn confirm_restart(
    dir: &OwnedFd,
    root: Owner,
    digest: &str,
    answers: bool,
    registered_gateway: Option<&str>,
    executor_gateway: Option<&str>,
) -> Result<()> {
    if !answers {
        return Err(failed("The Enclave did not answer after restarting with its service settings."));
    }
    if registered_gateway.is_none() || registered_gateway != executor_gateway {
        return Err(failed("The Enclave has not applied this gateway's executor settings."));
    }
    fsx::write_at(dir, APPLIED, digest.as_bytes(), 0o644, root).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::Path;

    #[test]
    fn claim_input_is_an_unlinked_regular_file_the_runner_can_reopen() {
        use std::os::unix::fs::MetadataExt;
        let owner = crate::apply::tests::me();
        let claim = json!({"claim_id":"test"});
        let file = claim_input(&claim, owner).unwrap();
        let meta = file.metadata().unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.nlink(), 0);
        assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o777), (owner.uid, owner.gid, 0o400));
        let result = Command::new("/bin/cat").arg("/dev/stdin").stdin(file).output().unwrap();
        assert!(result.status.success());
        assert_eq!(serde_json::from_slice::<Value>(&result.stdout).unwrap(), claim);
    }

    #[test]
    fn an_expired_claim_is_refreshed_on_refusal_and_a_lost_reply_is_kept() {
        use std::os::unix::process::ExitStatusExt;
        let response = |code, body: &str, why: &str| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: body.as_bytes().to_vec(),
            stderr: why.as_bytes().to_vec(),
        };
        let claim = json!({"enclave_id":"node","tenant_id":"org","expires_at":"2000-01-01T00:00:00Z"});
        let confirmed = json!({"enclave_id":"node","tenant_id":"org","claimed":true});
        assert_eq!(redemption(&response(0, &confirmed.to_string(), ""), &claim).unwrap(), Redemption::Enrolled);
        assert_eq!(
            redemption(&response(2, "", "Govern refused the service enrollment.\n"), &claim).unwrap(),
            Redemption::Refresh
        );
        assert!(redemption(
            &response(2, "", "Cannot confirm the service enrollment (CONTROL_PLANE_REQUEST_FAILED)."),
            &claim
        )
        .is_err());
        assert!(
            redemption(&response(0, r#"{"claimed":true,"enclave_id":"other","tenant_id":"org"}"#, ""), &claim).is_err()
        );
    }

    /// A failed enrollment says what the Enclave said. The fixed sentence alone hid the real first error on a
    /// server: "The service home already holds another Enclave."
    #[test]
    fn a_failed_enrollment_shows_the_enclave_s_own_words() {
        use std::os::unix::process::ExitStatusExt;
        let response = |code, why: &[u8]| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: why.to_vec(),
        };
        let claim = json!({"enclave_id":"node","tenant_id":"org","expires_at":"2000-01-01T00:00:00Z"});
        let said = |code, why: &[u8]| redemption(&response(code, why), &claim).unwrap_err();

        // Its words, without ekka's tier banner, and the claim is still said to be kept.
        let e = said(
            2,
            b"\n  DEV   a sandbox: data here is disposable\n\nThe service home already holds another Enclave.\n",
        );
        assert_eq!(e.kind, crate::error::Kind::Failed);
        assert_eq!(
            e.reason,
            "The Enclave could not confirm enrollment. It said: The service home already holds another Enclave. \
             The claim is saved for the next install."
        );
        // Any exit code but the one refusal that asks for a fresh claim.
        assert!(said(1, b"Cannot lock the service home.").reason.contains("It said: Cannot lock the service home."));
        assert!(said(2, b"Cannot confirm the service enrollment (CONTROL_PLANE_REQUEST_FAILED).")
            .reason
            .contains("It said: Cannot confirm the service enrollment (CONTROL_PLANE_REQUEST_FAILED)."));

        // Nothing said: the exit code is what there is.
        assert_eq!(
            said(7, b"").reason,
            "The Enclave could not confirm enrollment. It said nothing (exit code 7). The claim is saved for the next \
             install."
        );
        // Bounded, and nothing a terminal would act on: no control character, no escape sequence.
        let mut long = b"\x1b[31mred\x1b[0m\x07 ".to_vec();
        long.extend(std::iter::repeat_n(b'x', 5000));
        let e = said(2, &long);
        assert!(e.reason.len() < 500, "{}", e.reason.len());
        assert!(!e.reason.chars().any(char::is_control), "{:?}", e.reason);
        assert!(e.reason.ends_with("The claim is saved for the next install."));
        // The one refusal that permits a fresh claim is still exactly that.
        assert_eq!(
            redemption(&response(2, b"Govern refused the service enrollment.\n"), &claim).unwrap(),
            Redemption::Refresh
        );
    }

    #[test]
    fn settings_are_bound_to_the_registration_and_restarted_before_they_are_marked_applied() {
        use crate::apply::tests::{owners, registered, rig};
        use std::os::unix::fs::MetadataExt;
        let mut r = rig();
        let own = owners();
        let b = registered(&mut r, own);
        let l = &r.layout;
        let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, own.root.uid, None).unwrap();
        let tenant = Tenant { env: b.env.clone(), org: b.org.clone() };
        let node = "00000000-0000-4000-8000-000000000001";
        let enrollment = crate::adapter::enclave_env_path(l, &b.env);
        std::fs::write(
            &enrollment,
            format!(
                "EKKA_TENANT_ID={}\nEKKA_NODE_ID={node}\nEKKA_GOVERN_URL={}\n",
                b.org,
                crate::identity::govern_origin(&b.env).unwrap()
            ),
        )
        .unwrap();
        let answer = crate::registration::tests::answer(&b);
        let mut profile = json!({"schema":crate::identity::SCHEMA,"org":b.org});
        let legacy = l.run_dir().join(PROFILE);
        std::fs::write(&legacy, profile.to_string()).unwrap();
        let work = Workspace::open(&dir, l, own.dev).unwrap();
        let initial = install_profile(l, &dir, &mut PathBuf::new(), &tenant, own.root).unwrap();
        let admin = work.prepare_profile(&dir, &initial, own.root, own.dev).unwrap();
        assert!(!admin.starts_with(l.enclave_home()) && !admin.starts_with(l.run_dir()));
        profile["registration"] = answer.clone();
        std::fs::write(&admin, profile.to_string()).unwrap();
        work.save_profile(&dir, &tenant, own.root).unwrap();
        assert_eq!(
            install_profile(l, &dir, &mut PathBuf::new(), &tenant, own.root).unwrap().registration,
            Some(answer.clone())
        );
        assert!(install_profile(l, &dir, &mut enrollment.clone(), &tenant, own.root).is_err());
        let settings = json!({"node_id":node,"tenant_id":b.org,"tier":b.env,"installation_id":b.installation_id,
            "gateway_id":answer["gateway"]["gateway_id"],"catalog_version":"1.0.0","connection":{
                "base_url":format!("unix:{}",l.adapter_socket().display()),"inputs":{"socket":l.adapter_socket()},
                "auth_template":{"kind":"backend-signs-in"},"network":["loopback"],"rules":[{"method":"GET","path_prefix":"/desks"}]}});
        let save = |v: &Value| save_settings(&dir, l, &l.ekka_dev().join(PROFILE), node, v, own.root);
        for (field, bad) in [
            ("node_id", "other"),
            ("tenant_id", "other"),
            ("tier", "other"),
            ("gateway_id", "other"),
            ("installation_id", "other"),
        ] {
            let mut wrong = settings.clone();
            wrong[field] = json!(bad);
            assert!(save(&wrong).is_err());
        }
        let mut secret = settings.clone();
        secret["connection"]["credential_ref"] = json!("private");
        assert!(save(&secret).is_err());
        assert!(restart_needed(&dir, own.root).unwrap().is_none());
        save(&settings).unwrap();
        let m = std::fs::metadata(l.ekka_dev().join(SETTINGS)).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (own.root.uid, 0o644));
        assert_eq!(json_at(&dir, SETTINGS).unwrap().unwrap(), settings);
        let digest = restart_needed(&dir, own.root).unwrap().unwrap();
        assert!(confirm_restart(&dir, own.root, &digest, false, Some("gateway"), Some("gateway")).is_err());
        assert_eq!(restart_needed(&dir, own.root).unwrap().as_deref(), Some(digest.as_str()));
        assert!(confirm_restart(&dir, own.root, &digest, true, Some("gateway"), None).is_err());
        assert!(restart_needed(&dir, own.root).unwrap().is_some());
        confirm_restart(&dir, own.root, &digest, true, Some("gateway"), Some("gateway")).unwrap();
        save(&settings).unwrap();
        assert!(restart_needed(&dir, own.root).unwrap().is_none());
        let mut changed = settings;
        changed["catalog_version"] = json!("1.0.1");
        save(&changed).unwrap();
        assert_ne!(restart_needed(&dir, own.root).unwrap().unwrap(), digest);
    }

    /// Root reads the previous installer's profile in the service's run folder only as the service's own regular
    /// file: a link in its place is refused, not followed; a FIFO is refused at once, never waited on; a file larger
    /// than 64 KiB or someone else's is refused.
    #[test]
    fn the_previous_profile_is_never_read_through_a_link_or_a_fifo() {
        use crate::apply::tests::{owners, registered, rig};
        let mut r = rig();
        let own = owners();
        let b = registered(&mut r, own);
        let l = r.layout.clone();
        let dir = fsx::open_trusted_dir(&l.ekka_dev(), &l.top, own.root.uid, None).unwrap();
        let tenant = Tenant { env: b.env.clone(), org: b.org.clone() };
        let legacy = l.run_dir().join(PROFILE);
        let profile = json!({"schema":crate::identity::SCHEMA,"org":b.org}).to_string();
        let read = || install_profile(&l, &dir, &mut PathBuf::new(), &tenant, own.root);

        let elsewhere = r.dir.path().join("elsewhere.json");
        std::fs::write(&elsewhere, &profile).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &legacy).unwrap();
        assert!(read().unwrap_err().reason.contains("link"), "a link is refused, never followed");
        std::fs::remove_file(&legacy).unwrap();

        let made = Command::new("/usr/bin/mkfifo").arg(&legacy).status().unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        let (fifo_layout, fifo_dir, fifo_tenant) = (l.clone(), dir.try_clone().unwrap(), tenant.clone());
        std::thread::spawn(move || {
            let answer = install_profile(&fifo_layout, &fifo_dir, &mut PathBuf::new(), &fifo_tenant, own.root);
            tx.send(answer.map(|_| ()).map_err(|e| e.reason)).unwrap();
        });
        let answer = rx.recv_timeout(std::time::Duration::from_secs(10)).expect("reading a FIFO must not wait");
        assert!(answer.unwrap_err().contains("not a regular file"));
        std::fs::remove_file(&legacy).unwrap();

        std::fs::write(&legacy, " ".repeat(64 * 1024 + 1)).unwrap();
        assert!(read().unwrap_err().reason.contains("larger than"));
        std::fs::remove_file(&legacy).unwrap();

        // A file someone else owns (here root's, linked in where this platform lets a user do that).
        if std::fs::hard_link("/private/etc/hosts", &legacy).is_ok() {
            assert!(read().unwrap_err().reason.contains("not the service account's"));
            std::fs::remove_file(&legacy).unwrap();
        }

        std::fs::write(&legacy, &profile).unwrap();
        assert_eq!(read().unwrap().org, b.org, "the service's own regular file is read");
    }

    #[test]
    fn the_published_service_key_has_only_public_fields() {
        let mut key = json!({"machine_id":"host-id","public_jwk":{"kty":"OKP","alg":"EdDSA","crv":"Ed25519",
            "x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}});
        let temp = tempfile::tempdir().unwrap();
        let dir = std::fs::File::open(temp.path()).unwrap().into();
        let owner = crate::apply::tests::me();
        let keep = |v: &Value| keep_key(&dir, owner, v.to_string().as_bytes());
        keep(&key).unwrap();
        let original = key.clone();
        assert!(fsx::holds(&dir, KEY, original.to_string().as_bytes(), 0o644, owner).unwrap());
        let mut another = key.clone();
        another["machine_id"] = json!("changed");
        assert!(keep(&another).is_err());
        key["public_jwk"]["d"] = json!("private");
        assert!(keep(&key).is_err());
        key = original.clone();
        key["extra"] = json!("private");
        assert!(keep(&key).is_err());
        assert_eq!(json_at(&dir, KEY).unwrap().unwrap(), original);
    }

    #[test]
    fn service_commands_use_only_the_service_identity_and_home() {
        let home = Path::new("/var/lib/ekka-desk-host/enclave");
        let program = Path::new("/verified/ekka");
        for (op, tail) in [
            (ServiceOp::Key, vec!["key", "--json"]),
            (ServiceOp::Enroll, vec!["enroll", "--claim", "/dev/stdin", "--json"]),
        ] {
            let cmd = service_command(program, home, "dev", Owner { uid: 901, gid: 902 }, op);
            assert_eq!(cmd.get_program(), "/usr/bin/setpriv");
            let mut want = vec![
                "--reuid",
                "901",
                "--regid",
                "902",
                "--init-groups",
                "--",
                "/verified/ekka",
                "--env",
                "dev",
                "enclave",
            ];
            want.extend(tail);
            assert_eq!(cmd.get_args().collect::<Vec<_>>(), want);
            let env: std::collections::BTreeMap<_, _> =
                cmd.get_envs().map(|(k, v)| (k.to_str().unwrap(), v.unwrap())).collect();
            assert_eq!(env["HOME"], home);
            assert_eq!(env["EKKA_HOME"], home);
            assert_eq!(env.len(), 4);
        }
    }
}
