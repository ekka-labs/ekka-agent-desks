//! The installation binding: which organization, developer, environment, profile and runtime this Mac's install
//! serves. One installation per Mac in this release: the binding is machine-wide (the records, the release and its
//! `current` link are shared by every user on the Mac), root writes it once, and an install for any other
//! organization, developer or environment is refused before any change. A second install with the same binding is
//! the same installation and changes nothing that is already right.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{refused, Result};
use crate::util::{is_uuid, new_uuid};

pub const SCHEMA: &str = "ekka-desk-host.binding/v1";
pub use crate::platform::os::{PROFILE, RUNTIME};

/// A developer's Mac: the one profile whose desks have no CPU or memory limit of their own in this release. Every
/// other profile (a server's) has one. Named here once, so no check reads "this platform's profile" as "no limit".
pub const DEVELOPER_PROFILE: &str = "developer-native";

/// What the binding must say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Want {
    pub org: String,
    pub uid: u32,
    pub env: String,
    pub profile: String,
    pub runtime: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub schema: String,
    pub installation_id: String,
    pub org: String,
    pub uid: u32,
    pub env: String,
    pub profile: String,
    pub runtime: String,
}

/// An environment name as the `ekka` CLI takes it.
pub fn is_env(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl Want {
    pub fn check(&self) -> Result<()> {
        if !is_uuid(&self.org) {
            return Err(refused("--org must be the organization's tenant id (a lowercase UUID), which never changes"));
        }
        if !is_env(&self.env) {
            return Err(refused("--env must be an environment name (lowercase letters, digits and -)"));
        }
        crate::identity::govern_origin(&self.env)?;
        if self.profile != PROFILE {
            return Err(refused(format!("only --profile {PROFILE} is installed by this release")));
        }
        if self.runtime != RUNTIME {
            return Err(refused(format!("only --runtime {RUNTIME} is installed by this release")));
        }
        if self.uid == 0 {
            return Err(refused("an installation is never for root"));
        }
        Ok(())
    }

    /// A new binding for this want, with a new installation id.
    pub fn new_binding(&self) -> Result<Binding> {
        Ok(Binding {
            schema: SCHEMA.into(),
            installation_id: new_uuid()?,
            org: self.org.clone(),
            uid: self.uid,
            env: self.env.clone(),
            profile: self.profile.clone(),
            runtime: self.runtime.clone(),
        })
    }
}

impl Binding {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let b: Binding = serde_json::from_slice(data).map_err(|_| {
            refused(format!(
                "this {}'s installation binding is unreadable; it was not changed",
                crate::platform::os::MACHINE
            ))
        })?;
        if b.schema != SCHEMA || !is_uuid(&b.installation_id) || !is_uuid(&b.org) {
            return Err(refused(format!(
                "this {}'s installation binding is not one this release reads; it was not changed",
                crate::platform::os::MACHINE
            )));
        }
        Ok(b)
    }

    /// The binding at `path`, read without following a link; `None` when there is none yet.
    pub fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(refused(format!("reading {}: {e}", path.display()))),
            Ok(m) if !m.file_type().is_file() => {
                return Err(refused(format!("{} is not a regular file; nothing was changed", path.display())))
            }
            Ok(_) => {}
        }
        let data = std::fs::read(path).map_err(|e| refused(format!("reading {}: {e}", path.display())))?;
        Self::parse(&data).map(Some)
    }

    /// Refused, naming what differs, unless this binding is for exactly `want`.
    pub fn check_same(&self, want: &Want) -> Result<()> {
        if self.org != want.org {
            return Err(refused(format!(
                "this {m}'s desk host (uid {}) is bound to organization {}; refusing organization {} before any \
                 change. One installation per {m}, for one organization. To install for another organization, remove \
                 this one first with sudo ekka-desk-host uninstall --purge, which removes its desks and data too",
                self.uid,
                self.org,
                want.org,
                m = crate::platform::os::MACHINE
            )));
        }
        let mut differ = Vec::new();
        if self.uid != want.uid {
            differ.push(format!("uid {} (asked {})", self.uid, want.uid));
        }
        if self.env != want.env {
            differ.push(format!("environment {} (asked {})", self.env, want.env));
        }
        if self.profile != want.profile {
            differ.push(format!("profile {} (asked {})", self.profile, want.profile));
        }
        if self.runtime != want.runtime {
            differ.push(format!("runtime {} (asked {})", self.runtime, want.runtime));
        }
        if !differ.is_empty() {
            return Err(refused(format!(
                "this {m}'s desk host is bound to {}; nothing was changed. One installation per {m}",
                differ.join(", "),
                m = crate::platform::os::MACHINE
            )));
        }
        Ok(())
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).unwrap_or_default();
        v.push(b'\n');
        v
    }
}

/// The tenant can be reserved before the service user has a numeric uid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    pub env: String,
    pub org: String,
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
impl Tenant {
    /// In the machine folder, root's and 0644: `ekka enclave key` and `ekka enclave enroll` read it there, in this
    /// shape (`org`, `env`), before they act, and refuse a claim for any other tenant or tier.
    pub const FILE: &'static str = "tenant-reservation.json";

    pub fn read(l: &crate::platform::os::Layout, owner: crate::fsx::Owner) -> Result<Option<Self>> {
        use crate::fsx::{self, Walk};
        let Walk::Found(dir, _) = fsx::walk_trusted(&l.ekka_dev(), &l.top, owner.uid, None)? else {
            return Ok(None);
        };
        let binding = fsx::read_at(&dir, "binding.json", 65536)?
            .map(|b| Binding::parse(&b))
            .transpose()?
            .map(|b| Self { env: b.env, org: b.org });
        let Some(bytes) = fsx::read_at(&dir, Self::FILE, 65536)? else { return Ok(binding) };
        let reserved: Self =
            serde_json::from_slice(&bytes).map_err(|_| refused("The tenant reservation is unreadable."))?;
        crate::identity::issuer(&reserved.env, &reserved.org)?;
        reserved.check(binding.as_ref())?;
        Ok(Some(reserved))
    }

    fn check(&self, existing: Option<&Self>) -> Result<()> {
        if let Some(other) = existing {
            if self != other {
                return Err(refused(format!(
                    "This server is reserved for organization {} in {}. Nothing was installed.",
                    other.org, other.env
                )));
            }
        }
        Ok(())
    }

    pub fn reserve(
        &self,
        l: &crate::platform::os::Layout,
        owner: crate::fsx::Owner,
        lock: &crate::apply::MachineLock,
    ) -> Result<()> {
        crate::identity::issuer(&self.env, &self.org)?;
        self.check(Self::read(l, owner)?.as_ref())?;
        let bytes = serde_json::to_vec(self).map_err(|_| refused("Could not encode the tenant reservation."))?;
        crate::fsx::write_at(&lock.dir, Self::FILE, &bytes, 0o644, owner)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn want(org: &str) -> Want {
        Want { org: org.into(), uid: 501, env: "prod".into(), profile: PROFILE.into(), runtime: RUNTIME.into() }
    }

    const A: &str = "7c1e2a3b-4d5e-4f60-8a71-92b3c4d5e6f7";
    const B: &str = "0d0e0f10-1112-4314-8516-171819202122";

    #[test]
    fn the_same_binding_is_accepted_and_a_foreign_org_is_refused_by_name() {
        let b = want(A).new_binding().unwrap();
        b.check_same(&want(A)).unwrap();
        let e = b.check_same(&want(B)).unwrap_err();
        assert_eq!(e.kind, crate::error::Kind::Refused);
        assert!(e.reason.contains(A) && e.reason.contains(B) && e.reason.contains("before any change"), "{e}");
        let mut other_env = want(A);
        other_env.env = "dev".into();
        assert!(b.check_same(&other_env).unwrap_err().reason.contains("environment prod"));
    }

    #[test]
    fn a_binding_round_trips_and_garbage_is_refused() {
        let b = want(A).new_binding().unwrap();
        assert_eq!(Binding::parse(&b.bytes()).unwrap(), b);
        assert!(Binding::parse(b"{}").is_err());
        assert!(Binding::parse(b"not json").is_err());
    }

    /// The reservation is the file `ekka enclave key` and `ekka enclave enroll` read on a server, in the shape they
    /// read (`ekka`'s own fixture): `D/machine/tenant-reservation.json`, `{"org": <tenant id>, "env": <tier>}`, a
    /// regular file root owns, reached through folders root owns, none of them writable by anyone else. One someone
    /// loosened is written back so by the next reservation, so `ekka` never meets a file it refuses.
    #[test]
    fn the_reservation_is_the_file_and_shape_ekka_reads_before_it_enrolls() {
        use crate::apply::{Ctx, MachineLock};
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::path::PathBuf;
        let on_a_server =
            Path::new(crate::platform::SERVER_STATE).join(crate::platform::MACHINE_FOLDER).join(Tenant::FILE);
        assert_eq!(on_a_server, Path::new("/var/lib/ekka-desk-host/machine/tenant-reservation.json"));
        const ORG: &str = "0f6c1a52-3a3e-4f43-9a1e-5a9c8b7d6e01";
        let fixture = format!(r#"{{"org":"{ORG}","env":"prod"}}"#);
        let theirs: Tenant = serde_json::from_str(&fixture).unwrap();
        let r = crate::apply::tests::rig();
        let root = crate::apply::tests::me();
        let lock = MachineLock::take(&r.layout, root, &mut Ctx::apply()).unwrap();
        theirs.reserve(&r.layout, root, &lock).unwrap();
        let file = r.layout.ekka_dev().join(Tenant::FILE);
        let written: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(written, serde_json::json!({"org": ORG, "env": "prod"}), "exactly the fields ekka reads");
        // As `ekka` opens it, from the top down: never a link, its owner root's, writable by nobody else.
        let trusted = |p: &Path, folder: bool| {
            let m = std::fs::symlink_metadata(p).unwrap();
            let kind = if folder { m.is_dir() } else { m.is_file() };
            assert!(kind && m.uid() == root.uid && m.mode() & 0o022 == 0, "{} is {:o}", p.display(), m.mode());
        };
        let mut at = PathBuf::from(&r.layout.top);
        trusted(&at, true);
        for part in file.strip_prefix(&r.layout.top).unwrap().components() {
            at.push(part);
            trusted(&at, at != file);
        }
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o7777;
        assert_eq!(mode(&file), 0o644);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        theirs.reserve(&r.layout, root, &lock).unwrap();
        assert_eq!(mode(&file), 0o644, "a loosened reservation is written back root's alone");
    }

    #[test]
    fn only_this_releases_profile_and_runtime_are_accepted() {
        want(A).check().unwrap();
        let mut w = want(A);
        w.runtime = "podman".into();
        assert!(w.check().is_err());
        let mut w = want(A);
        w.org = "my-org-slug".into();
        assert!(w.check().unwrap_err().reason.contains("tenant id"));
        let mut w = want(A);
        w.uid = 0;
        assert!(w.check().is_err());
    }
}
