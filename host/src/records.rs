//! The root-owned records EKKA's desk commands read to build a desks grant's limits: the reviewed baseline policy,
//! the desk image by its content id, and the provider ceiling with the largest CPU and memory one desk may have.
//!
//! The Enclave's own user runs those commands, so it must be able to read the records and must never be able to
//! change them: root owns every folder from `/` down, nobody else can write any of them, and each record is
//! replaced whole (`fsx`). The folder is `/private/var/lib/ekka-agent-desks/backend`, the real path the `ekka`
//! runner reads on macOS (its walk from `/` refuses every link, and `/var` is a link on a Mac).

use std::path::Path;

use serde::Serialize;

use crate::apply::Ctx;
use crate::error::{refused, Result};
use crate::fsx::Owner;
use crate::kit;
use crate::profiles::OrgProfile;
use crate::release::DeskImagePin;
use crate::util::is_digest;

/// Where the records live on a Mac, by their real path.
#[cfg(target_os = "macos")]
pub const RECORDS_DIR: &str = "/private/var/lib/ekka-agent-desks/backend";
#[cfg(target_os = "linux")]
pub const RECORDS_DIR: &str = "/var/lib/ekka-agent-desks/backend";
pub const BASELINE: &str = "baseline-policy.json";
pub const IMAGE: &str = "desk-image.json";
pub const CEILING: &str = "provider-ceiling.json";
/// The most hosts the ceiling may name: the runner refuses more.
pub const MAX_HOSTS: usize = 64;
const MAX_POLICY: usize = 1024 * 1024;

/// The largest CPU and memory a single desk may be given. The runner refuses a ceiling outside these ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub max_cpu_millicores: u64,
    pub max_memory_mib: u64,
}

/// The most one desk may ever be given, compiled in and enforced by the root step: a request
/// above these is refused, whatever the VM has.
pub const MAX_DESK_CPU_MILLICORES: u64 = 8_000;
pub const MAX_DESK_MEMORY_MIB: u64 = 16_384;

impl Resources {
    pub fn check(&self) -> Result<()> {
        if !(100..=MAX_DESK_CPU_MILLICORES).contains(&self.max_cpu_millicores) {
            return Err(refused(format!("the desk CPU ceiling must be 100 to {MAX_DESK_CPU_MILLICORES} millicores")));
        }
        if !(256..=MAX_DESK_MEMORY_MIB).contains(&self.max_memory_mib) {
            return Err(refused(format!("the desk memory ceiling must be 256 to {MAX_DESK_MEMORY_MIB} MiB")));
        }
        Ok(())
    }

    /// Half of what Docker has (a Mac's VM, or a server itself), so one desk can never take all of it, and never above the compiled-in
    /// maxima.
    pub fn half_of(vm_cpus: u64, vm_memory_bytes: u64) -> Result<Self> {
        let r = Resources {
            max_cpu_millicores: (vm_cpus.saturating_mul(1000) / 2).min(MAX_DESK_CPU_MILLICORES),
            max_memory_mib: (vm_memory_bytes / (1024 * 1024) / 2).min(MAX_DESK_MEMORY_MIB),
        };
        r.check().map_err(|e| refused(format!("Docker has too little for one desk: {}", e.reason)))?;
        Ok(r)
    }

    /// An explicit ceiling must fit in the VM it runs on.
    pub fn fits(&self, vm_cpus: u64, vm_memory_bytes: u64) -> Result<()> {
        self.check()?;
        if self.max_cpu_millicores > vm_cpus.saturating_mul(1000) {
            return Err(refused(format!(
                "the desk CPU ceiling ({} millicores) is more than Docker has ({vm_cpus} CPUs)",
                self.max_cpu_millicores
            )));
        }
        if self.max_memory_mib > vm_memory_bytes / (1024 * 1024) {
            return Err(refused(format!(
                "the desk memory ceiling ({} MiB) is more than Docker has ({} MiB)",
                self.max_memory_mib,
                vm_memory_bytes / (1024 * 1024)
            )));
        }
        Ok(())
    }
}

/// A host the runner's ceiling accepts: two or more labels of lowercase letters, digits and inner hyphens.
pub fn is_host(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    labels.len() >= 2
        && labels.iter().all(|l| {
            let b = l.as_bytes();
            (1..=63).contains(&b.len())
                && edge(b[0])
                && edge(b[b.len() - 1])
                && b.iter().all(|c| edge(*c) || *c == b'-')
        })
}

pub fn baseline_bytes() -> Result<Vec<u8>> {
    let data = kit::BASELINE_POLICY;
    if data.len() > MAX_POLICY {
        return Err(refused("the baseline policy is larger than 1 MiB"));
    }
    match serde_json::from_slice::<serde_json::Value>(data) {
        Ok(serde_json::Value::Object(_)) => Ok(data.to_vec()),
        _ => Err(refused("the baseline policy is not a JSON object")),
    }
}

/// The desk image record, from a published image pinned by digest: never from an image built on this Mac. `id` is
/// the id Docker on this Mac reported for the image it pulled: the pinned index digest (Docker's containerd image
/// store) or the pinned linux/arm64 config digest (the classic store). The runner sends exactly this id to the
/// gateway when a desk is created, so it must be the id Docker here resolves; any other is refused.
pub fn image_bytes(pin: &DeskImagePin, id: &str) -> Result<Vec<u8>> {
    if !is_digest(&pin.image_id) || !is_digest(pin.index_digest()) {
        return Err(refused("the desk image pin is not an image pinned by digest with its content id"));
    }
    if id != pin.index_digest() && id != pin.image_id {
        return Err(refused(format!(
            "the desk image id Docker reported is neither the pinned index digest nor its {} config digest",
            crate::runtime::docker::PLATFORM
        )));
    }
    #[derive(Serialize)]
    struct Image<'a> {
        image: &'a str,
        id: &'a str,
    }
    pretty(&Image { image: &pin.image, id })
}

/// The desk image record for a developer's local build (`--local-build`, dev only): `ekka-desk:local` by its
/// content id, exactly the two fields the runner reads (it refuses any other, so the record carries no `source`;
/// root's `local-build.json` beside it says this is a local build).
pub fn local_image_bytes(image_id: &str) -> Result<Vec<u8>> {
    if !is_digest(image_id) {
        return Err(refused("the local desk image id is not sha256:<64 lowercase hex>"));
    }
    #[derive(Serialize)]
    struct Image<'a> {
        image: &'a str,
        id: &'a str,
    }
    pretty(&Image { image: crate::local_build::LOCAL_IMAGE, id: image_id })
}

/// The desk image record this installation should hold: a local build's image when it names one, otherwise the
/// published pinned image by the id Docker reported for it (`pulled`, from the root plan), otherwise none (desks
/// wait, closed).
pub fn expected_image(
    pin: Option<&DeskImagePin>,
    local: Option<&crate::local_build::LocalBuild>,
    pulled: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    match (local.and_then(|l| l.desk_image.as_ref()), pin) {
        (Some(i), _) => local_image_bytes(&i.image_id).map(Some),
        (None, Some(pin)) => match pulled {
            Some(id) => image_bytes(pin, id).map(Some),
            None => {
                Err(refused("a desk image is pinned but no id Docker reported for it was given; run install again"))
            }
        },
        (None, None) => Ok(None),
    }
}

/// Every desk image record this installation may hold, for `status`, which does not ask Docker: a local build's
/// image, or the pinned image under either id Docker can report for it. Empty: none is pinned (desks wait, closed).
pub fn allowed_images(
    pin: Option<&DeskImagePin>,
    local: Option<&crate::local_build::LocalBuild>,
) -> Result<Vec<Vec<u8>>> {
    match (local.and_then(|l| l.desk_image.as_ref()), pin) {
        (Some(i), _) => Ok(vec![local_image_bytes(&i.image_id)?]),
        (None, Some(pin)) => Ok(vec![image_bytes(pin, pin.index_digest())?, image_bytes(pin, &pin.image_id)?]),
        (None, None) => Ok(Vec::new()),
    }
}

#[derive(Debug, Serialize, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CeilingProfile {
    pub name: String,
    pub hosts: Vec<String>,
}

#[derive(Debug, Serialize, serde::Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    pub profiles: Vec<CeilingProfile>,
    pub hosts: Vec<String>,
    /// The largest CPU and memory one desk may have, when the profile sets one. Left out (never `null`) when it
    /// does not: the runner reads an absent ceiling as none, and a developer's Mac has none in this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
}

impl Ceiling {
    /// The runner's own rules: unique valid names, sorted unique hosts, the hosts the sorted union of the
    /// profiles' (1 to 64), and a resource ceiling within range.
    pub fn check(&self) -> Result<()> {
        let mut names = std::collections::BTreeSet::new();
        let mut union = std::collections::BTreeSet::new();
        let sorted = |h: &[String]| h.iter().all(|x| is_host(x)) && h.windows(2).all(|w| w[0] < w[1]);
        for p in &self.profiles {
            if !crate::profiles::is_name(&p.name) || !names.insert(&p.name) || !sorted(&p.hosts) {
                return Err(refused("the provider ceiling needs unique valid profile names and sorted unique hosts"));
            }
            union.extend(p.hosts.iter().cloned());
        }
        if !(1..=MAX_HOSTS).contains(&self.hosts.len())
            || !sorted(&self.hosts)
            || self.hosts != union.into_iter().collect::<Vec<_>>()
        {
            return Err(refused("the provider ceiling's hosts must be the sorted union of its profiles' (1 to 64)"));
        }
        match &self.resources {
            Some(r) => r.check(),
            None => Ok(()),
        }
    }
}

/// The provider ceiling: every profile this install puts in the gateway (the shipped ones and the organization's
/// own, `org`, listed the same way), the hosts each names, all of them, and the largest CPU and memory one desk may
/// be given. Without a resource ceiling a desks grant carries none, and desks run with no CPU or memory limit at all.
pub fn ceiling(org: &[OrgProfile], resources: Option<Resources>) -> Result<Ceiling> {
    let mut profiles = Vec::new();
    for p in crate::profiles::all(org).map_err(refused)? {
        let hosts = crate::profiles::check(&p.name, &p.definition)
            .map_err(|why| refused(format!("the {} profile: {why}", p.name)))?;
        profiles.push(CeilingProfile { name: p.name, hosts });
    }
    profiles.sort_by(|a, b| a.name.cmp(&b.name));
    let hosts: std::collections::BTreeSet<String> = profiles.iter().flat_map(|p| p.hosts.iter().cloned()).collect();
    if hosts.len() > MAX_HOSTS {
        return Err(refused(format!(
            "the provider profiles name {} hosts together, and the desks' limits hold at most {MAX_HOSTS}; take \
             some out of the organization's profiles in {}. Nothing was changed",
            hosts.len(),
            crate::profiles::ORG_DIR
        )));
    }
    let c = Ceiling { profiles, hosts: hosts.into_iter().collect(), resources };
    c.check()?;
    Ok(c)
}

pub fn ceiling_bytes(org: &[OrgProfile], resources: Option<Resources>) -> Result<Vec<u8>> {
    pretty(&ceiling(org, resources)?)
}

/// The ceiling record root wrote in `dir` (reached from `top` through folders `root` owns that nobody else may
/// write), if there is one.
pub fn read_ceiling(top: &Path, dir: &Path, root: u32) -> Result<Option<Ceiling>> {
    let fd = match crate::fsx::walk_trusted(dir, top, root, None)? {
        crate::fsx::Walk::Found(fd, _) => fd,
        crate::fsx::Walk::Missing(_) => return Ok(None),
    };
    match crate::fsx::read_at(&fd, CEILING, 64 * 1024)? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| refused(format!("{CEILING} is not a ceiling record: run sudo ekka-desk-host install"))),
        None => Ok(None),
    }
}

/// The organization's profiles the ceiling record lists, each by its name and exactly its hosts (what install checked
/// and approved), and the names of those it does not: a file added or changed since install, or a set install
/// refused. Only the first are imported.
pub fn listed(org: &[OrgProfile], ceiling: Option<&Ceiling>) -> (Vec<OrgProfile>, Vec<String>) {
    let (mut yes, mut no) = (Vec::new(), Vec::new());
    for o in org {
        let hosts = crate::profiles::check(&o.name, &o.definition).ok();
        let approved =
            ceiling.is_some_and(|c| c.profiles.iter().any(|p| p.name == o.name && Some(&p.hosts) == hosts.as_ref()));
        if approved {
            yes.push(o.clone());
        } else {
            no.push(o.name.clone());
        }
    }
    (yes, no)
}

fn pretty<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut out = serde_json::to_vec_pretty(v).map_err(|e| refused(format!("a record could not be written: {e}")))?;
    out.push(b'\n');
    Ok(out)
}

/// Writes (or, checking, compares) the records under `dir`, reached from `top`, all owned by `root`. Without a
/// desk image record (`expected_image`), none is written: desks wait, closed, until there is one. `org` is the
/// organization's own profiles, which the ceiling lists beside the shipped ones.
pub fn write(
    ctx: &mut Ctx,
    top: &Path,
    dir: &Path,
    root: Owner,
    desk_image: Option<&[u8]>,
    resources: Option<Resources>,
    org: &[OrgProfile],
) -> Result<()> {
    let mut files = vec![(BASELINE, baseline_bytes()?), (CEILING, ceiling_bytes(org, resources)?)];
    if let Some(record) = desk_image {
        files.push((IMAGE, record.to_vec()));
    }
    let fd = ctx.trusted_dir(top, dir, root.uid, 0o755)?;
    for (name, data) in files {
        ctx.file(fd.as_ref(), dir, name, &data, 0o644, root)?;
    }
    // The adapter digests the baseline at the one path its contract names (contracts 0.83.0: where the installer
    // puts it, read-only); no request or setting names another. The same bytes as the record above.
    let adapter_dir = top.join(crate::platform::os::ADAPTER_BASELINE_DIR);
    let afd = ctx.trusted_dir(top, &adapter_dir, root.uid, 0o755)?;
    ctx.file(afd.as_ref(), &adapter_dir, BASELINE, &baseline_bytes()?, 0o644, root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply::Ctx;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn me() -> Owner {
        Owner { uid: rustix::process::getuid().as_raw(), gid: rustix::process::getgid().as_raw() }
    }

    const ID: &str = "sha256:e1063b44e1063b44e1063b44e1063b44e1063b44e1063b44e1063b44e1063b44";

    fn pin() -> DeskImagePin {
        DeskImagePin { image: format!("ghcr.io/example/desk@sha256:{}", "1".repeat(64)), image_id: ID.into() }
    }
    const RES: Resources = Resources { max_cpu_millicores: 4000, max_memory_mib: 8192 };

    #[test]
    fn the_ceiling_names_every_imported_profile_with_positive_cpu_and_memory() {
        let c = ceiling(&[], Some(RES)).unwrap();
        let names: Vec<_> = c.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["bitbucket", "claude-code", "codex", "github", "npm-registries"]);
        assert!(c.hosts.contains(&"github.com".to_string()));
        let npm = c.profiles.iter().find(|p| p.name == "npm-registries").unwrap();
        assert_eq!(npm.hosts, ["registry.npmjs.org", "registry.yarnpkg.com"]);
        let r = c.resources.unwrap();
        assert!(r.max_cpu_millicores > 0 && r.max_memory_mib > 0);
        // The same hosts the gateway's JSON forms name, and the YAML beside each: the ceiling and the gateway can
        // never disagree.
        for p in &kit::PROVIDERS {
            let json: serde_json::Value = serde_json::from_str(p.json).unwrap();
            let mut from_json: Vec<String> =
                json["endpoints"].as_array().unwrap().iter().map(|e| e["host"].as_str().unwrap().to_string()).collect();
            from_json.sort();
            from_json.dedup();
            let listed = &c.profiles.iter().find(|c| c.name == p.name).unwrap().hosts;
            assert_eq!(&from_json, listed, "{}", p.name);
            let mut from_yaml: Vec<String> = p
                .yaml
                .lines()
                .filter_map(|l| l.trim_start().trim_start_matches("- ").strip_prefix("host: ").map(str::to_string))
                .collect();
            from_yaml.sort();
            from_yaml.dedup();
            assert_eq!(&from_yaml, listed, "{}", p.name);
        }
        let text = String::from_utf8(ceiling_bytes(&[], Some(RES)).unwrap()).unwrap();
        assert!(text.contains("\"max_cpu_millicores\": 4000") && text.ends_with("}\n"), "{text}");
    }

    /// An organization's profile is listed exactly as a shipped one is, so the desks grant can name it.
    #[test]
    fn the_ceiling_lists_an_organizations_profile_as_it_lists_a_shipped_one() {
        let (_t, top, dir) = crate::profiles::tests::folder(&[("acme-push.yaml", crate::profiles::tests::GOOD)]);
        let org = crate::profiles::read_org(&top, &dir, crate::profiles::tests::me()).unwrap();
        let c = ceiling(&org, None).unwrap();
        let names: Vec<_> = c.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["acme-push", "bitbucket", "claude-code", "codex", "github", "npm-registries"]);
        assert_eq!(
            c.profiles[0],
            CeilingProfile { name: "acme-push".into(), hosts: vec!["git.acme.example.com".into()] }
        );
        assert!(c.hosts.contains(&"git.acme.example.com".to_string()), "the union holds its host");
        c.check().unwrap();
        // The runner reads it as it reads the shipped ones.
        let runner: RunnerCeiling = serde_json::from_slice(&ceiling_bytes(&org, None).unwrap()).unwrap();
        assert!(runner.profiles.iter().any(|p| p.name == "acme-push"));
    }

    #[test]
    fn a_ceiling_outside_the_runners_ranges_is_refused() {
        assert!(ceiling(&[], Some(Resources { max_cpu_millicores: 0, max_memory_mib: 8192 })).is_err());
        assert!(ceiling(&[], Some(Resources { max_cpu_millicores: 4000, max_memory_mib: 0 })).is_err());
        assert!(Resources::half_of(1, 256 * 1024 * 1024).is_err(), "a VM too small for one desk is refused");
        let half = Resources::half_of(8, 16 * 1024 * 1024 * 1024).unwrap();
        assert_eq!(half, Resources { max_cpu_millicores: 4000, max_memory_mib: 8192 });
        assert!(Resources { max_cpu_millicores: 9000, max_memory_mib: 1024 }.fits(8, 16 << 30).is_err());
        // The compiled-in maxima hold whatever the VM has.
        let big = Resources::half_of(64, 512 << 30).unwrap();
        assert_eq!((big.max_cpu_millicores, big.max_memory_mib), (MAX_DESK_CPU_MILLICORES, MAX_DESK_MEMORY_MIB));
        assert!(Resources { max_cpu_millicores: MAX_DESK_CPU_MILLICORES + 1, max_memory_mib: 1024 }.check().is_err());
        assert!(Resources { max_cpu_millicores: 1000, max_memory_mib: MAX_DESK_MEMORY_MIB + 1 }.check().is_err());
    }

    /// The runner's ceiling reader, field for field: `resources` may be absent, and nothing else may be added.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct RunnerCeiling {
        profiles: Vec<CeilingProfile>,
        #[serde(default)]
        resources: Option<Resources>,
        hosts: Vec<String>,
    }

    #[test]
    fn a_developer_mac_ceiling_has_no_resources_and_the_runner_reads_it() {
        let bytes = ceiling_bytes(&[], None).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("resources").is_none(), "left out, never null: {v}");
        let runner: RunnerCeiling = serde_json::from_slice(&bytes).unwrap();
        assert!(runner.resources.is_none() && !runner.hosts.is_empty());
        // A profile that sets one still writes it, in the shape the runner reads.
        let with: RunnerCeiling = serde_json::from_slice(&ceiling_bytes(&[], Some(RES)).unwrap()).unwrap();
        assert_eq!(with.resources, Some(RES));
    }

    #[test]
    fn more_hosts_than_the_runner_takes_are_refused_before_any_change() {
        let endpoints: String = (0..60)
            .map(|i| format!("  - {{ host: h{i}.example.com, port: 443, {} }}\n", crate::profiles::tests::REST))
            .collect();
        let (_t, top, dir) = crate::profiles::tests::folder(&[(
            "many.yaml",
            &format!("id: many\ndisplay_name: Many\nbinaries: [/usr/bin/curl]\nendpoints:\n{endpoints}"),
        )]);
        let org = crate::profiles::read_org(&top, &dir, crate::profiles::tests::me()).unwrap();
        let e = ceiling(&org, None).unwrap_err();
        assert!(e.reason.contains("68 hosts together") && e.reason.contains("at most 64"), "{e}");
    }

    #[test]
    fn a_profile_host_the_runner_would_refuse_is_refused() {
        for host in ["Example.COM", "localhost", "*.example.com"] {
            assert!(!is_host(host), "{host}");
        }
        assert!(is_host("a.example.com"));
    }

    #[test]
    fn the_image_record_holds_the_pinned_image_by_the_id_docker_reported_for_it() {
        let index = pin().index_digest().to_string();
        assert!(image_bytes(&DeskImagePin { image: "ekka-desk:local".into(), image_id: ID.into() }, ID).is_err());
        assert!(image_bytes(&DeskImagePin { image: pin().image, image_id: format!("{ID}\n") }, ID).is_err());
        // Docker's containerd image store: the pulled image's id is the index digest, and that is what is recorded.
        let v: serde_json::Value = serde_json::from_slice(&image_bytes(&pin(), &index).unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"image": pin().image, "id": index}));
        // The classic store: its id is the linux/arm64 config digest, and that is what is recorded.
        let v: serde_json::Value = serde_json::from_slice(&image_bytes(&pin(), ID).unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"image": pin().image, "id": ID}));
        // Any other id is refused, so no record names it, and the refusal names this machine's own platform.
        let e = image_bytes(&pin(), &format!("sha256:{}", "3".repeat(64))).unwrap_err();
        assert!(e.reason.contains(&format!("its {} config digest", crate::runtime::docker::PLATFORM)), "{e}");
        #[cfg(target_arch = "x86_64")]
        assert!(!e.reason.contains("arm64"), "{e}");
        assert!(image_bytes(&pin(), "").is_err());
        // A pin without the id Docker reported is no record either; status accepts exactly the two.
        assert!(expected_image(Some(&pin()), None, None).is_err());
        let allowed = allowed_images(Some(&pin()), None).unwrap();
        assert_eq!(allowed, [image_bytes(&pin(), &index).unwrap(), image_bytes(&pin(), ID).unwrap()]);
        assert!(allowed_images(None, None).unwrap().is_empty());
    }

    #[test]
    fn records_are_written_owner_only_writable_and_a_second_write_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("private/var/lib/ekka-agent-desks/backend");
        let mut ctx = Ctx::apply();
        write(&mut ctx, t.path(), &dir, me(), Some(&image_bytes(&pin(), ID).unwrap()), Some(RES), &[]).unwrap();
        // Five folders and three records, then the adapter's two folders and its copy of the baseline.
        assert_eq!(ctx.changes.len(), 11, "{:?}", ctx.changes);
        let adapter = t.path().join(crate::platform::os::ADAPTER_BASELINE_DIR).join(BASELINE);
        assert_eq!(std::fs::read(&adapter).unwrap(), kit::BASELINE_POLICY, "where ekka-backend reads it");
        assert_eq!(std::fs::metadata(&adapter).unwrap().permissions().mode() & 0o7777, 0o644);
        for name in [BASELINE, IMAGE, CEILING] {
            let m = std::fs::metadata(dir.join(name)).unwrap();
            assert_eq!(m.permissions().mode() & 0o7777, 0o644, "{name}: only its owner may write it");
            assert_eq!(m.uid(), me().uid);
        }
        let d = std::fs::metadata(&dir).unwrap();
        assert_eq!(d.permissions().mode() & 0o7777, 0o755, "nobody else may add or rename a record");
        assert_eq!(std::fs::read(dir.join(BASELINE)).unwrap(), kit::BASELINE_POLICY);

        let mut again = Ctx::apply();
        write(&mut again, t.path(), &dir, me(), Some(&image_bytes(&pin(), ID).unwrap()), Some(RES), &[]).unwrap();
        assert!(again.changes.is_empty(), "{:?}", again.changes);
        let mut check = Ctx::check();
        write(
            &mut check,
            t.path(),
            &dir,
            me(),
            Some(&image_bytes(&pin(), ID).unwrap()),
            Some(Resources { max_cpu_millicores: 2000, ..RES }),
            &[],
        )
        .unwrap();
        assert_eq!(check.changes.len(), 1, "a changed ceiling is one change: {:?}", check.changes);
        assert_eq!(
            std::fs::read(dir.join(CEILING)).unwrap(),
            ceiling_bytes(&[], Some(RES)).unwrap(),
            "checking wrote nothing"
        );
    }

    #[test]
    fn a_record_that_is_a_link_is_refused_and_its_target_untouched() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("backend");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(t.path().join("wide-open.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(t.path().join("wide-open.json"), dir.join(CEILING)).unwrap();
        let mut ctx = Ctx::apply();
        let e =
            write(&mut ctx, t.path(), &dir, me(), Some(&image_bytes(&pin(), ID).unwrap()), Some(RES), &[]).unwrap_err();
        assert!(e.reason.contains("provider-ceiling.json is a link"), "{e}");
        assert_eq!(std::fs::read(t.path().join("wide-open.json")).unwrap(), b"{}");
    }

    #[test]
    fn a_local_desk_image_is_recorded_exactly_as_the_runner_reads_it() {
        let lb = crate::local_build::LocalBuild {
            ekka: None,
            ekka_backend: None,
            desk_image: Some(crate::local_build::Image { image_id: ID.into() }),
        };
        let v: serde_json::Value =
            serde_json::from_slice(&expected_image(Some(&pin()), Some(&lb), None).unwrap().unwrap()).unwrap();
        assert_eq!(v, serde_json::json!({"image": "ekka-desk:local", "id": ID}), "only the two fields, no source");
        assert_eq!(
            expected_image(Some(&pin()), Some(&lb), Some(ID)).unwrap(),
            expected_image(Some(&pin()), Some(&lb), None).unwrap()
        );
        assert_eq!(expected_image(Some(&pin()), None, Some(ID)).unwrap().unwrap(), image_bytes(&pin(), ID).unwrap());
        assert_eq!(expected_image(None, None, None).unwrap(), None);
        assert_eq!(allowed_images(Some(&pin()), Some(&lb)).unwrap(), [local_image_bytes(ID).unwrap()]);
        assert!(local_image_bytes("ekka-desk:local").is_err());
    }

    #[test]
    fn a_records_folder_reached_through_a_link_is_refused() {
        // /var is a link on a Mac: the records must be named by their real path, as the runner reads them.
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("private/var")).unwrap();
        std::os::unix::fs::symlink(t.path().join("private/var"), t.path().join("var")).unwrap();
        let mut ctx = Ctx::apply();
        let e = write(
            &mut ctx,
            t.path(),
            &t.path().join("var/lib/ekka-agent-desks/backend"),
            me(),
            Some(&image_bytes(&pin(), ID).unwrap()),
            Some(RES),
            &[],
        )
        .unwrap_err();
        assert!(e.reason.contains("is a link or not a folder"), "{e}");
        assert!(!t.path().join("private/var/lib").exists());
    }
}
