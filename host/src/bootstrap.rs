//! The gateway's setup: the `desks` workspace, its members, and the provider profiles the ceiling record names (the
//! shipped ones and the organization's own), each read back before the host is called ready.
//!
//! An organization profile is imported only once install has checked it and listed it in the ceiling record
//! (`waiting` names the ones it has not). Every organization profile setup finds at the gateway is recorded, as it is
//! or not, and one the last setup recorded is carried forward while its file waits for install: so a profile changed
//! in place, and then renamed or taken out, is still removed. A profile whose file is gone is removed, but only when no
//! provider is made from it: the desks grant names providers, and every provider it can name is at the gateway. While
//! one is, the profile stays, and setup says it is not ready, naming those providers.
//!
//! Who made a profile is the gateway's `source`: `user` is an import, so this host's; `builtin` and `interceptor/...`
//! are the gateway's own, never imported over and never removed. Any other value, an empty one included, cannot be
//! told apart: such a profile is recorded, never imported over and never removed, and setup is not ready, naming it.
//!
//! A rule `ekka desk create` imported from a desk repository carries the annotation `ekka.ai/managed-by:
//! ekka-desk-create` (`MANAGED_BY`, `DESK_CREATE`). It is create's: install never removes it, never imports over it
//! and never records it as the organization's, so no later setup can retire it. A file of the same name in the folder
//! is named as a problem and left out.
//!
//! The workspace's members are EXACTLY the Enclave, the adapter and the people Govern grants the gateway
//! (`person/{user}`), all ordinary members. A person missing is added; a member with another
//! role is put back to its role; a member nobody wants (a person whose grant was revoked, an old Enclave) is
//! removed. Each change is named in the report. Govern is the authority for who may use the desks: a person with
//! no live grant gets no desk pass, and setup makes the gateway agree.
//!
//! It runs on a one-time EKKA setup pass held in memory only: never written, never printed, never passed to
//! another program. Two small traits keep the two outside parties apart: `SetupPass` obtains the pass (Govern's
//! exchange of a setup authorization, `gateway_setup`), and `GatewayAdmin` makes the gateway calls with it. Every
//! step reads first and changes only what differs, so running it twice, or again after an interruption, ends in the
//! same state. A profile that differs at the gateway is reported and left alone, never changed silently. When the
//! pass has expired the run stops and asks for a fresh authorization.

use std::fmt;
use std::time::{Duration, SystemTime};

use serde::Serialize;
use serde_json::Value;

use crate::platform::os::WORKSPACE;
use crate::profiles::{OrgProfile, OrgRecord, OrgState};

/// A one-time setup pass. Its token is never shown: `Debug` prints only its lifetime.
pub struct Pass {
    token: String,
    expires_at: SystemTime,
}

impl Pass {
    pub fn new(token: String, expires_at: SystemTime) -> Self {
        Pass { token, expires_at }
    }
    /// The bearer, for the gateway call that needs it and nothing else (`gateway_grpc`).
    pub fn bearer(&self) -> &str {
        &self.token
    }
    pub fn expired(&self, now: SystemTime) -> bool {
        // A margin, so a call never starts on a pass about to end.
        now + Duration::from_secs(10) >= self.expires_at
    }
}

impl fmt::Debug for Pass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pass")
            .field("token", &"<held in memory, never shown>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        // Overwrite the bearer before its memory is released.
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Why a setup step stopped. Never carries the pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// Waiting on something outside this host (no issuer yet, no subject yet); nothing was changed.
    Pending(String),
    /// The pass ended part way: what is done stays done; a fresh authorization resumes.
    Expired,
    /// The gateway refused or failed; the reason names the step.
    Failed(String),
    /// Govern refused the authorization (used, closed, expired, or its opener no longer may); nothing was changed
    /// at the gateway. A fresh authorization is needed.
    Refused(String),
}

/// Obtains the one-time setup pass. Govern's exchange implements this when it is available.
pub trait SetupPass {
    fn obtain(&mut self, gateway_audience: &str) -> Result<Pass, Stop>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Member {
    pub subject: String,
    pub role: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderProfile {
    pub name: String,
    pub definition: Value,
    /// Who made it, as the gateway lists it: `user` for an import, `builtin` for the gateway's own. `None` for a
    /// profile this host wants.
    pub source: Option<String>,
}

/// Who made a profile the gateway holds, by its `source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// `user`: imported, as this host imports.
    Imported,
    /// `builtin` or `interceptor/...`: the gateway's own.
    Gateway,
    /// Anything else, an empty value included (or none said): it cannot be told.
    Unknown,
}

impl ProviderProfile {
    pub fn made(&self) -> Made {
        match self.source.as_deref() {
            Some(IMPORTED) => Made::Imported,
            Some(s) if s == "builtin" || s.starts_with("interceptor/") => Made::Gateway,
            _ => Made::Unknown,
        }
    }

    /// Imported (by this host or another importer), so not one of the gateway's own.
    pub fn imported(&self) -> bool {
        self.made() == Made::Imported
    }

    /// A rule `ekka desk create` imported from a desk repository: its annotation `MANAGED_BY` is `DESK_CREATE`.
    /// Install never removes it, never imports over it and never records it as the organization's.
    pub fn create_managed(&self) -> bool {
        self.definition["annotations"][MANAGED_BY] == DESK_CREATE
    }
}

/// The annotation a provider profile carries when `ekka desk create` imported it from a desk repository, and its
/// value. The gateway keeps an importer's annotations as given; install reads them back from `profiles`.
pub const MANAGED_BY: &str = "ekka.ai/managed-by";
pub const DESK_CREATE: &str = "ekka-desk-create";

/// The source the gateway gives a profile that was imported.
pub const IMPORTED: &str = "user";

/// The gateway calls setup makes, each with the pass.
pub trait GatewayAdmin {
    /// Whether this client can reach the gateway's admin API at all; asked before any authorization is redeemed,
    /// so one is never spent on a client that cannot use the pass.
    fn available(&self) -> Result<(), String> {
        Ok(())
    }
    fn workspace_exists(&mut self, pass: &Pass, name: &str) -> Result<bool, Stop>;
    fn create_workspace(&mut self, pass: &Pass, name: &str) -> Result<(), Stop>;
    fn members(&mut self, pass: &Pass, workspace: &str) -> Result<Vec<Member>, Stop>;
    fn add_member(&mut self, pass: &Pass, workspace: &str, member: &Member) -> Result<(), Stop>;
    /// Removes a member; one already gone is not an error.
    fn remove_member(&mut self, pass: &Pass, workspace: &str, subject: &str) -> Result<(), Stop>;
    fn profiles(&mut self, pass: &Pass) -> Result<Vec<ProviderProfile>, Stop>;
    fn import_profiles(&mut self, pass: &Pass, profiles: &[ProviderProfile]) -> Result<(), Stop>;
    /// Removes a platform profile; one already gone is not an error.
    fn delete_profile(&mut self, pass: &Pass, name: &str) -> Result<(), Stop>;
    /// The names of the providers in `workspace` made from the profile `profile`.
    fn providers_using(&mut self, pass: &Pass, workspace: &str, profile: &str) -> Result<Vec<String>, Stop>;
    /// Whether a profile the gateway holds (`have`, as `profiles` gave it) is this release's (`want`).
    fn same_definition(&self, have: &Value, want: &Value) -> bool {
        have == want
    }
}

/// The state setup brings the gateway to.
#[derive(Debug, Clone, PartialEq)]
pub struct Desired {
    pub workspace: String,
    /// This machine's own members: its Enclave and its adapter.
    pub members: Vec<Member>,
    /// The people Govern grants the gateway, as `person/{user}`, sorted, each once.
    pub people: Vec<String>,
    /// The shipped profiles, then the organization's own.
    pub profiles: Vec<ProviderProfile>,
    /// The organization's own profiles among them, by name and the SHA-256 of each file.
    pub organization: Vec<OrgRecord>,
    /// Organization profiles in the folder that install has not listed in the ceiling record (a file added since, or
    /// a set install refused): never imported; setup is not ready while there is one.
    pub waiting: Vec<String>,
    /// Organization profiles an earlier setup found at the gateway whose files are gone: each leaves the gateway
    /// unless a provider is made from it.
    pub retire: Vec<OrgRecord>,
    /// Organization profiles an earlier setup found at the gateway whose files are waiting for install: still
    /// recorded while the gateway holds them, so they can be removed later.
    pub carried: Vec<OrgRecord>,
}

/// The most people one setup takes: far above a desk server's team, and a bound on what stdin may hold.
pub const MAX_PEOPLE: usize = 1000;

/// `person/` and a UUID in its canonical lowercase form: the subject a person's desk pass carries.
pub fn is_person_subject(s: &str) -> bool {
    s.strip_prefix("person/").is_some_and(|id| {
        id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
            })
    })
}

impl Desired {
    /// The same state with exactly these people as members too. Refused unless each is a person's subject.
    pub fn with_people(mut self, people: Vec<String>) -> Result<Self, Stop> {
        if people.len() > MAX_PEOPLE {
            return Err(Stop::Failed(format!("more than {MAX_PEOPLE} people were given; none was used")));
        }
        if let Some(n) = people.iter().position(|p| !is_person_subject(p)) {
            return Err(Stop::Failed(format!(
                "person {} of {} is not a person's subject (person/ and a lowercase UUID); none was used",
                n + 1,
                people.len()
            )));
        }
        let mut people = people;
        people.sort();
        people.dedup();
        self.people = people;
        Ok(self)
    }

    /// Every member the workspace must hold: this machine's two, then the people.
    pub fn all_members(&self) -> Vec<Member> {
        self.members
            .iter()
            .cloned()
            .chain(self.people.iter().map(|p| Member { subject: p.clone(), role: "user".into() }))
            .collect()
    }

    /// The `desks` workspace, the two subjects as ordinary members, and every profile the ceiling names: the shipped
    /// ones and the organization's own (`org`, read and checked by `profiles::read_org`).
    pub fn for_subjects(enclave: &str, adapter: &str, org: &[OrgProfile]) -> Result<Self, Stop> {
        let profiles = crate::profiles::all(org).map_err(Stop::Failed)?;
        Ok(Desired {
            workspace: WORKSPACE.into(),
            members: vec![
                Member { subject: enclave.into(), role: "user".into() },
                Member { subject: adapter.into(), role: "user".into() },
            ],
            people: Vec::new(),
            profiles,
            organization: org.iter().map(|o| o.record(OrgState::Waiting)).collect(),
            waiting: Vec::new(),
            retire: Vec::new(),
            carried: Vec::new(),
        })
    }

    /// The same state, with these organization profiles in the folder but not yet in the ceiling record.
    pub fn waiting(mut self, names: Vec<String>) -> Self {
        self.waiting = names;
        self
    }

    /// The same state, given what the last setup found of the organization's at the gateway: each one whose file is
    /// gone is to leave it, and each one whose file waits for install is carried forward. A shipped profile, or one
    /// whose file is still in the folder, never leaves.
    pub fn after(mut self, found: &[OrgRecord]) -> Self {
        let org =
            |l: &&OrgRecord| !crate::profiles::is_builtin(&l.name) && !self.profiles.iter().any(|p| p.name == l.name);
        self.retire = found.iter().filter(org).filter(|l| !self.waiting.contains(&l.name)).cloned().collect();
        self.carried = found.iter().filter(org).filter(|l| self.waiting.contains(&l.name)).cloned().collect();
        self
    }
}

impl Desired {
    /// A digest of what this machine alone decides: the workspace, its own two members and the profiles. The
    /// record of a finished setup names it, so `status` can tell a setup made for another Enclave, installation or
    /// set of profiles from this one. The people are not in it: Govern decides them, and the record lists them.
    pub fn digest(&self) -> String {
        let doc = serde_json::json!({
            "workspace": self.workspace,
            "members": self.members.iter().map(|m| serde_json::json!({"subject": m.subject, "role": m.role}))
                .collect::<Vec<_>>(),
            "profiles": self.profiles.iter().map(|p| serde_json::json!({"name": p.name, "definition": p.definition}))
                .collect::<Vec<_>>(),
        });
        crate::util::sha256_hex(doc.to_string().as_bytes())
    }
}

/// What setup did and found, secret-free.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    pub changed: Vec<String>,
    pub ready: bool,
    pub problems: Vec<String>,
    /// Every organization profile found at the gateway on reading back: as its file (`Loaded`), not as its file
    /// (`Differs`), or kept with its file gone because a provider is still made from it (`Leaving`).
    pub organization: Vec<OrgRecord>,
    /// The workspace's members as read back by a members-only reconcile, exactly as the gateway listed them. Empty
    /// when nothing was read back. Not part of setup's own report.
    #[serde(skip)]
    pub members: Vec<Member>,
}

fn live<'a>(pass: &'a Pass, now: &dyn Fn() -> SystemTime) -> Result<&'a Pass, Stop> {
    if pass.expired(now()) {
        Err(Stop::Expired)
    } else {
        Ok(pass)
    }
}

/// Brings the gateway to `want` with one setup pass, then reads everything back.
pub fn reconcile(
    passes: &mut dyn SetupPass,
    gateway: &mut dyn GatewayAdmin,
    audience: &str,
    want: &Desired,
    now: &dyn Fn() -> SystemTime,
) -> Result<Report, Stop> {
    let pass = passes.obtain(audience)?;
    let mut r = Report::default();

    if !gateway.workspace_exists(live(&pass, now)?, &want.workspace)? {
        gateway.create_workspace(live(&pass, now)?, &want.workspace)?;
        r.changed.push(format!("created the {} workspace", want.workspace));
    }
    apply_members(gateway, &pass, want, now, &mut r)?;
    let have = gateway.profiles(live(&pass, now)?)?;
    let missing: Vec<ProviderProfile> =
        want.profiles.iter().filter(|p| !have.iter().any(|h| h.name == p.name)).cloned().collect();
    let dir = crate::profiles::ORG_DIR;
    let org = |name: &str| want.organization.iter().any(|o| o.name == name);
    // An organization name the gateway holds and did not get from an import: never imported over it.
    let not_ours = |h: &ProviderProfile| org(&h.name) && h.made() != Made::Imported;
    for p in &want.profiles {
        if let Some(h) = have.iter().find(|h| h.name == p.name) {
            if h.create_managed() {
                r.problems.push(format!(
                    "the {} profile at the gateway is a rule ekka desk create manages from a desk repository, so \
                     {} was not imported over it. Remove the file from {dir}, or give it another name",
                    p.name,
                    if org(&p.name) { format!("its file in {dir}") } else { "this release's".to_string() }
                ));
            } else if not_ours(h) && h.made() == Made::Gateway {
                r.problems.push(format!(
                    "the {} profile in {dir} has the name of a profile the gateway holds of its own (source {}); it \
                     was not imported. Give the file another name",
                    p.name,
                    h.source.as_deref().unwrap_or_default()
                ));
            } else if not_ours(h) {
                // Said once, with every other organization profile of an unknown source, after reading back.
            } else if !gateway.same_definition(&h.definition, &p.definition) {
                let source = if org(&p.name) { format!("its file in {dir}") } else { "this release's".to_string() };
                r.problems
                    .push(format!("the {} profile at the gateway differs from {source}; it was left as it is", p.name));
            }
        }
    }
    for name in &want.waiting {
        r.problems.push(format!(
            "the {name} profile in {dir} is not in the desks' limits yet, so it was not imported: run sudo \
             ekka-desk-host install, which checks it and lists it"
        ));
    }
    if !missing.is_empty() {
        gateway.import_profiles(live(&pass, now)?, &missing)?;
        r.changed.extend(missing.iter().map(|p| format!("imported the {} profile", p.name)));
    }
    // The organization's profiles whose files are gone: each leaves, unless a provider is still made from it. Only an
    // imported profile is ever removed, never one of the gateway's own.
    let mut removed = Vec::new();
    for old in &want.retire {
        // Only a profile this host could have imported: never one of the gateway's own, never a rule create manages.
        let removable = |h: &ProviderProfile| h.name == old.name && h.imported() && !h.create_managed();
        if want.profiles.iter().any(|p| p.name == old.name) {
            continue;
        }
        let Some(listed) = have.iter().find(|h| removable(h)) else {
            continue;
        };
        let users = gateway.providers_using(live(&pass, now)?, &want.workspace, &old.name)?;
        if users.is_empty() {
            let current = gateway.profiles(live(&pass, now)?)?;
            if !current.iter().any(|h| removable(h) && h.definition == listed.definition) {
                continue;
            }
            gateway.delete_profile(live(&pass, now)?, &old.name)?;
            r.changed.push(format!("removed the {} profile: its file is no longer in {dir}", old.name));
            removed.push(old.name.clone());
        } else {
            r.problems.push(format!(
                "the {} profile's file is no longer in {dir}, and the gateway keeps it while these providers are made \
                 from it: {}. Remove them, or put the file back, then run install again",
                old.name,
                users.join(", ")
            ));
        }
    }

    // Read everything back: ready only when the gateway holds exactly what was wanted.
    if !gateway.workspace_exists(live(&pass, now)?, &want.workspace)? {
        r.problems.push(format!("the {} workspace is not there on reading back", want.workspace));
    }
    read_back_members(gateway, &pass, want, now, &mut r)?;
    let profiles = gateway.profiles(live(&pass, now)?)?;
    let exact = |p: &ProviderProfile| {
        profiles
            .iter()
            .any(|h| h.name == p.name && !not_ours(h) && gateway.same_definition(&h.definition, &p.definition))
    };
    for p in &want.profiles {
        let held_by_another = |h: &ProviderProfile| h.name == p.name && (not_ours(h) || h.create_managed());
        if !exact(p) && !have.iter().any(held_by_another) {
            r.problems.push(format!("the {} profile does not read back exactly", p.name));
        }
    }
    for name in &removed {
        if profiles.iter().any(|h| &h.name == name) {
            r.problems.push(format!("the {name} profile is still at the gateway on reading back"));
        }
    }
    // Every organization profile at the gateway is recorded, as its file or not, so a later setup can still remove it:
    // the wanted ones, those whose files wait for install, and those whose files are gone. Only the gateway's own is
    // let go, and only once its file is gone.
    let mut found = Vec::new();
    // A rule create manages is create's: never recorded as the organization's, so no later setup removes it.
    let held = |name: &str| profiles.iter().find(|h| h.name == name && !h.create_managed());
    for o in &want.organization {
        if let Some(h) = held(&o.name) {
            let p = want.profiles.iter().find(|p| p.name == o.name);
            let state = if h.imported() && p.is_some_and(&exact) { OrgState::Loaded } else { OrgState::Differs };
            found.push((OrgRecord { state, ..o.clone() }, h));
        }
    }
    for o in &want.carried {
        if let Some(h) = held(&o.name) {
            found.push((OrgRecord { state: OrgState::Differs, ..o.clone() }, h));
        }
    }
    for old in &want.retire {
        if let Some(h) = held(&old.name).filter(|h| h.made() != Made::Gateway) {
            found.push((OrgRecord { state: OrgState::Leaving, ..old.clone() }, h));
        }
    }
    for (o, h) in &found {
        if h.made() == Made::Unknown {
            r.problems.push(format!(
                "the gateway says the {} profile was made by {:?}, which is neither an import (user) nor its own \
                 (builtin, interceptor/...); this host cannot tell whose it is, so it was not imported over or \
                 removed. Check the gateway",
                o.name,
                h.source.as_deref().unwrap_or_default()
            ));
        }
    }
    r.organization = found.into_iter().map(|(o, _)| o).collect();
    r.problems.dedup();
    r.ready = r.problems.is_empty();
    Ok(r)
}

/// The workspace's members: exactly the wanted ones, each with its role. Read once, then add, correct, and remove.
fn apply_members(
    gateway: &mut dyn GatewayAdmin,
    pass: &Pass,
    want: &Desired,
    now: &dyn Fn() -> SystemTime,
    r: &mut Report,
) -> Result<(), Stop> {
    let wanted = want.all_members();
    let have = gateway.members(live(pass, now)?, &want.workspace)?;
    for m in &wanted {
        match have.iter().find(|h| h.subject == m.subject) {
            Some(h) if h.role == m.role => {}
            Some(h) => {
                gateway.remove_member(live(pass, now)?, &want.workspace, &m.subject)?;
                gateway.add_member(live(pass, now)?, &want.workspace, m)?;
                r.changed
                    .push(format!("made {} a {} member of {} (it was {})", m.subject, m.role, want.workspace, h.role));
            }
            None => {
                gateway.add_member(live(pass, now)?, &want.workspace, m)?;
                r.changed.push(format!("added {} to {}", m.subject, want.workspace));
            }
        }
    }
    for h in &have {
        if !wanted.iter().any(|m| m.subject == h.subject) {
            gateway.remove_member(live(pass, now)?, &want.workspace, &h.subject)?;
            r.changed.push(format!("removed {} from {}", h.subject, want.workspace));
        }
    }
    Ok(())
}

/// Reads the members back: each wanted one with its role, and nobody else. A difference is a problem.
fn read_back_members(
    gateway: &mut dyn GatewayAdmin,
    pass: &Pass,
    want: &Desired,
    now: &dyn Fn() -> SystemTime,
    r: &mut Report,
) -> Result<(), Stop> {
    let wanted = want.all_members();
    let members = gateway.members(live(pass, now)?, &want.workspace)?;
    r.members.clone_from(&members);
    for m in &wanted {
        if !members.contains(m) {
            r.problems.push(format!("{} is not a {} member on reading back", m.subject, m.role));
        }
    }
    for h in &members {
        if !wanted.iter().any(|m| m.subject == h.subject) {
            r.problems.push(format!("{} is still a member of {} on reading back", h.subject, want.workspace));
        } else if !wanted.contains(h) || members.iter().filter(|m| m.subject == h.subject).count() > 1 {
            r.problems.push(format!("{} is also a {} member on reading back", h.subject, h.role));
        }
    }
    Ok(())
}

/// The members alone, as Govern's access feed says them: exactly this machine's two and `want.people`, each read
/// back. The workspace must be there (setup makes it), and no provider profile is read or changed, so a profile that
/// waits for install never holds back an access change.
pub fn reconcile_members(
    passes: &mut dyn SetupPass,
    gateway: &mut dyn GatewayAdmin,
    audience: &str,
    want: &Desired,
    now: &dyn Fn() -> SystemTime,
) -> Result<Report, Stop> {
    let pass = passes.obtain(audience)?;
    let mut r = Report::default();
    if !gateway.workspace_exists(live(&pass, now)?, &want.workspace)? {
        return Err(Stop::Failed(format!(
            "the {} workspace is not there: the gateway's setup makes it (sudo ekka-desk-host install)",
            want.workspace
        )));
    }
    apply_members(gateway, &pass, want, now, &mut r)?;
    read_back_members(gateway, &pass, want, now, &mut r)?;
    r.ready = r.problems.is_empty();
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A gateway in memory, with failures to inject.
    #[derive(Default)]
    pub(crate) struct FakeGateway {
        pub workspaces: Vec<String>,
        pub members: Vec<Member>,
        pub profiles: Vec<ProviderProfile>,
        pub mark_create_managed_on_usage_check: bool,
        pub fail_add_after: Option<usize>,
        pub adds: usize,
        /// Subjects a removal answers for but leaves in place: a gateway that says yes and does not do it.
        pub keep_on_remove: Vec<String>,
        pub bearers_seen: Vec<String>,
        /// The providers in the workspace: (name, the profile it is made from).
        pub providers: Vec<(String, String)>,
    }

    impl FakeGateway {
        fn saw(&mut self, p: &Pass) {
            self.bearers_seen.push(p.bearer().to_string());
        }
    }

    impl GatewayAdmin for FakeGateway {
        fn workspace_exists(&mut self, p: &Pass, name: &str) -> Result<bool, Stop> {
            self.saw(p);
            Ok(self.workspaces.iter().any(|w| w == name))
        }
        fn create_workspace(&mut self, p: &Pass, name: &str) -> Result<(), Stop> {
            self.saw(p);
            self.workspaces.push(name.into());
            Ok(())
        }
        fn members(&mut self, p: &Pass, _ws: &str) -> Result<Vec<Member>, Stop> {
            self.saw(p);
            Ok(self.members.clone())
        }
        fn add_member(&mut self, p: &Pass, _ws: &str, m: &Member) -> Result<(), Stop> {
            self.saw(p);
            if self.fail_add_after == Some(self.adds) {
                return Err(Stop::Failed("the gateway went away".into()));
            }
            self.adds += 1;
            self.members.push(m.clone());
            Ok(())
        }
        fn remove_member(&mut self, p: &Pass, _ws: &str, subject: &str) -> Result<(), Stop> {
            self.saw(p);
            if self.keep_on_remove.iter().any(|k| k == subject) {
                return Ok(());
            }
            self.members.retain(|m| m.subject != subject);
            Ok(())
        }
        fn profiles(&mut self, p: &Pass) -> Result<Vec<ProviderProfile>, Stop> {
            self.saw(p);
            Ok(self.profiles.clone())
        }
        fn import_profiles(&mut self, p: &Pass, profiles: &[ProviderProfile]) -> Result<(), Stop> {
            self.saw(p);
            // What the gateway sets on an import.
            self.profiles
                .extend(profiles.iter().map(|p| ProviderProfile { source: Some(IMPORTED.into()), ..p.clone() }));
            Ok(())
        }
        fn delete_profile(&mut self, p: &Pass, name: &str) -> Result<(), Stop> {
            self.saw(p);
            self.profiles.retain(|x| x.name != name);
            Ok(())
        }
        fn providers_using(&mut self, p: &Pass, _ws: &str, profile: &str) -> Result<Vec<String>, Stop> {
            self.saw(p);
            if self.mark_create_managed_on_usage_check {
                let held = self.profiles.iter_mut().find(|p| p.name == profile).unwrap();
                held.definition["annotations"][MANAGED_BY] = DESK_CREATE.into();
            }
            Ok(self.providers.iter().filter(|(_, t)| t == profile).map(|(n, _)| n.clone()).collect())
        }
    }

    /// Issues passes that live `ttl`, counting how many it issued.
    pub(crate) struct FakeGovern {
        pub issued: Rc<Cell<usize>>,
        pub ttl: Duration,
    }

    impl SetupPass for FakeGovern {
        fn obtain(&mut self, audience: &str) -> Result<Pass, Stop> {
            assert!(audience.starts_with("urn:ekka:desk-gateway:"));
            self.issued.set(self.issued.get() + 1);
            Ok(Pass::new(format!("setup-pass-{}", self.issued.get()), SystemTime::now() + self.ttl))
        }
    }

    fn want() -> Desired {
        Desired::for_subjects(
            "enclave/2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19",
            "adapter/5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
            &[],
        )
        .unwrap()
    }

    const AUD: &str = "urn:ekka:desk-gateway:development:0b6f4a52-1c3d-4e5f-8a9b-0c1d2e3f4a5b";

    fn govern() -> FakeGovern {
        FakeGovern { issued: Rc::new(Cell::new(0)), ttl: Duration::from_secs(120) }
    }

    #[test]
    fn setup_twice_reads_back_one_workspace_both_subjects_and_the_exact_profiles() {
        let mut gw = FakeGateway::default();
        let r1 = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r1.ready, "{:?}", r1.problems);
        assert_eq!(r1.changed.len(), 1 + 2 + 5);
        let r2 = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r2.ready && r2.changed.is_empty(), "{r2:?}");
        assert_eq!(gw.workspaces, ["desks"]);
        assert_eq!(gw.members, want().members);
        let held: Vec<_> = gw.profiles.iter().map(|p| (p.name.clone(), p.definition.clone())).collect();
        let wanted: Vec<_> = want().profiles.iter().map(|p| (p.name.clone(), p.definition.clone())).collect();
        assert_eq!(held, wanted);
        assert!(gw.profiles.iter().all(ProviderProfile::imported));
    }

    #[test]
    fn an_interruption_after_the_first_member_resumes_to_the_same_state() {
        let mut gw = FakeGateway { fail_add_after: Some(1), ..Default::default() };
        let stop = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap_err();
        assert!(matches!(stop, Stop::Failed(_)));
        assert_eq!(gw.members.len(), 1, "the first member was added before the interruption");
        gw.fail_add_after = None;
        let r = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert_eq!(
            r.changed,
            [format!("added {} to desks", want().members[1].subject)]
                .iter()
                .cloned()
                .chain(want().profiles.iter().map(|p| format!("imported the {} profile", p.name)))
                .collect::<Vec<_>>()
        );
        assert_eq!(gw.workspaces.len(), 1, "never a second workspace");
        assert_eq!(gw.members, want().members, "never a duplicate member");
    }

    #[test]
    fn an_expired_pass_stops_and_needs_fresh_authorization() {
        let mut gw = FakeGateway::default();
        let mut g = FakeGovern { issued: Rc::new(Cell::new(0)), ttl: Duration::from_secs(120) };
        let later = || SystemTime::now() + Duration::from_secs(600);
        assert_eq!(reconcile(&mut g, &mut gw, AUD, &want(), &later).unwrap_err(), Stop::Expired);
        assert!(gw.workspaces.is_empty(), "nothing is done on an expired pass");
        let r = reconcile(&mut g, &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r.ready);
        assert_eq!(g.issued.get(), 2, "resuming took a fresh pass");
    }

    #[test]
    fn a_wrong_role_is_put_back_and_a_changed_profile_is_reported_never_changed() {
        let w = want();
        let mut changed = w.profiles[0].clone();
        changed.definition["description"] = "edited at the gateway".into();
        let mut gw = FakeGateway {
            workspaces: vec!["desks".into()],
            members: vec![Member { subject: w.members[0].subject.clone(), role: "admin".into() }],
            profiles: vec![changed.clone()],
            ..Default::default()
        };
        let r = reconcile(&mut govern(), &mut gw, AUD, &w, &SystemTime::now).unwrap();
        assert!(
            r.changed.contains(&format!("made {} a user member of desks (it was admin)", w.members[0].subject)),
            "{r:?}"
        );
        assert!(r.problems.iter().any(|p| p.contains("differs")), "{:?}", r.problems);
        assert!(!r.ready, "the profile still differs");
        assert!(gw.members.contains(&w.members[0]), "an ordinary member again: {:?}", gw.members);
        assert!(!gw.members.iter().any(|m| m.role == "admin"), "no admin left: {:?}", gw.members);
        assert_eq!(gw.profiles[0], changed, "left as it is");
    }

    const ANA: &str = "person/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    const BO: &str = "person/1b2c3d4e-5f6a-4b7c-9d8e-0f1a2b3c4d5e";

    #[test]
    fn the_people_govern_grants_become_members_and_a_revoked_one_leaves() {
        let mut gw = FakeGateway::default();
        let both = want().with_people(vec![BO.into(), ANA.into()]).unwrap();
        let r = reconcile(&mut govern(), &mut gw, AUD, &both, &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert!(
            r.changed.contains(&format!("added {ANA} to desks")) && r.changed.contains(&format!("added {BO} to desks"))
        );
        assert_eq!(gw.members, both.all_members());

        // Bo's grant is revoked at Govern: the next setup is given Ana only, and Bo leaves.
        let ana = want().with_people(vec![ANA.into()]).unwrap();
        let r = reconcile(&mut govern(), &mut gw, AUD, &ana, &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert_eq!(r.changed, [format!("removed {BO} from desks")]);
        assert_eq!(gw.members, ana.all_members());

        // Nobody granted: only this machine's two remain.
        let r = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r.ready && r.changed == [format!("removed {ANA} from desks")], "{r:?}");
        assert_eq!(gw.members, want().members);
    }

    #[test]
    fn a_member_nobody_wants_is_removed_whoever_it_is() {
        let old_enclave =
            Member { subject: "enclave/0d0e0f10-1112-4314-8516-171819202122".into(), role: "admin".into() };
        let setup = Member { subject: "setup/7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7".into(), role: "admin".into() };
        let mut gw = FakeGateway {
            workspaces: vec!["desks".into()],
            members: vec![old_enclave.clone(), setup.clone()],
            ..Default::default()
        };
        let r = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert!(r.changed.contains(&format!("removed {} from desks", old_enclave.subject)), "{r:?}");
        assert!(r.changed.contains(&format!("removed {} from desks", setup.subject)), "{r:?}");
        assert_eq!(gw.members, want().members);
    }

    #[test]
    fn a_member_that_will_not_leave_is_named_and_setup_is_not_ready() {
        let mut gw = FakeGateway { keep_on_remove: vec![BO.into()], ..Default::default() };
        let both = want().with_people(vec![ANA.into(), BO.into()]).unwrap();
        assert!(reconcile(&mut govern(), &mut gw, AUD, &both, &SystemTime::now).unwrap().ready);
        let ana = want().with_people(vec![ANA.into()]).unwrap();
        let r = reconcile(&mut govern(), &mut gw, AUD, &ana, &SystemTime::now).unwrap();
        assert!(!r.ready);
        assert_eq!(r.problems, [format!("{BO} is still a member of desks on reading back")]);
    }

    #[test]
    fn only_a_persons_subject_is_taken_as_a_person() {
        for good in [ANA, BO] {
            assert!(is_person_subject(good), "{good}");
        }
        for bad in [
            "",
            "person/",
            "enclave/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
            "adapter/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
            "person/0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D",
            "person/0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d",
            "person/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d ",
            "person/0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4dx",
            "ekds_0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        ] {
            assert!(!is_person_subject(bad), "{bad:?}");
        }
        let e = want().with_people(vec![ANA.into(), "enclave/x".into()]).unwrap_err();
        assert_eq!(
            e,
            Stop::Failed(
                "person 2 of 2 is not a person's subject (person/ and a lowercase UUID); none was used".into()
            )
        );
        assert!(!format!("{e:?}").contains("enclave/x"), "the bad line is never repeated");
        let twice = want().with_people(vec![BO.into(), ANA.into(), BO.into()]).unwrap();
        assert_eq!(twice.people, [ANA, BO], "sorted, each once");
        let many = vec![ANA.to_string(); MAX_PEOPLE + 1];
        assert!(want().with_people(many).is_err());
    }

    #[test]
    fn the_digest_names_the_subjects_and_the_profiles() {
        let a = want();
        assert_eq!(a.digest(), want().digest());
        let other = Desired::for_subjects(
            "enclave/0d0e0f10-1112-4314-8516-171819202122",
            "adapter/5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
            &[],
        )
        .unwrap();
        assert_ne!(a.digest(), other.digest(), "another Enclave");
        let mut edited = want();
        edited.profiles[0].definition["description"] = "edited".into();
        assert_ne!(a.digest(), edited.digest(), "another profile");
        let with = want().with_people(vec![ANA.into()]).unwrap();
        assert_eq!(a.digest(), with.digest(), "Govern decides the people; the digest is this machine's part");
    }

    /// An organization's profile, as `profiles::read_org` reads it from the folder.
    fn acme() -> Vec<OrgProfile> {
        let (_t, top, dir) = crate::profiles::tests::folder(&[("acme-push.yaml", crate::profiles::tests::GOOD)]);
        crate::profiles::read_org(&top, &dir, crate::profiles::tests::me()).unwrap()
    }

    fn with(org: &[OrgProfile]) -> Desired {
        Desired::for_subjects(
            "enclave/2f8e7d6c-5b4a-4392-8170-6e5d4c3b2a19",
            "adapter/5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d",
            org,
        )
        .unwrap()
    }

    #[test]
    fn an_organization_profile_is_imported_beside_the_shipped_ones_and_a_rerun_changes_nothing() {
        let org = acme();
        let w = with(&org);
        assert_eq!(w.profiles.len(), 6, "the five shipped, then the organization's");
        let mut gw = FakeGateway::default();
        let r = reconcile(&mut govern(), &mut gw, AUD, &w, &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert!(r.changed.contains(&"imported the acme-push profile".to_string()), "{r:?}");
        assert!(r.changed.contains(&"imported the npm-registries profile".to_string()), "{r:?}");
        assert_eq!(r.organization, [org[0].record(OrgState::Loaded)]);
        let imported = gw.profiles.iter().find(|p| p.name == "acme-push").unwrap();
        assert_eq!(imported.definition, crate::profiles::from_yaml(crate::profiles::tests::GOOD).unwrap());
        let again = reconcile(&mut govern(), &mut gw, AUD, &w, &SystemTime::now).unwrap();
        assert!(again.ready && again.changed.is_empty(), "{again:?}");
        assert_eq!(gw.profiles.len(), 6, "nothing twice");
        assert_ne!(w.digest(), want().digest(), "an organization profile is part of what setup was for");
    }

    #[test]
    fn a_removed_profile_leaves_the_gateway_only_once_no_provider_is_made_from_it() {
        let org = acme();
        let mut gw = FakeGateway {
            providers: vec![("acme-push".into(), "acme-push".into()), ("acme-push-2".into(), "acme-push".into())],
            ..Default::default()
        };
        reconcile(&mut govern(), &mut gw, AUD, &with(&org), &SystemTime::now).unwrap();
        // The file is taken out of the folder; the last setup had loaded it.
        let gone = want().after(&[org[0].record(OrgState::Loaded)]);
        assert_eq!(gone.retire, [org[0].record(OrgState::Loaded)]);
        let r = reconcile(&mut govern(), &mut gw, AUD, &gone, &SystemTime::now).unwrap();
        assert!(!r.ready, "refused while providers are made from it");
        assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
        assert!(
            r.problems[0].contains("acme-push, acme-push-2") && r.problems[0].contains("put the file back"),
            "{r:?}"
        );
        assert!(gw.profiles.iter().any(|p| p.name == "acme-push"), "kept");
        assert_eq!(r.organization, [org[0].record(OrgState::Leaving)], "still at the gateway, and recorded");
        // The providers are gone: the next setup removes it, and a setup after that changes nothing.
        gw.providers.clear();
        let r = reconcile(&mut govern(), &mut gw, AUD, &gone, &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert_eq!(r.changed.len(), 1);
        assert!(r.changed[0].starts_with("removed the acme-push profile"), "{r:?}");
        assert!(!gw.profiles.iter().any(|p| p.name == "acme-push"));
        assert!(r.organization.is_empty());
        let r = reconcile(&mut govern(), &mut gw, AUD, &want().after(&r.organization), &SystemTime::now).unwrap();
        assert!(r.ready && r.changed.is_empty(), "{r:?}");
    }

    #[test]
    fn retirement_preserves_a_profile_taken_over_by_create() {
        let org = acme();
        let mut gw = FakeGateway::default();
        reconcile(&mut govern(), &mut gw, AUD, &with(&org), &SystemTime::now).unwrap();
        gw.mark_create_managed_on_usage_check = true;
        let gone = want().after(&[org[0].record(OrgState::Loaded)]);
        let r = reconcile(&mut govern(), &mut gw, AUD, &gone, &SystemTime::now).unwrap();
        assert!(gw.profiles.iter().any(|p| p.name == "acme-push" && p.create_managed()));
        assert!(r.changed.is_empty(), "{r:?}");
    }

    #[test]
    fn a_shipped_profile_or_one_still_wanted_never_retires() {
        let org = acme();
        let found = [
            org[0].record(OrgState::Loaded),
            OrgRecord { name: "github".into(), sha256: "0".repeat(64), state: OrgState::Loaded },
        ];
        assert!(with(&org).after(&found).retire.is_empty());
        assert!(want().waiting(vec!["acme-push".into()]).after(&found).retire.is_empty(), "its file is still there");
        assert_eq!(want().after(&found).retire, [org[0].record(OrgState::Loaded)]);
    }

    /// An organization file named for a profile the gateway holds of its own (`builtin`, `interceptor/...`) is never
    /// imported over it, and the gateway's own is never removed, even once the file is gone.
    #[test]
    fn the_gateways_own_profile_is_never_imported_over_nor_removed() {
        let (_t, top, dir) = crate::profiles::tests::folder(&[(
            "copilot.yaml",
            &crate::profiles::tests::GOOD.replace("acme-push", "copilot"),
        )]);
        let org = crate::profiles::read_org(&top, &dir, crate::profiles::tests::me()).unwrap();
        for source in ["builtin", "interceptor/policy"] {
            let own = ProviderProfile {
                name: "copilot".into(),
                definition: serde_json::json!({"id": "copilot", "displayName": "Copilot"}),
                source: Some(source.into()),
            };
            let mut gw = FakeGateway { profiles: vec![own.clone()], ..Default::default() };
            let r = reconcile(&mut govern(), &mut gw, AUD, &with(&org), &SystemTime::now).unwrap();
            assert!(!r.ready);
            assert!(
                r.problems
                    .iter()
                    .any(|p| p.contains("copilot") && p.contains(&format!("holds of its own (source {source})"))),
                "{:?}",
                r.problems
            );
            assert_eq!(gw.profiles.iter().filter(|p| p.name == "copilot").collect::<Vec<_>>(), [&own], "never over it");
            assert_eq!(r.organization, [org[0].record(OrgState::Differs)], "recorded, so status names it");
            // Its file is gone: the gateway's own stays, and is no longer recorded.
            let r = reconcile(&mut govern(), &mut gw, AUD, &want().after(&r.organization), &SystemTime::now).unwrap();
            assert!(r.ready, "{:?}", r.problems);
            assert!(gw.profiles.contains(&own), "never removed");
            assert!(r.organization.is_empty());
        }
    }

    /// A source that is neither an import nor the gateway's own, an empty one included, cannot be told apart: the
    /// profile is recorded, never imported over and never removed, and setup is not ready, naming it and the value.
    #[test]
    fn a_profile_whose_source_cannot_be_told_is_recorded_named_and_never_removed() {
        let org = acme();
        for source in ["", "acme-push.json"] {
            let held = ProviderProfile {
                name: "acme-push".into(),
                definition: org[0].definition.clone(),
                source: Some(source.into()),
            };
            // Its file is in the folder: not imported over, recorded, named.
            let mut gw = FakeGateway { profiles: vec![held.clone()], ..Default::default() };
            let r = reconcile(&mut govern(), &mut gw, AUD, &with(&org), &SystemTime::now).unwrap();
            assert!(!r.ready, "{source:?}");
            let named = format!("the gateway says the acme-push profile was made by {source:?}");
            assert!(r.problems.iter().any(|p| p.starts_with(&named)), "{source:?}: {:?}", r.problems);
            assert_eq!(gw.profiles.iter().filter(|p| p.name == "acme-push").collect::<Vec<_>>(), [&held]);
            assert_eq!(r.organization.len(), 1, "recorded: {:?}", r.organization);
            // Its file is gone: never removed, still recorded, still named.
            let r = reconcile(&mut govern(), &mut gw, AUD, &want().after(&r.organization), &SystemTime::now).unwrap();
            assert!(!r.ready && r.problems.iter().any(|p| p.starts_with(&named)), "{source:?}: {:?}", r.problems);
            assert!(gw.profiles.contains(&held), "{source:?}: never removed");
            assert_eq!(r.organization, [org[0].record(OrgState::Leaving)], "{source:?}: still recorded");
        }
    }

    /// A rule `ekka desk create` imported from the desk repository (annotated `ekka.ai/managed-by: ekka-desk-create`)
    /// is create's, not install's: install never removes it, never imports over it and never records it as the
    /// organization's, even when an earlier setup loaded a file of that name that is gone now. A file of that name
    /// still in the folder is named as a problem, and the rule is left as it is.
    #[test]
    fn a_rule_desk_create_manages_survives_install() {
        let org = acme();
        let mut definition = org[0].definition.clone();
        definition["annotations"] = serde_json::json!({"ekka.ai/managed-by": "ekka-desk-create"});
        let created = ProviderProfile { name: "acme-push".into(), definition, source: Some(IMPORTED.into()) };
        // The migration: an earlier setup loaded acme-push from its file; the file is gone, and create now keeps the
        // rule of that name, which no provider is made from yet.
        let mut gw = FakeGateway { profiles: vec![created.clone()], ..Default::default() };
        let gone = want().after(&[org[0].record(OrgState::Loaded)]);
        let r = reconcile(&mut govern(), &mut gw, AUD, &gone, &SystemTime::now).unwrap();
        assert!(r.ready, "{:?}", r.problems);
        assert!(gw.profiles.contains(&created), "never removed: {r:?}");
        assert!(r.organization.is_empty(), "never recorded as the organization's: {r:?}");
        assert!(r.changed.iter().all(|c| !c.contains("acme-push")), "{r:?}");
        // A rule create made that install never knew of: untouched, and a rerun changes nothing.
        let r = reconcile(&mut govern(), &mut gw, AUD, &want(), &SystemTime::now).unwrap();
        assert!(r.ready && r.changed.is_empty() && gw.profiles.contains(&created), "{r:?}");
        // A file of the same name is in the folder: never imported over the rule, never recorded, and named.
        let r = reconcile(&mut govern(), &mut gw, AUD, &with(&org), &SystemTime::now).unwrap();
        assert!(!r.ready);
        assert_eq!(r.problems.len(), 1, "named once, as create's: {:?}", r.problems);
        assert!(
            r.problems.iter().any(|p| p.contains("acme-push") && p.contains("ekka desk create manages")),
            "{:?}",
            r.problems
        );
        assert_eq!(gw.profiles.iter().filter(|p| p.name == "acme-push").collect::<Vec<_>>(), [&created]);
        assert!(r.organization.is_empty(), "{r:?}");
    }

    #[test]
    fn the_pass_is_held_in_memory_and_never_shown() {
        let p = Pass::new("secret-bearer".into(), SystemTime::now() + Duration::from_secs(60));
        assert!(!format!("{p:?}").contains("secret-bearer"));
        let report = reconcile(&mut govern(), &mut FakeGateway::default(), AUD, &want(), &SystemTime::now).unwrap();
        assert!(!serde_json::to_string(&report).unwrap().contains("setup-pass"));
    }
}
