//! Removing every desk of this installation from Docker, for `uninstall --purge`.
//!
//! A desk's files are in its container and its volumes, so "removed" is said only after Docker, asked again, shows
//! none of them. An answer that is short, warns, or names something this installation cannot be sure of is an error,
//! never "nothing there": the caller then keeps the records a later purge needs.
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::desks::{LABEL_GATEWAY, LABEL_ID};
use crate::error::{failed, refused, Result};
use crate::runtime::docker::Docker;

/// The key the first servers' uninstall looked for. The OpenShell releases this kit installed (0.1.4, 0.1.9) write
/// `LABEL_GATEWAY`; anything under this one is held to the same proof of being a desk's.
const LABEL_GATEWAY_BEFORE: &str = "openshell.sandbox_namespace";
const LABEL_MANAGED_BY: &str = "openshell.ai/managed-by";

/// How long Docker may take to finish what it was asked to remove.
const SETTLE: Duration = Duration::from_secs(15);

/// What Docker holds of a gateway's desks.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub desks: BTreeSet<String>,
    pub containers: BTreeSet<String>,
    pub volumes: BTreeSet<String>,
}

impl Found {
    pub fn is_empty(&self) -> bool {
        self.containers.is_empty() && self.volumes.is_empty()
    }

    pub fn counts(&self) -> String {
        format!("{} desks ({} containers, {} volumes)", self.desks.len(), self.containers.len(), self.volumes.len())
    }

    /// Takes in one list of Docker's. `key` names each entry (`Id`, `Name`).
    fn add(&mut self, list: &Value, what: &str, key: &str, label: &str, gateway: &str) -> Result<()> {
        let rows = list.as_array().ok_or_else(|| failed(format!("Docker's list of desk {what}s is not a list")))?;
        for row in rows {
            let name = row[key].as_str().unwrap_or("");
            // It goes into a request's path: only the characters Docker itself allows in one.
            let sound = name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
            if !sound {
                return Err(failed(format!("Docker listed a desk {what} without a usable name")));
            }
            let has = |k: &str| row["Labels"][k].as_str().unwrap_or("");
            if has(label) != gateway || has(LABEL_MANAGED_BY) != "openshell" || has(LABEL_ID).is_empty() {
                return Err(refused(format!(
                    "the {what} {name} has this server's desk label but not all that OpenShell writes on a desk's, so \
                     it may not be this installation's. Look at it with `docker inspect {name}`. If it is yours to \
                     delete, remove it with docker, then purge again"
                )));
            }
            self.desks.insert(has(LABEL_ID).into());
            if what == "volume" { &mut self.volumes } else { &mut self.containers }.insert(name.into());
        }
        Ok(())
    }
}

/// Everything Docker holds with `gateway`'s label, or an error when it did not say for certain.
pub fn inventory(docker: &Docker, gateway: &str) -> Result<Found> {
    let mut found = Found::default();
    for label in [LABEL_GATEWAY, LABEL_GATEWAY_BEFORE] {
        found.add(&docker.labelled(label, gateway)?, "container", "Id", label, gateway)?;
        found.add(&docker.labelled_volumes(label, gateway)?, "volume", "Name", label, gateway)?;
    }
    Ok(found)
}

/// Removes what `inventory` finds, containers first, and returns it once Docker shows none of it is left. The gateway
/// must be stopped, or it could make more meanwhile.
pub fn remove(docker: &Docker, gateway: &str) -> Result<Found> {
    remove_within(docker, gateway, SETTLE)
}

fn remove_within(docker: &Docker, gateway: &str, settle: Duration) -> Result<Found> {
    let found = inventory(docker, gateway)?;
    for id in &found.containers {
        docker.remove(id)?;
    }
    for name in &found.volumes {
        docker.remove_volume(name)?;
    }
    let end = Instant::now() + settle;
    loop {
        let left = inventory(docker, gateway)?;
        if left.is_empty() {
            return Ok(found);
        }
        if Instant::now() >= end {
            return Err(failed(format!("Docker still shows {} after they were removed", left.counts())));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
#[path = "desk_purge_tests.rs"]
mod tests;
