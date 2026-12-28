//! Only installed, read-only image outputs are candidates for cross-worker
//! reuse. No controller record, previous writable overlay or guest can nominate
//! a recipe. The new release always has the current reviewed source identity.
use super::{GuestName, Nix, Recipe, Root, SourceIdentity, StorePath, read_json};
use crate::preparation::inputs::{self, Inputs, Module};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Seed {
    /// Version of the image-authored runtime inventory.
    schema: String,
    /// Machine family whose topology was evaluated.
    profile: String,
    /// Absent if any installed user module has unknown dependencies.
    inputs: Option<Inputs>,
    /// Immutable descriptor outputs, with no dependency on retained derivations.
    guests: BTreeMap<GuestName, StorePath>,
    /// Full ordinary release built alongside the factory reference.
    release: StorePath,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Descriptor {
    Built(Recipe),
    Cached {
        /// Retained Nix context for all referenced guest artifacts.
        output: StorePath,
        /// Measured immutable descriptor passed as data to pure evaluation.
        payload: Value,
    },
}

#[derive(Serialize)]
pub(super) struct Baseline {
    /// Registered release providing the original Nix context.
    release: StorePath,
    /// Unmodified host, setup and deployment policy.
    manifest: Value,
    /// Machine graph in which only personal stores will be replaced.
    topology: Value,
    /// Verified boot disks for the unchanged guest systems.
    roots: Value,
    /// New profile selections, including empty lists on removal.
    applications: BTreeSet<GuestName>,
}

#[derive(Default)]
pub(super) struct Reuse {
    /// Omitted for a cold build or changes requiring host evaluation.
    pub baseline: Option<Box<Baseline>>,
    /// Unchanged outputs used by ordinary host assembly.
    pub descriptors: BTreeMap<GuestName, Descriptor>,
    /// Cache provenance for the new component evidence.
    pub evidence: Option<Observation>,
}

#[derive(Serialize)]
pub(super) struct Observation {
    /// Immutable image inventory used for the decision.
    seed: StorePath,
    /// Retained guest systems, some with independent profile updates.
    guests: BTreeSet<GuestName>,
    /// Guests whose application list must be evaluated independently.
    profiles: BTreeSet<GuestName>,
}

#[derive(Debug, PartialEq)]
enum Change {
    Unchanged,
    Profile,
    System,
}

fn change(name: &GuestName, old: Option<&Module>, new: Option<&Module>) -> Change {
    if old == new {
        return Change::Unchanged;
    }
    let empty = Module::empty();
    let (old, new) = (old.unwrap_or(&empty), new.unwrap_or(&empty));
    if airlock_machine_core::model::APPLICATION_GUESTS.contains(&name.as_str())
        && old.system == new.system
    {
        return Change::Profile;
    }
    Change::System
}

/// Which existing outputs may contribute to a new release. No plan means
/// the machine must be evaluated in full, including all guest constructors.
#[derive(Debug, PartialEq)]
enum Plan {
    /// Only these complete guest descriptors can be retained. Rebuild dom0.
    Guests(BTreeSet<GuestName>),
    /// Retain all guest systems and dom0. Rebuild these personal profiles.
    Profiles(BTreeSet<GuestName>),
}

impl Seed {
    fn plan(&self, current: Option<&Inputs>, names: &BTreeSet<GuestName>) -> Option<Plan> {
        let (old, new) = (self.inputs.as_ref()?, current?);
        if old.shared != new.shared
            || !self.guests.keys().eq(names.iter())
            || old
                .guests
                .keys()
                .chain(new.guests.keys())
                .any(|name| !names.contains(name))
        {
            return None;
        }
        let mut unchanged = BTreeSet::new();
        let mut applications = BTreeSet::new();
        for name in names {
            match change(name, old.guests.get(name), new.guests.get(name)) {
                Change::Unchanged => {
                    unchanged.insert(name.clone());
                }
                Change::Profile => {
                    applications.insert(name.clone());
                }
                Change::System => {}
            }
        }
        // A mixed change requires each changed guest's ordinary constructor,
        // even those with just a profile change. Never mix both assemblers.
        if unchanged.len() + applications.len() == names.len() {
            Some(Plan::Profiles(applications))
        } else {
            Some(Plan::Guests(unchanged))
        }
    }
}

pub(super) fn select(nix: &Nix<'_>, host: &Root, identity: &SourceIdentity) -> Reuse {
    let Some(path) = std::env::var_os("AIRLOCK_COMPONENT_SEED") else {
        return Reuse::default();
    };
    let candidate = || -> Result<Reuse> {
        let path = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid cache path"))?
            .parse()?;
        load(nix, host, identity, path)
    };
    match candidate() {
        Ok(reuse) => reuse,
        Err(error) => {
            eprintln!("Using full machine evaluation: {error}");
            Reuse::default()
        }
    }
}

fn load(nix: &Nix<'_>, host: &Root, identity: &SourceIdentity, path: StorePath) -> Result<Reuse> {
    let seed: Seed = read_json(&nix.physical(&path), super::RECORD_LIMIT)?;
    ensure!(
        seed.schema == "airlock.evaluation-seed.v1" && seed.profile == host.profile,
        "different evaluation seed"
    );
    let current: Option<Inputs> = read_json(
        &nix.physical(&host.source).join(inputs::FILE),
        super::RECORD_LIMIT,
    )?;
    let names = host.dependencies.iter().cloned().collect::<BTreeSet<_>>();
    let Some(plan) = seed.plan(current.as_ref(), &names) else {
        return Ok(Reuse::default());
    };
    nix.check_runtime(&path, &seed.release, seed.guests.values())?;
    let directory = nix.physical(&seed.release);
    let manifest: Value = read_json(&directory.join("release.json"), super::RECORD_LIMIT)?;
    ensure!(
        manifest["profile"] == host.profile && manifest["lockHash"] == identity.lock_hash.as_str(),
        "incompatible baseline"
    );
    let reuse = match plan {
        Plan::Guests(unchanged) => {
            let mut descriptors = BTreeMap::new();
            for name in &unchanged {
                let output = seed.guests[name].clone();
                let payload = read_json(&nix.physical(&output), super::RECORD_LIMIT)?;
                descriptors.insert(name.clone(), Descriptor::Cached { output, payload });
            }
            Reuse {
                descriptors,
                baseline: None,
                evidence: Some(Observation {
                    seed: path,
                    guests: unchanged,
                    profiles: BTreeSet::new(),
                }),
            }
        }
        Plan::Profiles(applications) => {
            let topology: Value = read_json(&directory.join("topology.json"), super::RECORD_LIMIT)?;
            for name in &applications {
                let backend = &topology["domains"][name.as_str()]["backend"];
                ensure!(
                    backend["type"] == "nix-closure"
                        && backend["store"]["mode"] == "shared-closure",
                    "unsupported application backend"
                );
            }
            let roots = read_json(&directory.join("root-artifacts.json"), super::RECORD_LIMIT)?;

            Reuse {
                baseline: Some(Box::new(Baseline {
                    release: seed.release,
                    manifest,
                    topology,
                    roots,
                    applications: applications.clone(),
                })),
                descriptors: BTreeMap::new(),
                evidence: Some(Observation {
                    seed: path,
                    guests: names,
                    profiles: applications,
                }),
            }
        }
    };
    // Leave room in the bounded --apply argument for new stage evidence.
    ensure!(
        serde_json::to_vec(&(&reuse.baseline, &reuse.descriptors))?.len() <= 64 * 1024,
        "large evaluation input"
    );
    Ok(reuse)
}

#[cfg(test)]
mod tests;
