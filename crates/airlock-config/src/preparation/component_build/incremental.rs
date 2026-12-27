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
    let (Some(old), Some(new)) = (seed.inputs, current) else {
        return Ok(Reuse::default());
    };
    let names = host.dependencies.iter().cloned().collect::<BTreeSet<_>>();
    if old.shared != new.shared
        || !seed.guests.keys().eq(names.iter())
        || !old
            .guests
            .keys()
            .chain(new.guests.keys())
            .all(|name| names.contains(name))
    {
        return Ok(Reuse::default());
    }
    let mut unchanged = BTreeSet::new();
    let mut applications = BTreeSet::new();
    let mut system_change = false;
    for name in &names {
        match change(name, old.guests.get(name), new.guests.get(name)) {
            Change::System => system_change = true,
            Change::Profile => {
                applications.insert(name.clone());
            }
            Change::Unchanged => {
                unchanged.insert(name.clone());
            }
        }
    }
    nix.check_runtime(&path, &seed.release, seed.guests.values())?;
    let directory = nix.physical(&seed.release);
    let manifest: Value = read_json(&directory.join("release.json"), super::RECORD_LIMIT)?;
    ensure!(
        manifest["profile"] == host.profile && manifest["lockHash"] == identity.lock_hash.as_str(),
        "incompatible baseline"
    );
    let mut reuse = Reuse::default();
    if system_change {
        // Re-evaluate changed guests together with their dependent host. The
        // cached entries are still subjected to the ordinary descriptor checks.
        for name in &unchanged {
            let output = seed.guests[name].clone();
            let payload = read_json(&nix.physical(&output), super::RECORD_LIMIT)?;
            reuse
                .descriptors
                .insert(name.clone(), Descriptor::Cached { output, payload });
        }
        applications.clear();
    } else {
        let topology: Value = read_json(&directory.join("topology.json"), super::RECORD_LIMIT)?;
        for name in &applications {
            let backend = &topology["domains"][name.as_str()]["backend"];
            ensure!(
                backend["type"] == "nix-closure" && backend["store"]["mode"] == "shared-closure",
                "unsupported application backend"
            );
        }
        let roots = read_json(&directory.join("root-artifacts.json"), super::RECORD_LIMIT)?;
        reuse.baseline = Some(Box::new(Baseline {
            release: seed.release,
            manifest,
            topology,
            roots,
            applications: applications.clone(),
        }));
        unchanged = names;
    }
    // Leave room in the bounded --apply argument for new stage evidence.
    ensure!(
        serde_json::to_vec(&(&reuse.baseline, &reuse.descriptors))?.len() <= 64 * 1024,
        "large evaluation input"
    );
    reuse.evidence = Some(Observation {
        seed: path,
        guests: unchanged,
        profiles: applications,
    });
    Ok(reuse)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_presence_and_role_bound_application_reuse() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let modules = tmp.path().join("vms");
        std::fs::create_dir(&modules)?;
        let home = "usr-home".parse()?;
        let network = "sys-net".parse()?;
        let path = modules.join("usr-home.nix");
        let capture = || inputs::capture(tmp.path()).unwrap().unwrap();
        std::fs::write(
            &path,
            "{ pkgs, ... }: { airlock.applications = [ pkgs.firefox ]; }",
        )?;
        let installed = capture();
        let app = installed.guests.get(&home);
        assert_eq!(change(&home, app, app), Change::Unchanged);
        assert_eq!(change(&home, None, app), Change::Profile);
        assert_eq!(change(&home, app, None), Change::Profile);
        assert_eq!(change(&network, None, app), Change::System);

        std::fs::write(&path, "{ pkgs, ... }: { services.foo.enable = true; }")?;
        let configured = capture();
        let system = configured.guests.get(&home);
        assert_eq!(change(&home, app, system), Change::System);
        assert_eq!(change(&home, system, None), Change::System);
        Ok(())
    }

    /// Compare two independent private states on the same reviewed QEMU input.
    /// The deployment variant needs the image seed and its pinned flake inputs.
    #[test]
    #[ignore = "requires a prepared QEMU app change, pinned inputs and installed evaluation seed"]
    fn application_release_matches_full_evaluation() -> Result<()> {
        use super::super::{Request, build, provenance};
        use std::{env, path::PathBuf};

        let source = PathBuf::from(env::var("AIRLOCK_COMPONENT_SOURCE")?);
        let executable = PathBuf::from(env::var("AIRLOCK_COMPONENT_NIX")?);
        let store = PathBuf::from(env::var("AIRLOCK_NIX_ROOT")?);
        let temp = tempfile::tempdir_in(env::var("AIRLOCK_LOG_DIR")?)?;
        let identity = provenance(&source, None)?;
        let release = |name: &str, expected: Option<&SourceIdentity>| -> Result<PathBuf> {
            let path = build(Request {
                source: &source,
                state: &temp.path().join(name),
                profile: "qemu-lab",
                nix: &executable,
                store: &store,
                expected,
            })?;
            Ok(store.join(path.as_str().trim_start_matches('/')))
        };
        let incremental = release("incremental", Some(&identity))?;
        let full = release("full", None)?;
        let record = |directory: &std::path::Path, file: &str| -> Result<Value> {
            Ok(read_json(
                &directory.join(file),
                super::super::RECORD_LIMIT,
            )?)
        };
        let evidence = record(&incremental, "component-builds.json")?;
        assert_eq!(evidence["components"], serde_json::json!({}));
        assert!(!evidence["reuse"]["profiles"].as_array().unwrap().is_empty());
        assert!(
            record(&full, "component-builds.json")?
                .get("reuse")
                .is_none()
        );
        for file in ["release.json", "topology.json", "root-artifacts.json"] {
            assert_eq!(record(&incremental, file)?, record(&full, file)?, "{file}");
        }
        Ok(())
    }
}
