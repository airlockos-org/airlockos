//! Reconcile the inventory under one lock and admit only observed identities to refresh.

use super::{Description, DiscoveryFailures, MenuStorage, Vm, boot_id, cached_directory, qubes};
use airlock_nix_core::identity::GuestName;
use airlock_vm_service::support;
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use uuid::Uuid;

/// Cached membership can include unseen guests. Only targets from this scan can run.
pub(super) struct RefreshPlan {
    /// Prepared local catalog and launcher roots.
    pub(super) storage: MenuStorage,
    /// Current guests whose name and identity were admitted together.
    pub(super) targets: Vec<Vm>,
    /// Names to report after releasing the inventory lock.
    pub(super) unavailable: BTreeSet<GuestName>,
    /// Defer membership errors until independent guest refreshes have completed.
    pub(super) membership: Result<()>,
}

fn descriptions(domains: &[Vm]) -> Result<BTreeMap<Uuid, Description>> {
    let mut current = BTreeMap::new();
    let mut names = BTreeSet::new();
    for vm in domains {
        ensure!(
            names.insert(vm.name.clone()),
            "duplicate VM name in inventory"
        );
        ensure!(
            current.insert(vm.uuid, vm.description()).is_none(),
            "duplicate VM identity in inventory"
        );
    }
    Ok(current)
}

pub(super) fn reconcile(state: &Path) -> Result<RefreshPlan> {
    // Acquire before querying: a snapshot taken while another reconciliation
    // runs can otherwise undo its newer membership decisions after waiting.
    let _inventory_guard = support::lock(
        state,
        "inventory",
        "reconcile the complete GUI VM application inventory",
    )?;
    let mut inventory = qubes::inventory()?;
    inventory
        .domains
        .retain(|vm| vm.assigned(inventory.local_name.as_str()));
    let mut current = descriptions(&inventory.domains)?;
    let mut previous: BTreeMap<Uuid, Description> =
        support::read(&state.join("inventory.json"))?.unwrap_or_default();
    ensure!(
        previous.iter().all(|(id, vm)| *id == vm.uuid),
        "cached menu inventory identity mismatch"
    );
    let mut storage = MenuStorage::prepare()?;
    // A conflict or unreadable retired cache must still be reported, but
    // compatible guests can refresh before the coordinator returns the error.
    let membership = if inventory.unavailable.is_empty() {
        reconcile_membership(state, &mut storage, &previous, &current)
    } else {
        Ok(false)
    };
    let complete = matches!(membership, Ok(true));
    if complete {
        support::save(&state.join("inventory.json"), &current)?;
    } else {
        merge_partial(
            &mut previous,
            &mut current,
            &mut inventory.unavailable,
            storage.catalog_root()?,
        );
        support::save(&state.join("inventory.json"), &previous)?;
    }

    let failures = DiscoveryFailures {
        boot_id: boot_id()?,
        names: inventory.unavailable,
    };
    support::save(&state.join("discovery-errors.json"), &failures)?;

    // Partial discovery can defer a rename. Only dispatch the exact name and
    // UUID admitted above, never a retained entry from the previous scan.
    let targets = inventory
        .domains
        .into_iter()
        .filter(|vm| {
            (vm.running || complete)
                && current
                    .get(&vm.uuid)
                    .is_some_and(|entry| entry.name == vm.name)
        })
        .collect::<Vec<_>>();

    Ok(RefreshPlan {
        storage,
        targets,
        unavailable: failures.names,
        membership: membership.map(|_| ()),
    })
}

/// On an incomplete scan retain cached membership, but never use it to schedule work.
/// A rename or a reused name must wait until both sides can be reconciled together.
fn merge_partial(
    previous: &mut BTreeMap<Uuid, Description>,
    current: &mut BTreeMap<Uuid, Description>,
    unavailable: &mut BTreeSet<GuestName>,
    basedir: &Path,
) {
    let reserved = previous
        .values()
        .map(|vm| &vm.name)
        .collect::<BTreeSet<_>>();
    current.retain(|id, vm| {
        let compatible = match previous.get(id) {
            Some(old) => old.name == vm.name,
            None => {
                !reserved.contains(&vm.name)
                    && cached_directory(basedir, &vm.name)
                        .is_ok_and(|path| matches!(path.try_exists(), Ok(false)))
            }
        };
        if !compatible {
            unavailable.insert(vm.name.clone());
        }
        compatible
    });
    for (id, vm) in current {
        // Stopped guests cannot republish. Keep the old description so the
        // next complete scan still detects selection changes and re-renders.
        if vm.running || !previous.contains_key(id) {
            previous.insert(*id, vm.clone());
        }
    }
}

/// Only moves and withdrawals need locks across identities. If one is busy,
/// defer the membership changes together and refresh compatible guests now.
fn reconcile_membership(
    state: &Path,
    storage: &mut MenuStorage,
    previous: &BTreeMap<Uuid, Description>,
    current: &BTreeMap<Uuid, Description>,
) -> Result<bool> {
    let basedir = storage.catalog_root()?;
    let mut removed = previous
        .iter()
        .filter(|(id, _)| !current.contains_key(*id))
        .map(|(_, v)| v.name.clone())
        .collect::<BTreeSet<_>>();
    let renamed = current
        .iter()
        .filter_map(|(id, v)| {
            previous
                .get(id)
                .filter(|old| old.name != v.name)
                .map(|old| (old.name.clone(), v.name.clone()))
        })
        .collect::<Vec<_>>();
    let wanted = current
        .values()
        .map(|v| v.name.clone())
        .collect::<BTreeSet<_>>();
    let old_names = renamed.iter().map(|(old, _)| old).collect::<BTreeSet<_>>();
    for entry in fs::read_dir(basedir)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        if let Ok(name) = entry.file_name().to_string_lossy().parse::<GuestName>()
            && !wanted.contains(&name)
            && !old_names.contains(&name)
        {
            removed.insert(name);
        }
    }

    // The old and new occupants of a reused name must both be excluded.
    let mut affected = previous
        .values()
        .chain(current.values())
        .filter(|vm| removed.contains(&vm.name) || old_names.contains(&vm.name))
        .map(|vm| vm.uuid)
        .collect::<BTreeSet<_>>();
    let mut retirements = Vec::new();
    for name in removed {
        let owner = storage.cached_owner(&name)?;
        if let Some(owner) = owner {
            affected.insert(owner);
        }
        retirements.push((name, owner));
    }
    let mut guards = Vec::new();
    for id in affected {
        let Some(guard) =
            support::try_lock(state, &id.to_string(), "reconcile one VM's menu membership")?
        else {
            return Ok(false);
        };
        guards.push(guard);
    }
    for (name, owner) in retirements {
        storage.remove(&name, owner)?;
    }
    for (old, new) in renamed {
        storage.rename_cached(&old, &new)?;
    }
    Ok(true)
}
