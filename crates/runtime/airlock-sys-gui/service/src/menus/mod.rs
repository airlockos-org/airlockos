//! Coordinate Qubes inventory discovery and per-VM menu refreshes without starting VMs.
//! Native validation and publication retain the existing Qubes transport and desktop identities.

use self::store::{LockedVm, MenuStorage, VmMenuStorage};
use crate::qubes::{self, Vm};
use airlock_nix_core::identity::GuestName;
use airlock_vm_service::support;
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::{Deserialize, Serialize};

use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

mod catalog;

mod icons;

mod store;

pub(crate) use store::desktop_id;

/// Local reconciliation and authenticated catalog receipt operations.
#[derive(Subcommand)]
pub(crate) enum Action {
    /// Reconcile membership when discovery is complete and refresh verified running VMs.
    Reconcile,
    /// Refresh one running VM without autostarting it.
    Sync {
        // Validated Qubes VM name selected by the local launcher.
        name: GuestName,
        // Identity observed before scheduling this refresh worker.
        #[arg(long)]
        uuid: Option<Uuid>,
        // Explicit refresh bypassing the short icon-cache freshness window.
        #[arg(long)]
        force: bool,
    },
    /// Consume a catalog from the authenticated Qubes RPC caller.
    Receive,
}

impl Vm {
    /// Keep only ordinary application VMs assigned to this GUI session.
    pub(crate) fn assigned(&self, local: &str) -> bool {
        self.name.as_str() != "dom0"
            && self.name.as_str() != local
            && self.guivm == local
            && !self.tags.iter().any(|v| v == "airlock-retired")
            && !self.internal
            && !(self.class_name == "DispVM" && self.auto_cleanup)
    }

    /// Retain the trusted metadata that affects local publication and cache freshness.
    fn description(&self) -> Description {
        Description {
            name: self.name.clone(),
            uuid: self.uuid,
            running: self.running,
            label: self.label.clone(),
            menu_items: self.menu_items.clone(),
        }
    }
}

/// Inventory metadata persisted across renames and power-state changes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Description {
    // Current name presented in search and launcher menus.
    name: GuestName,
    // Persistent identity used for favorites and per-VM locks.
    uuid: Uuid,
    // Refresh eligibility; stopped VMs retain their cached applications.
    running: bool,
    // Trusted Qubes color rendered by the desktop extensions.
    label: String,
    // Upstream application selection included in cache invalidation.
    #[serde(rename = "menu-items")]
    menu_items: Option<String>,
}

/// Completed publication fingerprint; failures must not advance this receipt.
#[derive(Serialize, Deserialize)]
struct Receipt {
    // GUI kernel boot during which the catalog was successfully refreshed.
    #[serde(default)]
    boot_id: String,
    // Catalog and trusted metadata fingerprint used to skip unchanged icon fetches.
    digest: String,
    // Unix time at the last successful publication.
    updated: f64,
}

impl Receipt {
    /// A recent digest can skip publication only while all selected launchers
    /// and the matching cached catalog still exist.
    fn reusable(&self, path: &Path, description: &Description) -> Result<bool> {
        let Some(previous) = support::read::<Self>(path)? else {
            return Ok(false);
        };
        Ok(previous.boot_id == self.boot_id
            && previous.digest == self.digest
            && previous.updated <= self.updated
            && self.updated - previous.updated < 300.0
            && store::available(description, &self.digest)?)
    }
}

/// Per-guest evidence for the startup panel. A failed local read cannot
/// invalidate the host status or hide another guest.
pub(crate) enum Publication {
    /// Every selected launcher matches this boot's successful publication.
    Available,
    /// No complete publication or known failure yet.
    Loading,
    /// Local publication failed for this guest.
    Failed(
        // Bounded explanation for the startup panel.
        String,
    ),
}

/// Bind the receipt to both trusted metadata and the exact validated catalog.
fn digest(description: &Description, menus: &catalog::Catalog) -> Result<String> {
    Ok(format!(
        "{hash:x}",
        hash = Sha256::digest(serde_json::to_vec(&(description, menus))?)
    ))
}

/// A failed lookup may have no trusted UUID yet. Names here are only for reporting.
#[derive(Serialize, Deserialize)]
struct DiscoveryFailures {
    // GUI boot during which the names were observed.
    boot_id: String,
    // Guests awaiting a successful inventory scan before their menus can refresh.
    names: BTreeSet<GuestName>,
}

/// Last failed refresh for a trusted inventory identity; successful publication supersedes it.
#[derive(Serialize, Deserialize)]
struct Failure {
    // GUI boot during which this failed refresh was observed.
    #[serde(default)]
    boot_id: String,
    // Name observed in the inventory before this refresh was scheduled.
    name: GuestName,
    // Persistent identity, preventing a reused name from inheriting old failures.
    uuid: Uuid,
    // Bounded plain text shown in the startup dropdown.
    detail: String,
}

/// Only local step names may cross into the Xen console. Helper errors stay in sys-gui.
#[derive(Debug)]
struct MenuCheck(
    // Fixed identifier for the operation that failed.
    &'static str,
);

impl std::fmt::Display for MenuCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

/// Inspect existing inventory, receipts and launchers without creating directories or querying Qubes.
pub(crate) fn publication(name: &GuestName) -> Publication {
    inspect(name).unwrap_or_else(|error| {
        eprintln!("reading application menu state for {name}: {error:#}");
        Publication::Failed("Could not verify cached applications. Retrying automatically.".into())
    })
}

fn inspect(name: &GuestName) -> Result<Publication> {
    let state = root()?;
    let current_boot = boot_id()?;
    if let Some(failures) =
        support::read::<DiscoveryFailures>(&state.join("discovery-errors.json"))?
        && failures.boot_id == current_boot
        && failures.names.contains(name)
    {
        return Ok(Publication::Failed(
            "Could not verify application menu details. Retrying automatically.".into(),
        ));
    }
    let inventory: BTreeMap<Uuid, Description> =
        support::read(&state.join("inventory.json"))?.unwrap_or_default();
    let Some(vm) = inventory.values().find(|vm| vm.name == *name) else {
        return Ok(Publication::Loading);
    };
    if let Some(receipt) =
        support::read::<Receipt>(&state.join(format!("{uuid}.json", uuid = vm.uuid)))?
        && receipt.boot_id == current_boot
        && store::available(vm, &receipt.digest)?
    {
        return Ok(Publication::Available);
    }

    let failure: Option<Failure> =
        support::read(&state.join(format!("{uuid}.error.json", uuid = vm.uuid)))?;
    Ok(match failure {
        Some(failure)
            if failure.boot_id == current_boot
                && failure.name == *name
                && failure.uuid == vm.uuid =>
        {
            Publication::Failed(failure.detail)
        }
        _ => Publication::Loading,
    })
}

/// Locate the user-owned coordinator state and operation locks.
fn root() -> Result<PathBuf> {
    support::state_root("airlock-appmenus")
}

/// Measure successful publication time for the short icon-refresh cache.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Bind menu publication to this GUI boot so retained catalogs do not conceal first-refresh work.
fn boot_id() -> Result<String> {
    let path = std::env::var_os("AIRLOCK_GUI_BOOT_ID_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| "/proc/sys/kernel/random/boot_id".into());
    let value = fs::read_to_string(path)?;
    Ok(value.trim().parse::<Uuid>()?.to_string())
}

/// Locate one VM's upstream catalog while refusing redirected cache directories.
fn cached_directory(basedir: &Path, name: &GuestName) -> Result<PathBuf> {
    ensure!(
        basedir.is_absolute()
            && !basedir
                .components()
                .any(|part| part == std::path::Component::ParentDir),
        "menu cache must be an absolute path without traversal"
    );
    if basedir.try_exists()? {
        ensure!(
            fs::symlink_metadata(basedir)?.is_dir(),
            "menu cache root must be a real directory"
        );
    }
    let directory = basedir.join(name.as_str());
    ensure!(
        !directory.is_symlink(),
        "cached menu directory must not be a symlink"
    );
    Ok(directory)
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

/// Reconcile membership under the inventory lock, then refresh verified running VMs independently.
fn reconcile() -> Result<()> {
    let state = root()?;
    // Acquire before querying: a snapshot taken while another reconciliation
    // runs can otherwise undo its newer membership decisions after waiting.
    let inventory_guard = support::lock(
        &state,
        "inventory",
        "reconcile the complete GUI VM application inventory",
    )?;
    let mut inventory = qubes::inventory()?;
    let mut current = BTreeMap::new();
    let mut names = BTreeSet::new();
    for vm in inventory
        .domains
        .iter()
        .filter(|v| v.assigned(inventory.local_name.as_str()))
    {
        ensure!(
            names.insert(vm.name.clone()),
            "duplicate VM name in inventory"
        );
        ensure!(
            current.insert(vm.uuid, vm.description()).is_none(),
            "duplicate VM identity in inventory"
        );
    }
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
        reconcile_membership(&state, &mut storage, &previous, &current)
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
    drop(inventory_guard);
    for name in &failures.names {
        crate::launch::journal_status(name, "menu", "check=inventory");
    }

    // Partial discovery can defer a rename. Only dispatch the exact name and
    // UUID admitted above, never a retained entry from the previous scan.
    let targets = inventory
        .domains
        .iter()
        .filter(|vm| {
            (vm.running || complete)
                && current
                    .get(&vm.uuid)
                    .is_some_and(|entry| entry.name == vm.name)
        })
        .collect::<Vec<_>>();
    // Each helper owns its Qubes client and deadline; refreshes hold separate VM locks.
    for batch in targets.chunks(4) {
        std::thread::scope(|scope| {
            for &vm in batch {
                let storage = &storage;
                let state = &state;
                scope.spawn(move || {
                    // Keep helper cleanup in this process. Killing an outer worker
                    // would orphan an adapter that owns its own process group.
                    let result = reconcile_vm(state, storage, vm);
                    if let Err(error) = result {
                        eprintln!("menu refresh for {name}: {error:#}", name = vm.name);
                        let check = error
                            .downcast_ref::<MenuCheck>()
                            .map_or("validation", |c| c.0);
                        crate::launch::journal_status(&vm.name, "menu", &format!("check={check}"));
                        let failure = Failure {
                            boot_id: boot_id().unwrap_or_default(),
                            name: vm.name.clone(),
                            uuid: vm.uuid,
                            detail: format!("Application list unavailable; retrying: {error:#}")
                                .chars()
                                .filter(|c| !c.is_control())
                                .take(512)
                                .collect(),
                        };
                        if let Err(error) = support::save(
                            &state.join(format!("{uuid}.error.json", uuid = vm.uuid)),
                            &failure,
                        ) {
                            eprintln!("recording application-menu failure: {error:#}");
                        }
                    }
                });
            }
        });
    }
    membership.map(|_| ())
}

/// A periodic pass never waits behind a peer. A stopped VM can only
/// re-render its own existing cache and cannot trigger an application RPC.
fn reconcile_vm(state: &Path, storage: &MenuStorage, vm: &Vm) -> Result<()> {
    let Some(locked) = LockedVm::try_lock(state, vm).context(MenuCheck("lock"))? else {
        return Ok(());
    };
    let target = storage.for_vm(&locked);
    // Preserve a rename or changed selection even when the live fetch fails.
    // A running guest can repair a broken cache with a fresh catalog.
    let cached = target.regenerate().context(MenuCheck("cached-catalog"));
    if !vm.running {
        return cached;
    }
    if let Err(error) = cached {
        eprintln!(
            "rebuilding cached menu for {name}: {error:#}",
            name = vm.name
        );
    }
    refresh(target, false, false)
}

/// Authorize standalone refreshes and incoming catalogs before preparing any output.
fn sync(name: GuestName, expected: Option<Uuid>, incoming: bool, force: bool) -> Result<()> {
    let before = qubes::describe(&name).context(MenuCheck("identity"))?;
    ensure!(
        before.name == name && expected.is_none_or(|id| id == before.uuid),
        "VM identity changed during application refresh"
    );
    // Only reconciliation needs every VM's properties. Repeating that scan in
    // each parallel worker makes one bad reply break an unrelated VM's menu.
    let local_name = qubes::local_name().context(MenuCheck("gui-identity"))?;
    ensure!(
        before.assigned(local_name.as_str()) && before.running,
        "VM is not a running application VM for this GUI VM"
    );
    let storage = MenuStorage::prepare()?;
    let locked = LockedVm::lock(&root()?, &before).context(MenuCheck("lock"))?;
    refresh(storage.for_vm(&locked), incoming, force)
}

/// Both worker and standalone publication require a prepared, VM-bound target.
fn refresh(target: VmMenuStorage<'_>, incoming: bool, force: bool) -> Result<()> {
    let before = target.vm();
    let name = &before.name;
    let state = root()?;
    let locked = qubes::describe(name).context(MenuCheck("locked-identity"))?;
    ensure!(
        *before == locked,
        "VM changed while waiting to refresh its menus"
    );

    let input = if incoming {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 16 * 1024 * 1024,
            "incoming application catalog exceeds limit"
        );
        Some(bytes)
    } else {
        None
    };
    let bytes = match input {
        Some(bytes) => bytes,
        None => qubes::service(name, "qubes.GetAppmenus", None).context(MenuCheck("fetch"))?,
    };
    let menus = catalog::parse(&bytes).context(MenuCheck("catalog"))?;
    let after = qubes::describe(name).context(MenuCheck("final-identity"))?;
    ensure!(*before == after, "VM changed during application refresh");
    let description = before.description();
    let digest = digest(&description, &menus)?;
    let receipt_path = state.join(format!("{uuid}.json", uuid = before.uuid));
    let receipt = Receipt {
        boot_id: boot_id()?,
        digest,
        updated: now(),
    };
    if !force {
        match receipt.reusable(&receipt_path, &description) {
            Ok(true) => return Ok(()),
            Ok(false) => (),
            Err(error) => eprintln!("rebuilding menu cache for {name}: {error:#}"),
        }
    }

    target.publish(&menus).context(MenuCheck("publication"))?;
    support::save(&receipt_path, &receipt)
}

/// Dispatch local operations or consume a catalog from its authenticated Qubes RPC caller.
pub(crate) fn execute(action: Action) -> Result<()> {
    match action {
        Action::Reconcile => reconcile(),
        Action::Sync { name, uuid, force } => sync(name, uuid, false, force),
        Action::Receive => {
            ensure!(
                std::env::var("QREXEC_SERVICE_ARGUMENT")
                    .unwrap_or_default()
                    .is_empty(),
                "menu RPC does not accept arguments"
            );
            let name = std::env::var("QREXEC_REMOTE_DOMAIN")
                .context("missing authenticated menu caller")?
                .parse()?;
            sync(name, None, true, false)
        }
    }
}
