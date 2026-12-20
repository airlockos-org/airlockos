//! Publish validated catalogs as local launchers and immutable, UUID-owned icon files.
//! Failed fetches retain cached applications; changed files are installed atomically and receipts follow publication.

use super::{
    Description,
    catalog::{self, Catalog},
    icons,
};
use crate::qubes::{self, Vm};
use airlock_nix_core::{identity::GuestName, state::OperationLock};
use airlock_vm_service::{appmenus::valid_id, support};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

use directory::{Directory, read};

mod directory;

/// Upstream catalog location shared by publication and read-only startup checks.
const CATALOGS: &str = "qubes-appmenus";

/// Shared output roots prepared once before any refresh workers are started.
pub(super) struct MenuStorage {
    // Shared desktop entries, partitioned by the UUID prefix of each launcher.
    applications: Directory,
    // Parent of the per-UUID icon directories.
    icons: Directory,
    // Parent of the upstream name-based catalogs.
    catalogs: Directory,
}

/// Keep the exact VM identity locked until its receipt has been saved.
pub(super) struct LockedVm<'a> {
    // Trusted assignment that determines the UUID lock and all output names.
    vm: &'a Vm,
    // Borrowed targets cannot outlive kernel exclusion for this UUID.
    _guard: OperationLock,
}

impl<'a> LockedVm<'a> {
    const REASON: &'static str = "refresh this VM's application menus";

    /// Background reconciliation can defer a busy VM to the next pass.
    pub(super) fn try_lock(state: &Path, vm: &'a Vm) -> Result<Option<Self>> {
        Ok(
            support::try_lock(state, &vm.uuid.to_string(), Self::REASON)?
                .map(|guard| Self { vm, _guard: guard }),
        )
    }

    /// An explicit request waits for its own VM or reports contention to the caller.
    pub(super) fn lock(state: &Path, vm: &'a Vm) -> Result<Self> {
        Ok(Self {
            vm,
            _guard: support::lock(state, &vm.uuid.to_string(), Self::REASON)?,
        })
    }
}

/// A worker can publish only for the VM selected before dispatch.
pub(super) struct VmMenuStorage<'a> {
    // The exact inventory observation rechecked under the VM lock and before publication.
    vm: &'a Vm,
    // Private access to the prepared roots for this refresh only.
    storage: &'a MenuStorage,
}

impl MenuStorage {
    /// Prepare the shared XDG directories before dispatch or a standalone refresh.
    pub(super) fn prepare() -> Result<Self> {
        let home = Directory::prepare(&qubes::data_home()?)?;
        Ok(Self {
            applications: home.child("applications")?,
            icons: home.child("icons")?.child("airlock")?,
            catalogs: home.child(CATALOGS)?,
        })
    }

    /// Supply the same validated catalog root for membership changes and refreshes.
    pub(super) fn catalog_root(&self) -> Result<&Path> {
        self.catalogs.path()
    }

    /// The target borrows both the prepared storage and the guest lock.
    pub(super) fn for_vm<'a>(&'a self, locked: &'a LockedVm<'_>) -> VmMenuStorage<'a> {
        VmMenuStorage {
            vm: locked.vm,
            storage: self,
        }
    }
}

/// Icon filenames are local content hashes, not paths supplied by application VMs.
type IconCache = BTreeMap<String, String>;

/// Identify only launchers owned by one VM UUID, leaving local applications and other VMs untouched.
fn prefix(uuid: Uuid) -> String {
    format!("org.qubes-os.vm.{uuid}.")
}

/// Resolve launch metadata from the same VM-specific desktop entry that was published.
pub(crate) fn desktop_id(uuid: Uuid, id: &str) -> String {
    format!("{prefix}{id}.desktop", prefix = prefix(uuid))
}

/// Match the explicit Qubes selection; an absent selection publishes all available applications.
fn selected(description: &Description, id: &str) -> bool {
    description.menu_items.as_deref().is_none_or(|items| {
        items == "*"
            || items
                .split_whitespace()
                .any(|item| item == id || item == format!("{id}.desktop"))
    })
}

/// A pending render invalidates the cached description even if the selection reverted.
fn pending(path: &Path) -> Result<bool> {
    Ok(read(&path.join("render-state"))?.is_some_and(|bytes| bytes != b"complete"))
}

/// Require a matching cached VM identity and every selected launcher, including an intentionally empty catalog.
pub(super) fn available(description: &Description, digest: &str) -> Result<bool> {
    let path = super::cached_directory(&qubes::data_home()?.join(CATALOGS), &description.name)?;
    if pending(&path)? {
        return Ok(false);
    }
    let Some(bytes) = read(&path.join("vm.json"))? else {
        return Ok(false);
    };
    let cached: Description = serde_json::from_slice(&bytes)?;
    if cached.name != description.name
        || cached.uuid != description.uuid
        || cached.menu_items != description.menu_items
    {
        return Ok(false);
    }
    let Some(bytes) = read(&path.join("catalog.json"))? else {
        return Ok(false);
    };
    let menus = cached_catalog(&bytes)?;
    if super::digest(&cached, &menus)? != digest {
        return Ok(false);
    }
    let applications = qubes::data_home()?.join("applications");
    for id in menus.keys().filter(|id| selected(description, id)) {
        if read(&applications.join(desktop_id(description.uuid, id)))?.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Read saved icon identities and require each filename to remain inside this UUID's icon directory.
fn cached_icons(path: &Path, root: &Path) -> Result<IconCache> {
    let values: IconCache = match read(&path.join("icons.json"))? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => BTreeMap::new(),
    };

    let mut result = IconCache::new();

    for (id, filename) in values {
        ensure!(
            valid_id(&id)
                && filename.starts_with(&format!("{id}-"))
                && filename.ends_with(".png")
                && filename
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
            "invalid cached icon identity"
        );
        if read(&root.join(&filename))?.is_some() {
            result.insert(id, filename);
        }
    }

    Ok(result)
}

/// Generate trusted launcher syntax; the VM's advertised Exec and source path are never interpolated.
fn launcher(
    description: &Description,
    id: &str,
    fields: &BTreeMap<String, String>,
    icon: Option<&Path>,
) -> String {
    let name = &description.name;
    let mut result = format!(
        r"[Desktop Entry]
Version=1.0
Type=Application
Terminal=false
X-Qubes-VmName={name}
X-Qubes-AppName={id}
Exec=airlock-launch-qube-app %c {name} qubes.StartApp+{id}
"
    );
    for (key, value) in fields {
        let base = key.split('[').next().unwrap();
        match base {
            "Name" | "GenericName" => result.push_str(&format!("{key}={name}: {value}\n")),
            "Comment" | "Keywords" | "OnlyShowIn" | "NotShowIn" => {
                result.push_str(&format!("{key}={value}\n"))
            }
            _ => (),
        }
    }

    let class = fields
        .get("StartupWMClass")
        .map(String::as_str)
        .unwrap_or(id);
    result.push_str(&format!("StartupWMClass={name}:{class}\n"));
    let categories = fields.get("Categories").map(String::as_str).unwrap_or("");
    result.push_str(&format!("Categories={categories}X-Qubes-VM;\n"));
    if let Some(icon) = icon {
        let escaped = icon
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace(' ', "\\s");
        result.push_str(&format!("Icon={escaped}\n"));
    } else {
        result.push_str("Icon=application-x-executable\n");
    }

    result
}

/// Install the selected launchers before withdrawing obsolete ones, using the UUID as the deletion boundary.
fn render(
    applications: &Directory,
    icon_root: &Directory,
    description: &Description,
    menus: &Catalog,
    icons: &IconCache,
) -> Result<()> {
    let icon_root = icon_root.path()?;
    let prefix = prefix(description.uuid);
    let mut wanted = BTreeSet::new();

    for (id, fields) in menus.iter().filter(|(id, _)| selected(description, id)) {
        ensure!(valid_id(id), "invalid cached application identity");
        let filename = desktop_id(description.uuid, id);
        let icon = icons.get(id).map(|filename| icon_root.join(filename));
        applications.write(
            &filename,
            launcher(description, id, fields, icon.as_deref()).as_bytes(),
        )?;
        wanted.insert(filename);
    }

    for entry in fs::read_dir(applications.path()?)? {
        let entry = entry?;
        let filename = entry.file_name().to_string_lossy().into_owned();
        if filename.starts_with(&prefix)
            && filename.ends_with(".desktop")
            && !wanted.contains(&filename)
        {
            ensure!(
                entry.file_type()?.is_file(),
                "owned launcher must be a regular file"
            );
            fs::remove_file(entry.path())?;
        }
    }

    // Settle withdrawn launchers before marking the projection complete.
    fs::File::open(applications.path()?)?.sync_all()?;
    Ok(())
}

/// Load a saved validated catalog without allowing user cache corruption to introduce new command syntax.
fn cached_catalog(bytes: &[u8]) -> Result<Catalog> {
    let menus: Catalog = serde_json::from_slice(bytes)?;
    let mut wire = String::new();

    for (id, fields) in &menus {
        ensure!(valid_id(id), "invalid cached application identity");
        for (key, value) in fields {
            ensure!(
                !key.contains(['\n', '\r', '=', ':']) && !value.chars().any(char::is_control),
                "invalid cached application field"
            );
            wire.push_str(&format!("{id}.desktop:{key}={value}\n"));
        }
    }

    let validated = catalog::parse(wire.as_bytes())?;
    ensure!(
        validated == menus,
        "cached application catalog failed validation"
    );
    Ok(validated)
}

impl VmMenuStorage<'_> {
    /// Read the target for authorization, locking and catalog collection.
    pub(super) fn vm(&self) -> &Vm {
        self.vm
    }

    /// Retry a guest's rename or selection change until its own
    /// cached metadata records success. Never render another UUID's catalog.
    pub(super) fn regenerate(&self) -> Result<()> {
        let description = self.vm.description();
        let path = super::cached_directory(self.storage.catalog_root()?, &description.name)?;
        let Some(bytes) = read(&path.join("vm.json"))? else {
            return Ok(());
        };
        let previous: Description = serde_json::from_slice(&bytes)?;
        ensure!(
            previous.uuid == description.uuid,
            "cached menu owner changed"
        );
        if previous == description && !pending(&path)? {
            return Ok(());
        }

        let bytes =
            read(&path.join("catalog.json"))?.context("missing cached application catalog")?;
        let menus = cached_catalog(&bytes)?;
        let cache = self.storage.catalogs.child(description.name.as_str())?;
        let icon_root = self.storage.icons.child(description.uuid.to_string())?;
        let icons = cached_icons(cache.path()?, icon_root.path()?)?;
        ensure!(
            qubes::describe(&description.name)? == *self.vm,
            "VM changed before menu regeneration"
        );
        cache.write("render-state", b"pending")?;
        render(
            &self.storage.applications,
            &icon_root,
            &description,
            &menus,
            &icons,
        )?;
        cache.write("vm.json", &serde_json::to_vec(&description)?)?;
        cache.write("render-state", b"complete")
    }

    /// Refresh icons under a total time/byte budget, recheck trusted identity, then publish files and cache metadata.
    pub(super) fn publish(self, menus: &Catalog) -> Result<()> {
        let vm = self.vm;
        let description = vm.description();
        let cache = self.storage.catalogs.child(vm.name.as_str())?;
        let icon_root = self.storage.icons.child(vm.uuid.to_string())?;
        let mut icons = cached_icons(cache.path()?, icon_root.path()?).unwrap_or_else(|error| {
            eprintln!(
                "rebuilding icon cache for {name}: {error:#}",
                name = vm.name
            );
            IconCache::new()
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut pending = BTreeMap::new();
        let mut bytes = 0;

        for (id, fields) in menus.iter().filter(|(id, _)| selected(&description, id)) {
            let Some(icon) = fields.get("Icon") else {
                icons.remove(id);
                continue;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match icons::fetch(&vm.name, icon, remaining.min(Duration::from_secs(3))) {
                Ok(image) => {
                    bytes += image.len();
                    ensure!(
                        bytes <= 32 * 1024 * 1024,
                        "application icons exceed total publication limit"
                    );
                    let filename = format!("{id}-{hash:x}.png", hash = Sha256::digest(&image));
                    icons.insert(id.clone(), filename.clone());
                    pending.insert(filename, image);
                }
                Err(error) => eprintln!("icon for {id} could not be refreshed: {error:#}"),
            }
        }

        ensure!(
            qubes::describe(&vm.name)? == *vm,
            "VM changed before menu publication"
        );

        for (filename, image) in pending {
            icon_root.write(&filename, &image)?;
        }
        icons.retain(|id, _| menus.contains_key(id));
        cache.write("render-state", b"pending")?;
        render(
            &self.storage.applications,
            &icon_root,
            &description,
            menus,
            &icons,
        )?;

        cache.write("catalog.json", &serde_json::to_vec(menus)?)?;
        cache.write("icons.json", &serde_json::to_vec(&icons)?)?;
        cache.write("vm.json", &serde_json::to_vec(&description)?)?;
        cache.write("render-state", b"complete")?;
        prune_icons(icon_root.path()?, &icons)
    }
}

/// Remove unused content-addressed icons only after all launchers refer to the completed publication.
fn prune_icons(root: &Path, icons: &IconCache) -> Result<()> {
    let wanted: BTreeSet<_> = icons.values().collect();

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let filename = entry.file_name().to_string_lossy().into_owned();
        ensure!(
            entry.file_type()?.is_file(),
            "owned icon must be a regular file"
        );
        if !wanted.contains(&filename) {
            fs::remove_file(entry.path())?;
        }
    }

    Ok(())
}

// Exclusive membership changes cannot overlap a worker borrowing this storage.
impl MenuStorage {
    /// Move a stable UUID's catalog without overwriting another VM's cached applications.
    pub(super) fn rename_cached(&mut self, old: &GuestName, new: &GuestName) -> Result<()> {
        let basedir = self.catalog_root()?;
        let source = super::cached_directory(basedir, old)?;
        let destination = super::cached_directory(basedir, new)?;
        if source.try_exists()? {
            ensure!(
                !destination.try_exists()?,
                "renamed VM catalog already exists"
            );
            fs::rename(source, destination)?;
        }
        Ok(())
    }

    /// Include standalone publications absent from the previous inventory
    /// when locking retired identities.
    pub(super) fn cached_owner(&self, name: &GuestName) -> Result<Option<Uuid>> {
        let path = super::cached_directory(self.catalog_root()?, name)?;
        read(&path.join("vm.json"))?
            .map(|bytes| {
                let description: Description = serde_json::from_slice(&bytes)?;
                Ok(description.uuid)
            })
            .transpose()
    }

    /// Remove a retired catalog and withdraw only the launchers owned by its saved UUID.
    pub(super) fn remove(&mut self, name: &GuestName, owner: Option<Uuid>) -> Result<()> {
        let path = super::cached_directory(self.catalogs.path()?, name)?;
        ensure!(
            self.cached_owner(name)? == owner,
            "retired menu owner changed"
        );
        if let Some(owner) = owner {
            self.withdraw(owner)?;
        }
        if path.try_exists()? {
            fs::remove_dir_all(path)?;
        }
        Ok(())
    }

    fn withdraw(&self, uuid: Uuid) -> Result<()> {
        let applications = self.applications.path()?;
        let prefix = prefix(uuid);
        for entry in fs::read_dir(applications)? {
            let entry = entry?;
            let filename = entry.file_name().to_string_lossy().into_owned();
            if filename.starts_with(&prefix) && filename.ends_with(".desktop") {
                ensure!(
                    entry.file_type()?.is_file(),
                    "owned launcher must be a regular file"
                );
                fs::remove_file(entry.path())?;
            }
        }

        let root = self.icons.child(uuid.to_string())?;
        prune_icons(root.path()?, &IconCache::new())?;
        fs::remove_dir(root.path()?)?;
        Ok(())
    }
}
