//! A stable store root with independently mounted additions. Only a privileged
//! guest manager may edit the hidden alias. Readers always see read-only mounts.
//! The caller serializes operations and owns both authenticated device inventories.
//! Publication is incremental. Do not select a profile until every object is visible.

use super::{Inventory, STORE, check, current, mount_id, union};
use crate::StoreMount;
use rustix::{
    fs::{AtFlags, CWD, FileType, statat},
    mount::{
        MountFlags, MountPropagationFlags, MoveMountFlags, UnmountFlags, mount, mount_bind,
        mount_change, mount_move, mount_remount, move_mount, unmount,
    },
};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{self, Write},
    os::{
        fd::AsFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

const ROOT: &str = "/run/airlock-store";
const BOOT: &str = "/run/airlock-store/base";
const EDIT: &str = "/run/airlock-store/edit";
const VIEW: &str = "/run/airlock-store/view";

fn restrict(path: &Path) -> io::Result<()> {
    Ok(mount_remount(
        path,
        MountFlags::BIND | MountFlags::RDONLY | MountFlags::NODEV | MountFlags::NOSUID,
        "",
    )?)
}

/// Store mount identity for one guest boot. Its scratch filesystem contains
/// only mountpoints, never a writable copy of package bytes.
pub struct Store {
    // Stable public mount, distinct from the private edit mount.
    id: u64,
    // Original inventory retained throughout this boot.
    base: Inventory,
}

impl Store {
    /// An existing editor must authenticate even when the boot service restarts.
    /// Never treat a torn application mount as a cold store.
    pub fn managed(metadata: &str) -> io::Result<bool> {
        if !Path::new(ROOT).try_exists()? {
            return Ok(false);
        }
        Self::verify_boot(metadata)?;
        Ok(true)
    }

    /// Read only the original boot disk even after new objects were published.
    pub fn boot_inventory(metadata: &str) -> io::Result<Inventory> {
        let path = if Path::new(ROOT).try_exists()? {
            BOOT
        } else {
            STORE
        };
        let boot = File::open(path)?;
        if boot.metadata()?.dev() != crate::block_device(metadata)? {
            return Err(io::Error::other("boot device changed"));
        }
        super::inventory(boot.as_fd())
    }

    /// Verify an existing managed view without installing or changing any mounts.
    pub fn verify_boot(metadata: &str) -> io::Result<()> {
        let store = Self {
            id: current()?,
            base: Self::boot_inventory(metadata)?,
        };
        store.require_receipt(crate::block_device(metadata)?)
    }

    /// Bind the visible store to its private editor.
    fn require_receipt(&self, device: u64) -> io::Result<()> {
        if fs::read_to_string(Path::new(ROOT).join("boot"))? != self.receipt(device)? {
            return Err(io::Error::other("store session changed"));
        }
        Ok(())
    }

    /// Reopen only the exact public and private mounts created during this boot.
    /// Torn setup fails closed. The caller must authenticate the base separately.
    pub fn open(device: u64, base: Inventory) -> io::Result<Self> {
        if !Path::new(ROOT).try_exists()? {
            return Self::install(device, base);
        }
        let store = Self {
            id: current()?,
            base,
        };
        store.require_receipt(device)?;
        Ok(store)
    }

    fn receipt(&self, device: u64) -> io::Result<String> {
        let editor = mount_id(File::open(EDIT)?.as_fd())?;
        Ok(format!("{} {editor} {device}\n{:?}", self.id, self.base))
    }

    /// Set up once over the observed boot device. Partial setup requires a fresh boot.
    pub fn install(device: u64, base: Inventory) -> io::Result<Self> {
        let boot = File::open(STORE)?;
        check(boot.as_fd(), &base)?;
        if boot.metadata()?.dev() != device {
            return Err(io::Error::other("unexpected boot store device"));
        }
        fs::DirBuilder::new().mode(0o700).create(ROOT)?;
        let flags = MountFlags::NODEV | MountFlags::NOSUID;
        mount(
            "tmpfs",
            ROOT,
            "tmpfs",
            flags | MountFlags::NOEXEC,
            c"mode=0700,size=16m",
        )?;
        mount_change(ROOT, MountPropagationFlags::PRIVATE)?;
        for name in ["upper", "work", "edit", "view", "base"] {
            fs::create_dir(Path::new(ROOT).join(name))?;
        }
        mount_bind(STORE, BOOT)?;
        // A bind inherits the EROFS mount's peer group even below a private
        // parent. Isolate the alias before publishing over the shared store.
        mount_change(BOOT, MountPropagationFlags::PRIVATE)?;
        restrict(Path::new(BOOT))?;
        let original = mount_id(File::open(BOOT)?.as_fd())?;
        let options = CString::new(format!(
            "lowerdir={STORE},upperdir={ROOT}/upper,workdir={ROOT}/work"
        ))?;
        mount("overlay", EDIT, "overlay", flags, options.as_c_str())?;
        mount_bind(EDIT, VIEW)?;
        restrict(Path::new(VIEW))?;
        check(File::open(VIEW)?.as_fd(), &base)?;
        if mount_id(boot.as_fd())? != current()? {
            return Err(io::Error::other("stale boot mount"));
        }
        mount_move(VIEW, STORE)?;
        if mount_id(File::open(BOOT)?.as_fd())? != original {
            return Err(io::Error::other("boot alias changed during publication"));
        }
        let store = Self {
            id: current()?,
            base,
        };
        File::create_new(Path::new(ROOT).join("boot"))?
            .write_all(store.receipt(device)?.as_bytes())?;
        Ok(store)
    }

    /// Reconstruct only a matching, already staged layer. An absent or
    /// partial receipt never authorizes mounting or deleting anything.
    pub fn recover(&self, metadata: &str, data: &str, names: Inventory) -> io::Result<Recovery> {
        self.recover_projection(metadata, data, names, None)
    }

    /// Reopen a published subset only when the original complete disk is still staged.
    fn recover_projection(
        &self,
        metadata: &str,
        data: &str,
        names: Inventory,
        complete: Option<Inventory>,
    ) -> io::Result<Recovery> {
        self.require_visible()?;
        union(&self.base, &names)?;
        let device = crate::block_device(metadata)?;
        let path = Path::new(ROOT).join(device.to_string());
        let receipt = fs::read_to_string(path.with_extension("session"))?;
        let stage = receipt
            .lines()
            .next()
            .and_then(|id| id.parse().ok())
            .ok_or_else(|| io::Error::other("missing stage identity"))?;
        let layer = Layer {
            store: self.id,
            stage,
            device,
            data: crate::block_device(data)?,
            path,
            names,
            complete,
        };
        if receipt != layer.receipt() {
            return Err(io::Error::other("layer identity changed"));
        }
        let scratch = fs::metadata(ROOT)?.dev();
        if optional(&layer.path)?.is_none_or(|item| item.dev() == scratch && item.is_dir()) {
            return Ok(Recovery::Withdrawn(Detached(layer)));
        }
        layer.validate()?;
        Ok(Recovery::Staged(layer))
    }

    /// Check the complete detached inventory and reject collisions before
    /// creating any public names. Staging consumes the detached mount.
    pub fn stage(&self, source: StoreMount, names: Inventory) -> io::Result<Layer> {
        self.stage_projection(source, names, None)
    }

    /// Publish just the new objects from one complete authenticated generation. Replay
    /// disks in attachment order, starting with a fresh handle from Store::open.
    /// The sender must compare shared object digests before supplying the devices.
    pub fn extend(
        &mut self,
        metadata: &str,
        data: &str,
        authenticate: impl FnOnce(&Inventory) -> io::Result<()>,
    ) -> io::Result<()> {
        self.require_visible()?;
        let path = Path::new(ROOT).join(crate::block_device(metadata)?.to_string());
        let (all, source) = if path.with_extension("session").try_exists()? {
            (super::inventory(File::open(&path)?.as_fd())?, None)
        } else {
            let disk = StoreMount::open(metadata, data)?;
            (super::inventory(disk.tree())?, Some(disk))
        };
        authenticate(&all)?;
        let names = all.difference(&self.base).cloned().collect();
        let next = union(&self.base, &names)?;
        let layer = match source {
            Some(disk) => self.stage_projection(disk, names, Some(all))?,
            None => match self.recover_projection(metadata, data, names, Some(all))? {
                Recovery::Staged(layer) => layer,
                Recovery::Withdrawn(_) => return Err(io::Error::other("generation withdrawn")),
            },
        };
        layer.publish()?;
        self.base = next;
        Ok(())
    }

    /// Check the complete union after replaying all layers. Later additions
    /// may already be visible when recovering an interrupted invocation.
    pub fn verify_union(&self) -> io::Result<()> {
        self.require_visible()?;
        check(File::open(STORE)?.as_fd(), &self.base)
    }

    /// Keep duplicate objects on the earlier pinned generation, never shadow them.
    fn stage_projection(
        &self,
        source: StoreMount,
        names: Inventory,
        complete: Option<Inventory>,
    ) -> io::Result<Layer> {
        self.require_visible()?;
        union(&self.base, &names)?;
        check(source.tree(), complete.as_ref().unwrap_or(&names))?;
        for name in &names {
            let object = statat(source.tree(), name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
            if !matches!(
                FileType::from_raw_mode(object.st_mode),
                FileType::Directory | FileType::RegularFile
            ) {
                return Err(io::Error::other("unsupported store object type"));
            }
            if optional(&Path::new(STORE).join(name))?.is_some() {
                return Err(io::Error::other("existing store object"));
            }
        }
        let path = Path::new(ROOT).join(source.metadata().to_string());
        if optional(&path.with_extension("session"))?.is_some() {
            return Err(io::Error::other("unreclaimed layer"));
        }
        fs::create_dir(&path)?;
        move_mount(
            source.tree(),
            "",
            CWD,
            &path,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )?;
        restrict(&path)?;
        let layer = Layer {
            store: self.id,
            stage: mount_id(File::open(&path)?.as_fd())?,
            device: source.metadata(),
            data: source.data(),
            path,
            names,
            complete,
        };
        File::create_new(layer.record())?.write_all(layer.receipt().as_bytes())?;
        Ok(layer)
    }

    fn require_visible(&self) -> io::Result<()> {
        if current()? != self.id {
            return Err(io::Error::other("store root changed"));
        }
        Ok(())
    }
}

/// Actual kernel state after an interrupted worker exits.
pub enum Recovery {
    /// The source exists. Replay publication or withdrawal against actual objects.
    Staged(Layer),
    /// The manager unmounted the source. Old readers may still own it.
    Withdrawn(Detached),
}

/// Staged immutable source. On error leave all backing devices pinned.
/// Replaying the same operation checks the actual mounts, including partial work.
pub struct Layer {
    // Expected public mount.
    store: u64,
    // Reject handles from a previous attachment in the same device slots.
    stage: u64,
    // Only this metadata device can own published objects.
    device: u64,
    // External data device protected by the same lifecycle.
    data: u64,
    // Root-only staging directory.
    path: PathBuf,
    // Exact disjoint top-level inventory.
    names: Inventory,
    // Full source inventory when this layer only exposes the new subset.
    complete: Option<Inventory>,
}

impl Layer {
    fn record(&self) -> PathBuf {
        self.path.with_extension("session")
    }

    fn receipt(&self) -> String {
        format!(
            "{}\n{} {} {}\n{:?}",
            self.stage, self.store, self.device, self.data, self.names
        )
    }

    fn validate(&self) -> io::Result<()> {
        let stage = File::open(&self.path)?;
        if current()? != self.store
            || mount_id(stage.as_fd())? != self.stage
            || fs::symlink_metadata(&self.path)?.dev() != self.device
            || fs::read_to_string(self.record())? != self.receipt()
        {
            return Err(io::Error::other("store or stage changed"));
        }
        check(stage.as_fd(), self.complete.as_ref().unwrap_or(&self.names))
    }

    /// Reconcile all names, including already completed or interrupted steps.
    /// Progress callbacks never authorize a profile change.
    pub fn apply(&self, goal: Goal, mut progress: impl FnMut(usize)) -> io::Result<()> {
        self.validate()?;
        for (index, name) in self.names.iter().enumerate() {
            let paths = Object {
                source: self.path.join(name),
                public: Path::new(STORE).join(name),
                slot: Path::new(EDIT).join(name),
            };
            paths.apply(goal)?;
            progress(index + 1);
        }
        Ok(())
    }

    /// Complete publication before selecting the profile.
    pub fn publish(&self) -> io::Result<()> {
        self.apply(Goal::Visible, |_| {})
    }

    /// Detach from this namespace only after all consumers are isolated or gone.
    /// Keep the underlying mountpoints until private readers release the filesystem.
    /// Unlinking a mountpoint can evict mounts even from another namespace.
    pub fn detach(self) -> io::Result<Detached> {
        self.apply(Goal::Hidden, |_| {})?;
        unmount(&self.path, UnmountFlags::NOFOLLOW)?;
        Ok(Detached(self))
    }
}

/// Caller-selected direction of reconciliation, independent of progress on disk.
#[derive(Clone, Copy)]
pub enum Goal {
    /// Publish the complete inventory.
    Visible,
    /// Stop exposing added objects in the public namespace.
    Hidden,
}

struct Object {
    // Immutable directory or regular file within the pinned image.
    source: PathBuf,
    // Public read-only alias.
    public: PathBuf,
    // Inaccessible placeholder on the writable management alias.
    slot: PathBuf,
}

impl Object {
    fn apply(&self, goal: Goal) -> io::Result<()> {
        let object = fs::symlink_metadata(&self.source)?;
        let visible = optional(&self.public)?;
        if let Some(item) = visible {
            if same(&item, &object) {
                if matches!(goal, Goal::Hidden) {
                    unmount(&self.public, UnmountFlags::NOFOLLOW)?;
                }
                return Ok(());
            }
            placeholder(&item, &self.slot)?;
            if item.is_dir() != object.is_dir() {
                return Err(io::Error::other("wrong slot type"));
            }
        } else if matches!(goal, Goal::Visible) {
            if object.is_dir() {
                fs::DirBuilder::new().mode(0o000).create(&self.slot)?;
            } else {
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o000)
                    .open(&self.slot)?;
            }
        }
        if matches!(goal, Goal::Visible) {
            mount_bind(&self.source, &self.public)?;
            if !same(&fs::symlink_metadata(&self.public)?, &object) {
                return Err(io::Error::other("published object changed"));
            }
        }
        Ok(())
    }
}

fn optional(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(item) => Ok(Some(item)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn placeholder(item: &fs::Metadata, slot: &Path) -> io::Result<()> {
    if !same(item, &fs::symlink_metadata(slot)?)
        || item.mode() & 0o7777 != 0
        || !(item.is_dir() || item.is_file() && item.len() == 0)
    {
        return Err(io::Error::other("foreign object at store mountpoint"));
    }
    Ok(())
}

/// Names are withdrawn but older application namespaces can still use them.
pub struct Detached(
    // Identity and inventory required to remove the empty mountpoints.
    Layer,
);

impl Detached {
    /// Require exclusive access to both block devices while removing placeholders.
    /// Retry EBUSY later. Host unplug and pin release need independent evidence.
    pub fn reclaim(&self, metadata: &str, data: &str) -> io::Result<()> {
        let layer = &self.0;
        let _metadata = exclusive(metadata, layer.device)?;
        let _data = exclusive(data, layer.data)?;
        if current()? != layer.store || fs::read_to_string(layer.record())? != layer.receipt() {
            return Err(io::Error::other("retiring layer changed"));
        }
        for name in &layer.names {
            let slot = Path::new(EDIT).join(name);
            if let Some(item) = optional(&Path::new(STORE).join(name))? {
                placeholder(&item, &slot)?;
                if item.is_dir() {
                    fs::remove_dir(slot)?;
                } else {
                    fs::remove_file(slot)?;
                }
            }
        }
        // A worker can die between the last two unlinks. Only the matching
        // receipt above authorizes finishing an already empty retirement.
        if let Err(error) = fs::remove_dir(&layer.path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        fs::remove_file(layer.record())
    }
}

fn exclusive(path: &str, expected: u64) -> io::Result<rustix::fd::OwnedFd> {
    let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::EXCL | rustix::fs::OFlags::CLOEXEC;
    let device = rustix::fs::open(path, flags, rustix::fs::Mode::empty())?;
    let item = rustix::fs::fstat(&device)?;
    if FileType::from_raw_mode(item.st_mode) != FileType::BlockDevice || item.st_rdev != expected {
        return Err(io::Error::other("retiring device changed"));
    }
    Ok(device)
}
