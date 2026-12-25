//! One additive switch under exclusive guest mount management.
//! The host supplies trusted, immutable disks and exact inventories. Names alone
//! do not authenticate bytes. No guest-controlled filesystem is accepted here.

pub mod objects;

use crate::StoreMount;
use rustix::{
    fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    fs::{
        AtFlags, CWD, Dir, Mode, OFlags, StatVfsMountFlags, StatxFlags, fstat, fstatvfs, openat,
        statx,
    },
    mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, UnmountFlags, fsconfig_create,
        fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, move_mount, unmount,
    },
};
use std::{collections::BTreeSet, io};

/// Guest path shared by all NixOS profiles.
pub const STORE: &str = "/nix/store";

/// Host-provided store object names, without the common store prefix.
pub type Inventory = BTreeSet<String>;

/// Compare the entire root directory through a pinned mount before exposing it.
fn inventory(root: BorrowedFd<'_>) -> io::Result<Inventory> {
    let dir = openat(
        root,
        ".",
        OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if !fstatvfs(&dir)?.f_flag.contains(StatVfsMountFlags::RDONLY) {
        return Err(io::Error::other("writable store"));
    }
    let mut actual = Inventory::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_str().map_err(io::Error::other)?;
        if name != "." && name != ".." {
            actual.insert(name.to_owned());
        }
    }
    Ok(actual)
}

/// Reject both missing objects and unexpected names, even on a read-only mount.
fn check(root: BorrowedFd<'_>, expected: &Inventory) -> io::Result<()> {
    let actual = inventory(root)?;
    if actual != *expected {
        return Err(io::Error::other(format!(
            "store mismatch: missing {missing:?}, unexpected {extra:?}",
            missing = expected.difference(&actual).next(),
            extra = actual.difference(expected).next(),
        )));
    }
    Ok(())
}

/// Same-named directories would merge recursively, even with both layers read-only.
fn union(base: &Inventory, delta: &Inventory) -> io::Result<Inventory> {
    if base.is_empty() || delta.is_empty() || !base.is_disjoint(delta) {
        return Err(io::Error::other(
            "expected a strictly additive store update",
        ));
    }
    Ok(base.union(delta).cloned().collect())
}

/// Identify the visible mount even when both roots are backed by the same filesystem.
fn mount_id(root: BorrowedFd<'_>) -> io::Result<u64> {
    // Linux UAPI STATX_MNT_ID_UNIQUE. An ordinary mount ID can be reused
    // immediately after detach, even with the same block devices and paths.
    const UNIQUE: StatxFlags = StatxFlags::from_bits_retain(0x4000);
    let info = statx(root, "", AtFlags::EMPTY_PATH, UNIQUE)?;
    if info.stx_mask & UNIQUE.bits() == 0 {
        return Err(io::Error::other("missing mount identity"));
    }
    Ok(info.stx_mnt_id)
}

fn visible() -> io::Result<OwnedFd> {
    Ok(openat(
        CWD,
        STORE,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Observe the current store root without following a symlink.
pub fn current() -> io::Result<u64> {
    mount_id(visible()?.as_fd())
}

/// A checked overlay, still detached. Dropping it cancels preparation.
pub struct Prepared {
    // Pin the original mount across verification and publication.
    base: OwnedFd,
    // New, read-only overlay with no upper directory.
    tree: OwnedFd,
}

/// Bind this single transition to the original boot mount and its replacement.
pub struct Switch {
    // Boot mount retained under the overlay until rollback.
    boot: u64,
    // Only this mount may be removed by the switch.
    live: u64,
}

/// Linux 6.12 supports lowerdir+ by path only. Resolve a pinned mount through
/// procfs instead of giving it another name in the guest namespace.
fn lower(context: &OwnedFd, tree: BorrowedFd<'_>) -> io::Result<()> {
    let path = format!("/proc/self/fd/{}", tree.as_raw_fd());
    Ok(fsconfig_set_string(context, "lowerdir+", path.as_str())?)
}

impl Prepared {
    /// Open the actual boot mount, including after early init has exited.
    /// The host must separately authenticate every disk and inventory.
    pub fn new(
        metadata_device: u64,
        before: &Inventory,
        additions: &[(&StoreMount, &Inventory)],
    ) -> io::Result<Self> {
        if additions.is_empty() {
            return Err(io::Error::other("no store increment"));
        }
        let base = visible()?;
        if fstat(&base)?.st_dev != metadata_device {
            return Err(io::Error::other("unexpected boot store device"));
        }
        check(base.as_fd(), before)?;
        let context = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)?;
        lower(&context, base.as_fd())?;
        let mut expected = before.clone();
        for (extension, added) in additions {
            expected = union(&expected, added)?;
            check(extension.tree(), added)?;
            lower(&context, extension.tree())?;
        }
        fsconfig_set_flag(&context, "ro")?;
        fsconfig_create(&context)?;
        let tree = fsmount(
            &context,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOSUID,
        )?;
        check(tree.as_fd(), &expected)?;
        Ok(Self { base, tree })
    }

    /// Publish over the exact original mount only while it is still visible.
    pub fn publish(self) -> io::Result<Switch> {
        let Self { base, tree } = self;
        let boot = mount_id(base.as_fd())?;
        let live = mount_id(tree.as_fd())?;
        if current()? != boot {
            return Err(io::Error::other("stale boot mount"));
        }
        move_mount(
            &tree,
            "",
            base.as_fd(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )?;
        Ok(Switch { boot, live })
    }
}

impl Switch {
    /// Refuse a busy or superseded mount. Never force or lazily detach a running store.
    pub fn rollback(&self) -> io::Result<()> {
        if current()? != self.live {
            return Err(io::Error::other("store changed since publication"));
        }
        unmount(STORE, UnmountFlags::NOFOLLOW)?;
        if current()? != self.boot {
            return Err(io::Error::other("boot store was not restored"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Existing objects cannot be replaced or partially shadowed by an update.
    #[test]
    fn only_disjoint_additions() {
        let base = Inventory::from(["base".into()]);
        let extra = Inventory::from(["new".into()]);
        let both = union(&base, &extra).unwrap();
        assert!(union(&base, &both).is_err());
        assert!(union(&base, &Inventory::new()).is_err());
        assert_eq!(both.len(), 2);
    }
}
