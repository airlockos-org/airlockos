//! One additive switch in a private guest mount namespace owned by PID 1.
//! The host supplies trusted, immutable disks and exact inventories. Names alone
//! do not authenticate bytes. No guest-controlled filesystem is accepted here.

use airlock_vm_init::StoreMount;
use rustix::{
    fd::{AsFd, BorrowedFd},
    fs::{AtFlags, CWD, Dir, Mode, OFlags, StatVfsMountFlags, StatxFlags, fstatvfs, openat, statx},
    mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, UnmountFlags, fsconfig_create,
        fsconfig_set_fd, fsconfig_set_flag, fsmount, fsopen, move_mount, unmount,
    },
};
use std::{collections::BTreeSet, io};

pub(super) const STORE: &str = "/nix/store";

/// Host-provided store object names, without the common store prefix.
pub(super) type Inventory = BTreeSet<String>;

/// Compare the entire root directory through a pinned mount before exposing it.
fn check(root: BorrowedFd<'_>, expected: &Inventory) -> io::Result<()> {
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
    let info = statx(root, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    if info.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(io::Error::other("missing mount identity"));
    }
    Ok(info.stx_mnt_id)
}

/// Observe the current store root without following a symlink.
pub(super) fn current() -> io::Result<u64> {
    let dir = openat(
        CWD,
        STORE,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    mount_id(dir.as_fd())
}

/// Bind this single transition to the original boot mount and its replacement.
pub(super) struct Switch {
    // Boot mount retained under the overlay until rollback.
    boot: u64,
    // Only this mount may be removed by the switch.
    live: u64,
}

impl Switch {
    /// Validate every input and the detached merged tree before one mount publication.
    pub(super) fn publish(
        base: &StoreMount,
        before: &Inventory,
        additions: &[(&StoreMount, &Inventory)],
    ) -> io::Result<Self> {
        if additions.is_empty() {
            return Err(io::Error::other("no store increment"));
        }
        check(base.tree(), before)?;
        let boot = mount_id(base.tree())?;
        if current()? != boot {
            return Err(io::Error::other("stale boot mount"));
        }

        let context = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)?;
        fsconfig_set_fd(&context, "lowerdir+", base.tree())?;
        let mut expected = before.clone();
        for (extension, added) in additions {
            expected = union(&expected, added)?;
            check(extension.tree(), added)?;
            fsconfig_set_fd(&context, "lowerdir+", extension.tree())?;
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
        let live = mount_id(tree.as_fd())?;
        move_mount(
            &tree,
            "",
            base.tree(),
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )?;
        Ok(Self { boot, live })
    }

    /// Refuse a busy or superseded mount. Never force or lazily detach a running store.
    pub(super) fn rollback(&self) -> io::Result<()> {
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
