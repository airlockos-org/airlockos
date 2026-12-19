//! Coordinate nested VM lifetime with destructive workstation operations.
//! Directory locks survive changes to the files inside and also cover path aliases.

use crate::gc;
use anyhow::{Context, Result, ensure};
use std::{fs::File, path::Path};

/// Hold before checking for unmanaged VMs and until the final removal or collection.
pub(crate) fn maintenance(data: &Path) -> Result<File> {
    let lock = File::open(data)?;
    lock.try_lock()
        .context("VM launch or maintenance is active")?;
    Ok(lock)
}

/// A shared data-root lock permits unrelated VM runs. The work directory is
/// exclusive because overlays, firmware, logs and monitor paths are mutable.
pub(crate) struct Instance {
    /// Prevent GC and cleanup from admitting a stale idle observation.
    _data: File,
    /// Prevent another launcher or reset from replacing this instance's files.
    _directory: File,
}

impl Instance {
    /// Retain both locks from before the first mutation until the VM exits.
    pub(crate) fn acquire(data: &Path, directory: &Path) -> Result<Self> {
        let root = File::open(data)?;
        root.try_lock_shared().context("VM maintenance is active")?;
        std::fs::create_dir_all(directory)?;
        let owner = File::open(directory)?;
        owner
            .try_lock()
            .context("VM work directory is already in use")?;
        let canonical = gc::canonical(directory)?;
        ensure!(
            !gc::vm_running(directory)? && (directory == canonical || !gc::vm_running(&canonical)?),
            "QEMU is already using this VM work directory"
        );
        Ok(Self {
            _data: root,
            _directory: owner,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Neither launch nor maintenance can slip through the other's preflight.
    #[test]
    fn launch_and_maintenance_are_mutually_exclusive() -> Result<()> {
        let data = tempfile::tempdir()?;
        let root = data.path();
        let disk = root.join("first");
        let guard = maintenance(root)?;
        assert!(Instance::acquire(root, &disk).is_err());
        assert!(!disk.exists());
        drop(guard);
        let first = Instance::acquire(root, &disk)?;
        std::os::unix::fs::symlink(&disk, root.join("alias"))?;
        assert!(Instance::acquire(root, &root.join("alias")).is_err());
        let second = Instance::acquire(root, &root.join("second"))?;
        assert!(maintenance(root).is_err());
        drop(first);
        assert!(maintenance(root).is_err());
        drop(second);
        let _guard = maintenance(root)?;
        Ok(())
    }
}
