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

/// A parallel test can fork while our lock is held. Its child keeps the file
/// description until exec. Check release independently before the next assertion
/// without retrying any launch or maintenance decision.
#[cfg(test)]
pub(crate) fn assert_lock_released(path: &Path) -> Result<()> {
    use std::time::{Duration, Instant};

    let probe = File::open(path)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match probe.try_lock() {
            Ok(()) => return Ok(probe.unlock()?),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                return Err(error).with_context(|| format!("still locked: {}", path.display()));
            }
        }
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
        assert_lock_released(root)?;
        let first = Instance::acquire(root, &disk)?;
        std::os::unix::fs::symlink(&disk, root.join("alias"))?;
        assert!(Instance::acquire(root, &root.join("alias")).is_err());
        let second = Instance::acquire(root, &root.join("second"))?;
        assert!(maintenance(root).is_err());
        drop(first);
        assert!(maintenance(root).is_err());
        drop(second);
        assert_lock_released(root)?;
        let _guard = maintenance(root)?;
        Ok(())
    }
}
