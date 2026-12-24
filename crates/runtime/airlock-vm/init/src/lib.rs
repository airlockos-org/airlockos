//! Assemble a detached, read-only guest store from the two host-provided block devices.
//! The caller owns the device namespace and must authenticate the selected view separately.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod live;

use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, fsconfig_create_exclusive, fsconfig_set_flag,
    fsconfig_set_string, fsmount, fsopen,
};
use std::{
    fs, io,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
};

/// Ensure EROFS cannot interpret a regular file as one of the selected block devices.
fn block_device(path: &str) -> io::Result<u64> {
    let path = fs::canonicalize(path)?;
    let device = fs::metadata(&path)?;
    if !path.starts_with("/dev") || !device.file_type().is_block_device() {
        return Err(io::Error::other(format!(
            "expected a block device under /dev: {path:?}"
        )));
    }
    Ok(device.rdev())
}

/// A fresh EROFS instance. Dropping an unpublished mount discards it.
pub struct StoreMount {
    // Detached mount owned until publication or cancellation.
    tree: OwnedFd,
    // Device number of the filesystem index.
    metadata: u64,
    // Device number of the only external data device.
    data: u64,
}

impl StoreMount {
    /// Reject aliases and prevent reuse of a superblock with different mount options.
    pub fn open(metadata: &str, data: &str) -> io::Result<Self> {
        let source = block_device(metadata)?;
        let blob = block_device(data)?;
        if source == blob {
            return Err(io::Error::other(
                "store metadata and data resolve to the same device",
            ));
        }

        let context = fsopen("erofs", FsOpenFlags::FSOPEN_CLOEXEC)?;
        fsconfig_set_string(&context, "source", metadata)?;
        fsconfig_set_string(&context, "device", data)?;
        fsconfig_set_flag(&context, "ro")?;
        fsconfig_create_exclusive(&context)?;
        let tree = fsmount(
            &context,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY | MountAttrFlags::MOUNT_ATTR_NODEV,
        )?;
        Ok(Self {
            tree,
            metadata: source,
            data: blob,
        })
    }

    /// Borrow the root for inspection or publication with move_mount.
    pub fn tree(&self) -> BorrowedFd<'_> {
        self.tree.as_fd()
    }

    /// Identify the index device for boot verification.
    pub fn metadata(&self) -> u64 {
        self.metadata
    }

    /// Identify the external data device for boot verification.
    pub fn data(&self) -> u64 {
        self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_block_sources_before_mounting() {
        assert!(StoreMount::open("/dev/null", "/dev/zero").is_err());
        let image = tempfile::NamedTempFile::new().unwrap();
        assert!(block_device(image.path().to_str().unwrap()).is_err());
    }
}
