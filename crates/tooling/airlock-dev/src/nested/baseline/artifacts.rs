//! Hold descriptors across boots to distinguish replacement from ordinary guest writes.

use super::*;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub(super) fn previous(disk: &Path, variables: &Path) -> Result<[Option<File>; 2]> {
    let open = |path: &Path| -> Result<Option<File>> {
        match path.try_exists()? {
            true => Ok(Some(support::regular(path)?)),
            false => Ok(None),
        }
    };
    Ok([open(disk)?, open(variables)?])
}

pub(super) fn same_file(first: &File, second: &File) -> Result<bool> {
    let a = first.metadata()?;
    let b = second.metadata()?;
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

/// Metadata is a local cache freshness check, not a content digest.
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct Identity {
    // Filesystem and inode of this sealed file.
    object: (u64, u64),
    // File size at publication.
    bytes: u64,
    // Linux change time detects in-place updates including chmod and restored mtimes.
    changed: (i64, i64),
}

impl Identity {
    fn read(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        ensure!(
            meta.nlink() == 1 && meta.len() > 0 && meta.permissions().readonly(),
            "invalid baseline file"
        );
        Ok(Self {
            object: (meta.dev(), meta.ino()),
            bytes: meta.len(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(super) struct Files {
    // The overlay and firmware must come from the same completed setup.
    disk: Identity,
    // Private copy of the VM's firmware state.
    variables: Identity,
}

impl Files {
    pub(super) fn observe(disk: &Path, variables: &Path) -> Result<Self> {
        Ok(Self {
            disk: Identity::read(&support::regular(disk)?)?,
            variables: Identity::read(&support::regular(variables)?)?,
        })
    }

    pub(super) fn seal(disk: &Path, variables: &Path, previous: [Option<File>; 2]) -> Result<Self> {
        let pair = [support::regular(disk)?, support::regular(variables)?];
        for (file, previous) in pair.iter().zip(previous) {
            let meta = file.metadata()?;
            if let Some(old) = previous {
                ensure!(
                    !same_file(&old, file)?,
                    "baseline runner did not replace previous files"
                );
            }
            ensure!(
                meta.nlink() == 1
                    && meta.len() > 0
                    && meta.uid() == rustix::process::geteuid().as_raw(),
                "invalid baseline output"
            );
        }
        for file in &pair {
            let mut mode = file.metadata()?.permissions();
            mode.set_mode(mode.mode() & !0o222);
            file.set_permissions(mode)?;
            file.sync_all()?;
        }
        let files = Self {
            disk: Identity::read(&pair[0])?,
            variables: Identity::read(&pair[1])?,
        };
        ensure!(
            files == Self::observe(disk, variables)?,
            "baseline outputs changed during sealing"
        );
        Ok(files)
    }
}
