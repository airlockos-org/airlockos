//! Durable replacement of files in an existing Linux filesystem directory.

#![warn(missing_docs)]

use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{File, Permissions},
    io,
    path::{Path, PathBuf},
};

/// Whether the final component of the destination's parent can be a symlink.
#[derive(Clone, Copy, Debug)]
pub enum ParentSymlinks {
    /// Accept directory aliases.
    Follow,
    /// Require the final component to name a directory directly.
    Reject,
}

/// The point at which a replacement failed.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError<E> {
    /// A filesystem operation failed before the rename took effect.
    #[error("{operation} {}: {source}", path.display())]
    BeforeRename {
        /// Operation that failed.
        operation: &'static str,
        /// Directory or file involved in the operation.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: io::Error,
    },
    /// The caller failed to prepare the replacement or authorize its publication.
    #[error(transparent)]
    Preparation(E),
    /// The replacement is visible, but syncing its directory failed.
    #[error("{} was replaced but directory durability is unconfirmed: {source}", path.display())]
    PublishedButNotDurable {
        /// Destination that was replaced.
        path: PathBuf,
        /// Underlying directory sync error.
        #[source]
        source: io::Error,
    },
}

fn before<'a, E>(
    operation: &'static str,
    path: &'a Path,
) -> impl FnOnce(io::Error) -> ReplaceError<E> + 'a {
    move |source| ReplaceError::BeforeRename {
        operation,
        path: path.to_owned(),
        source,
    }
}

/// Write a complete replacement, sync it, rename it over the destination, and sync the directory.
///
/// The parent must already exist. Keep its path stable during the operation and coordinate
/// other writers when the caller depends on the destination remaining unchanged. The temporary
/// file stays private during `prepare`. After preparation, its final permissions and contents
/// are synced before `before_rename` runs. If either callback fails, the destination is untouched.
pub fn replace<E>(
    path: &Path,
    parent_symlinks: ParentSymlinks,
    permissions: Permissions,
    prepare: impl FnOnce(&mut File) -> Result<(), E>,
    before_rename: impl FnOnce() -> Result<(), E>,
) -> Result<(), ReplaceError<E>> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if matches!(parent_symlinks, ParentSymlinks::Reject) {
        flags |= OFlags::NOFOLLOW;
    }
    let directory = File::from(
        open(parent, flags, Mode::empty())
            .map_err(io::Error::from)
            .map_err(before("open state directory", parent))?,
    );
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(before("create temporary record", path))?;
    prepare(temporary.as_file_mut()).map_err(ReplaceError::Preparation)?;
    temporary
        .as_file()
        .set_permissions(permissions)
        .map_err(before("set record permissions", path))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(before("sync record", path))?;
    before_rename().map_err(ReplaceError::Preparation)?;
    temporary
        .persist(path)
        .map_err(|error| before("publish record", path)(error.error))?;
    directory
        .sync_all()
        .map_err(|source| ReplaceError::PublishedButNotDurable {
            path: path.to_owned(),
            source,
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};

    /// Refused authorization after preparation leaves the old record and no temporary file.
    #[test]
    fn authorizes_only_after_preparation_and_before_rename() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("record");
        fs::write(&path, b"old")?;
        let mode = Permissions::from_mode(0o644);

        let refused = replace(
            &path,
            ParentSymlinks::Reject,
            mode.clone(),
            |file| file.write_all(b"new"),
            || {
                assert_eq!(fs::read(&path)?, b"old");
                Err(io::Error::other("refused"))
            },
        );
        assert!(matches!(refused, Err(ReplaceError::Preparation(_))));
        assert_eq!(fs::read(&path)?, b"old");
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);

        replace(
            &path,
            ParentSymlinks::Reject,
            mode,
            |file| file.write_all(b"new"),
            || Ok(()),
        )
        .map_err(io::Error::other)?;
        assert_eq!(fs::read(&path)?, b"new");
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o644);
        Ok(())
    }
}
