//! Durable replacement of files and symbolic links in an existing Linux filesystem directory.

#![warn(missing_docs)]

use rustix::fs::{Mode, OFlags, open};
use std::{
    convert::Infallible,
    fs::{File, Permissions},
    io,
    os::unix::fs::symlink,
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

fn open_parent<E>(
    path: &Path,
    parent_symlinks: ParentSymlinks,
) -> Result<(&Path, File), ReplaceError<E>> {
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
    Ok((parent, directory))
}

fn publish<E, T>(
    path: &Path,
    temporary: tempfile::NamedTempFile<T>,
    sync_directory: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError<E>> {
    temporary
        .persist(path)
        .map_err(|error| before("publish record", path)(error.error))?;

    sync_directory().map_err(|source| ReplaceError::PublishedButNotDurable {
        path: path.to_owned(),
        source,
    })
}

/// Atomically replace the link at `path` and sync its parent before returning success.
///
/// The parent must exist and remain stable. The target is stored verbatim, so relative
/// targets resolve from the link's parent. Neither the old nor the new target is opened.
/// A failed directory sync leaves the new link visible with unconfirmed durability.
pub fn replace_symlink(
    path: &Path,
    target: &Path,
    parent_symlinks: ParentSymlinks,
) -> Result<(), ReplaceError<Infallible>> {
    let (parent, directory) = open_parent(path, parent_symlinks)?;
    let temporary = tempfile::Builder::new()
        .make_in(parent, |temporary| symlink(target, temporary))
        .map_err(before("create temporary symlink", path))?;

    publish(path, temporary, || directory.sync_all())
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
    let (parent, directory) = open_parent(path, parent_symlinks)?;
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

    publish(path, temporary, || directory.sync_all())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};

    /// The old link survives preparation failure. A failed directory sync exposes the new one.
    #[test]
    fn symlink_publication_distinguishes_failure_before_and_after_rename() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("current");
        symlink("old", &path)?;
        let target = Path::new("generations/next");

        let failed = replace_symlink(&path, Path::new(""), ParentSymlinks::Reject);
        assert!(matches!(failed, Err(ReplaceError::BeforeRename { .. })));
        assert_eq!(fs::read_link(&path)?, Path::new("old"));

        let temporary = tempfile::Builder::new()
            .make_in(directory.path(), |temporary| symlink(target, temporary))?;
        let result = publish::<Infallible, _>(&path, temporary, || {
            assert_eq!(fs::read_link(&path)?, target);
            Err(io::Error::other("directory sync failed"))
        });
        assert!(matches!(
            result,
            Err(ReplaceError::PublishedButNotDurable { path: published, .. }) if published == path
        ));

        replace_symlink(&path, target, ParentSymlinks::Reject).map_err(io::Error::other)?;
        assert_eq!(fs::read_link(&path)?, target);
        assert_eq!(fs::read_dir(directory.path())?.count(), 1);
        Ok(())
    }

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
