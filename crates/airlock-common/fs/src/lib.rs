//! Durable replacement of files and symbolic links in an existing Linux filesystem directory.

#![warn(missing_docs)]

use rustix::fs::{Mode, OFlags, open};
use std::{
    convert::Infallible,
    ffi::OsString,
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

/// Confirm the directory entry after an external publisher such as Nix has
/// installed a link at its registered path, or on retry after a failed barrier.
///
/// The caller is responsible for checking the target and keeping the parent
/// stable. This only syncs the directory, never the referenced file.
pub fn sync_published_parent(path: &Path) -> Result<(), ReplaceError<Infallible>> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| ReplaceError::PublishedButNotDurable {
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
    replace_symlink_with(path, target, parent_symlinks, || Ok(()), || Ok(()))
}

/// Replace a symlink with checks immediately before rename and before directory sync.
///
/// The same parent and target rules as [`replace_symlink`] apply. A failed first check
/// leaves the original link intact. A failed second check reports the new link as
/// visible with unconfirmed durability. Successful checks never skip the directory sync.
pub fn replace_symlink_with<E>(
    path: &Path,
    target: &Path,
    parent_symlinks: ParentSymlinks,
    before_rename: impl FnOnce() -> Result<(), E>,
    before_sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError<E>> {
    let (parent, directory) = open_parent(path, parent_symlinks)?;

    // Recovery recognizes .<link>.tmp- names. Leave room for the random suffix
    // even when the destination itself is near the filesystem's name limit.
    let mut prefix = OsString::from(".");
    if let Some(name) = path.file_name().filter(|name| name.len() <= 240) {
        prefix.push(name);
        prefix.push(".");
    }
    prefix.push("tmp-");

    let temporary = tempfile::Builder::new()
        .prefix(&prefix)
        .make_in(parent, |temporary| symlink(target, temporary))
        .map_err(before("create temporary symlink", path))?;
    before_rename().map_err(ReplaceError::Preparation)?;

    publish(path, temporary, || {
        before_sync()?;
        directory.sync_all()
    })
}

fn sync_record<E>(
    path: &Path,
    file: &File,
    permissions: Permissions,
) -> Result<(), ReplaceError<E>> {
    file.set_permissions(permissions)
        .map_err(before("set record permissions", path))?;
    file.sync_all().map_err(before("sync record", path))
}

/// Sync the final inode in the destination directory, retaining its parent for the barrier.
fn sync_prepared(
    path: &Path,
    parent_symlinks: ParentSymlinks,
    permissions: Permissions,
    temporary: &Path,
) -> Result<(File, File), ReplaceError<Infallible>> {
    let (parent, directory) = open_parent(path, parent_symlinks)?;
    let parent = std::path::absolute(parent).map_err(before("resolve state directory", parent))?;
    if temporary.parent() != Some(parent.as_path()) {
        return Err(before("publish record", path)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "temporary file must be in the destination directory",
        )));
    }

    // A path-based builder may have replaced the file originally reserved for it.
    let file = File::from(
        open(
            temporary,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .map_err(before("open prepared record", path))?,
    );
    if !file
        .metadata()
        .map_err(before("inspect prepared record", path))?
        .is_file()
    {
        return Err(before("publish record", path)(io::Error::new(
            io::ErrorKind::InvalidInput,
            "prepared record must be a regular file",
        )));
    }
    sync_record(path, &file, permissions)?;

    Ok((file, directory))
}

/// Publish a complete new file with the same durability guarantees as [replace_prepared].
/// A pre-existing destination is a conflict, including a dangling symlink. Keep
/// the temporary path and parent stable until the publication attempt returns.
pub fn publish_new(
    path: &Path,
    parent_symlinks: ParentSymlinks,
    permissions: Permissions,
    temporary: tempfile::TempPath,
) -> Result<(), ReplaceError<Infallible>> {
    let (_file, directory) = sync_prepared(path, parent_symlinks, permissions, &temporary)?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| before("publish new record", path)(error.error))?;
    directory
        .sync_all()
        .map_err(|source| ReplaceError::PublishedButNotDurable {
            path: path.to_owned(),
            source,
        })
}

/// Publish a file already built in the destination directory without copying its contents.
///
/// Finish all writes first and keep the directory and temporary path stable. The file
/// currently at the temporary path receives its final permissions and is synced before
/// rename. If `before_sync` or the directory sync fails, the replacement is already
/// visible and its durability is unconfirmed.
pub fn replace_prepared(
    path: &Path,
    parent_symlinks: ParentSymlinks,
    permissions: Permissions,
    temporary: tempfile::TempPath,
    before_sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError<Infallible>> {
    let (file, directory) = sync_prepared(path, parent_symlinks, permissions, &temporary)?;

    publish(
        path,
        tempfile::NamedTempFile::from_parts(file, temporary),
        || {
            before_sync()?;
            directory.sync_all()
        },
    )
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
    replace_with(
        path,
        parent_symlinks,
        permissions,
        prepare,
        before_rename,
        || Ok(()),
    )
}

/// Replace a record as in [`replace`], with an extra check after rename.
///
/// A failed `before_sync` leaves the replacement visible and reports
/// [`ReplaceError::PublishedButNotDurable`]. A successful check always
/// proceeds to sync the destination directory.
pub fn replace_with<E>(
    path: &Path,
    parent_symlinks: ParentSymlinks,
    permissions: Permissions,
    prepare: impl FnOnce(&mut File) -> Result<(), E>,
    before_rename: impl FnOnce() -> Result<(), E>,
    before_sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError<E>> {
    let (parent, directory) = open_parent(path, parent_symlinks)?;
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(before("create temporary record", path))?;
    prepare(temporary.as_file_mut()).map_err(ReplaceError::Preparation)?;
    sync_record(path, temporary.as_file(), permissions)?;
    before_rename().map_err(ReplaceError::Preparation)?;

    publish(path, temporary, || {
        before_sync()?;
        directory.sync_all()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    /// A failed reopen after external publication must preserve the visible outcome.
    #[test]
    fn external_publication_reports_uncertainty_until_retry() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let parent = root.path().join("roots");
        let link = parent.join("release");
        fs::create_dir(&parent)?;
        symlink("target", &link)?;
        let moved = root.path().join("moved");
        fs::rename(&parent, &moved)?;
        assert!(matches!(sync_published_parent(&link),
            Err(ReplaceError::PublishedButNotDurable { path, .. }) if path == link));
        fs::rename(moved, parent)?;
        sync_published_parent(&link).unwrap();
        assert_eq!(fs::read_link(link)?, Path::new("target"));
        Ok(())
    }

    /// A failed directory barrier must report the already visible replacement.
    #[test]
    fn record_sync_failure_preserves_publication_evidence() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state");
        fs::write(&path, b"old")?;
        let result = replace_with(
            &path,
            ParentSymlinks::Reject,
            fs::Permissions::from_mode(0o600),
            |file| file.write_all(b"new"),
            || Ok(()),
            || Err(io::Error::other("interrupted before sync")),
        );
        assert!(matches!(
            result,
            Err(ReplaceError::PublishedButNotDurable { .. })
        ));
        assert_eq!(fs::read(path)?, b"new");
        Ok(())
    }

    #[test]
    fn publish_new_preserves_conflicting_entries() -> io::Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("record");
        let publish = |value: &[u8]| {
            let mut file = tempfile::NamedTempFile::new_in(root.path()).unwrap();
            file.write_all(value).unwrap();
            publish_new(
                &path,
                ParentSymlinks::Reject,
                Permissions::from_mode(0o600),
                file.into_temp_path(),
            )
        };
        symlink("absent", &path)?;
        assert!(matches!(
            publish(b"new"),
            Err(ReplaceError::BeforeRename { .. })
        ));
        assert_eq!(fs::read_link(&path)?, Path::new("absent"));
        fs::remove_file(&path)?;
        publish(b"original").map_err(io::Error::other)?;
        assert!(matches!(
            publish(b"replacement"),
            Err(ReplaceError::BeforeRename { .. })
        ));
        assert_eq!(fs::read(&path)?, b"original");
        Ok(())
    }

    /// Publish the builder's final inode even when it replaced the reserved file.
    #[test]
    fn prepared_replacement_keeps_the_built_file() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("image");
        fs::write(&path, b"old")?;
        let reader = File::open(&path)?;
        let temporary = tempfile::NamedTempFile::new_in(directory.path())?.into_temp_path();
        let built = directory.path().join("built");
        fs::write(&built, b"new")?;
        let inode = fs::metadata(&built)?.ino();
        fs::rename(built, &temporary)?;

        replace_prepared(
            &path,
            ParentSymlinks::Reject,
            Permissions::from_mode(0o444),
            temporary,
            || Ok(()),
        )
        .map_err(io::Error::other)?;
        let published = fs::metadata(&path)?;
        assert_eq!(published.ino(), inode);
        assert_eq!(published.mode() & 0o777, 0o444);
        assert_eq!(fs::read(&path)?, b"new");
        assert_eq!(io::read_to_string(reader)?, "old");
        Ok(())
    }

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

        let result = replace_symlink_with(
            &path,
            target,
            ParentSymlinks::Reject,
            || {
                assert_eq!(fs::read_link(&path)?, Path::new("old"));
                assert!(fs::read_dir(directory.path())?.any(|entry| {
                    entry.is_ok_and(|e| {
                        e.file_name()
                            .as_encoded_bytes()
                            .starts_with(b".current.tmp-")
                    })
                }));
                Ok::<(), io::Error>(())
            },
            || {
                assert_eq!(fs::read_link(&path)?, target);
                Err(io::Error::other("directory sync failed"))
            },
        );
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
