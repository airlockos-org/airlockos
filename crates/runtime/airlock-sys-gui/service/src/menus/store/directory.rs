//! Prepare shared menu paths explicitly. File publication never creates parents.

use anyhow::{Result, ensure};
use rustix::{
    fs::{Mode, OFlags, mkdirat, openat},
    io::Errno,
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

/// An open directory whose original path is still needed by desktop launchers.
pub(super) struct Directory {
    // Stable user-visible path, checked against the open directory before reuse.
    path: PathBuf,
    // Pin the directory identity and sync replacements without reopening the parent.
    handle: fs::File,
}

impl Directory {
    /// Walk only absolute, unredirected components of the XDG data home.
    pub(super) fn prepare(path: &Path) -> Result<Self> {
        ensure!(path.is_absolute(), "desktop directory must be absolute");
        let mut handle = fs::File::open("/")?;
        for component in path.components().skip(1) {
            let Component::Normal(name) = component else {
                anyhow::bail!("desktop directory contains traversal");
            };
            // Ancestors need only search permission. Never follow a symlink
            // or create a path through a previously checked absolute name.
            let name = Path::new(name);
            handle = match openat(&handle, name, OFlags::PATH | Self::FLAGS, Mode::empty()) {
                Ok(fd) => fd.into(),
                Err(Errno::NOENT) => create_child(&handle, name, OFlags::PATH)?,
                Err(error) => return Err(error.into()),
            };
        }
        // A search-only descriptor cannot sync a completed publication.
        let handle = openat(&handle, ".", OFlags::RDONLY | Self::FLAGS, Mode::empty())?.into();
        Ok(Self {
            path: path.to_owned(),
            handle,
        })
    }

    const FLAGS: OFlags = OFlags::DIRECTORY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    /// Open exactly one child of the pinned directory, never recreating its parents.
    pub(super) fn child(&self, name: impl AsRef<Path>) -> Result<Self> {
        let name = name.as_ref();
        ensure!(
            name.file_name() == Some(name.as_os_str()),
            "invalid menu directory name"
        );
        let path = self.path()?.join(name);
        let handle = create_child(&self.handle, name, OFlags::RDONLY)?;
        Ok(Self { path, handle })
    }

    /// Refuse replacement or redirection during a slow catalog or icon request.
    pub(super) fn path(&self) -> Result<&Path> {
        let held = self.handle.metadata()?;
        let named = fs::symlink_metadata(&self.path)?;
        ensure!(
            named.is_dir()
                && (held.dev(), held.ino()) == (named.dev(), named.ino())
                && fs::canonicalize(&self.path)? == self.path,
            "menu directory changed during refresh"
        );
        Ok(&self.path)
    }

    /// Replace a changed file through a temporary sibling in this prepared directory.
    pub(super) fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(
            Path::new(name).file_name() == Some(name.as_ref()),
            "invalid menu file name"
        );
        let path = self.path()?.join(name);
        if read(&path)?.as_deref() == Some(bytes) {
            // A previous rename may be visible even though the directory sync failed.
            self.handle.sync_all().map_err(|source| {
                airlock_fs::ReplaceError::<std::io::Error>::PublishedButNotDurable { path, source }
            })?;
            return Ok(());
        }
        airlock_fs::replace(
            &path,
            airlock_fs::ParentSymlinks::Reject,
            fs::Permissions::from_mode(0o600),
            |file| file.write_all(bytes),
            || self.path().map(|_| ()).map_err(std::io::Error::other),
        )?;
        Ok(())
    }
}

/// Creation can race with another process. Opening the child as a real directory
/// is the same final requirement for both the creator and the later arrival.
fn create_child(parent: &fs::File, name: &Path, access: OFlags) -> Result<fs::File> {
    match mkdirat(parent, name, Mode::RWXU | Mode::RWXG | Mode::RWXO) {
        Ok(()) | Err(Errno::EXIST) => (),
        Err(error) => return Err(error.into()),
    }
    Ok(openat(parent, name, access | Directory::FLAGS, Mode::empty())?.into())
}

/// Read one regular local cache file with the same size ceiling as the wire catalog.
pub(super) fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.is_file(), "desktop cache must be a regular file");

    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(super::catalog::MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= super::catalog::MAX_BYTES,
        "desktop cache exceeds limit"
    );
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An unchanged retry must settle the directory entry without rewriting the file.
    #[test]
    fn matching_menu_requires_a_directory_sync() -> Result<()> {
        let root = tempfile::tempdir()?;
        let directory = Directory::prepare(root.path())?;
        let name = "menu.desktop";
        directory.write(name, b"menu")?;
        let file = root.path().join(name);
        let inode = fs::metadata(&file)?.ino();
        let search_only = Directory {
            path: root.path().to_owned(),
            handle: openat(
                &directory.handle,
                ".",
                OFlags::PATH | Directory::FLAGS,
                Mode::empty(),
            )?
            .into(),
        };
        let error = search_only.write(name, b"menu").unwrap_err();
        assert!(matches!(
            error.downcast_ref::<airlock_fs::ReplaceError<std::io::Error>>(),
            Some(airlock_fs::ReplaceError::PublishedButNotDurable { .. })
        ));
        directory.write(name, b"menu")?;
        assert_eq!(fs::metadata(file)?.ino(), inode);
        Ok(())
    }

    /// A competing creator must leave a real directory, and workers cannot restore a lost parent.
    #[test]
    fn concurrent_creation_accepts_only_real_directories() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("applications");
        let home = Directory::prepare(root.path())?;
        fs::create_dir(&path)?;
        let applications = home.child("applications")?;

        fs::remove_dir(&path)?;
        assert!(applications.write("test.desktop", b"missing").is_err());
        assert!(!path.exists());
        fs::create_dir(&path)?;
        assert!(applications.write("test.desktop", b"replaced").is_err());
        fs::remove_dir(&path)?;
        std::os::unix::fs::symlink(root.path(), &path)?;
        assert!(home.child("applications").is_err());

        fs::remove_file(&path)?;
        fs::write(&path, b"existing file")?;
        assert!(home.child("applications").is_err());
        Ok(())
    }
}
