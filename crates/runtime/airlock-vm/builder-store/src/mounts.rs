//! One dependency order for mount intent, readiness and reverse recovery.

use super::{Store, atomic, command, directory, read, text};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// Paths derived once from the two protected roots.
pub(super) struct Layout<'a> {
    /// Persistent base identity and writable layers.
    pub state: &'a Path,
    /// Volatile mount points and operation records.
    pub runtime: &'a Path,
    /// Pinned EROFS view containing metadata and packages.
    pub pool: PathBuf,
    /// Nix root for the registered immutable store.
    pub lower: PathBuf,
    /// Read-only store augmented with the links directory.
    pub lower_store: PathBuf,
    /// Registration database sealed after import.
    pub database: PathBuf,
    /// Worker-visible overlay containing private output.
    pub merged_store: PathBuf,
}

impl<'a> Layout<'a> {
    pub fn new(store: &Store<'a>) -> Self {
        let lower = store.runtime.join("lower");
        Self {
            state: store.state,
            runtime: store.runtime,
            pool: store.runtime.join("pool"),
            lower_store: lower.join("nix/store"),
            database: lower.join("nix/var/nix/db"),
            lower,
            merged_store: store.state.join("merged/nix/store"),
        }
    }

    fn targets(&self) -> [&Path; 4] {
        [
            &self.pool,
            &self.lower_store,
            &self.database,
            &self.merged_store,
        ]
    }

    fn journal(&self) -> PathBuf {
        self.runtime.join("mounts.json")
    }

    pub fn ready(&self) -> PathBuf {
        self.runtime.join("ready.json")
    }

    pub fn begin(&self) -> Result<Journal<'_>> {
        ensure!(
            !self.ready().try_exists()? && !self.journal().try_exists()?,
            "builder store is already mounted or needs cleanup; stop it first"
        );
        let mounts = mountpoints()?;
        for path in [
            self.pool.clone(),
            self.lower.clone(),
            self.runtime.join("lower-scaffold"),
            self.state.join("merged"),
            self.state.join("upper"),
            self.state.join("work"),
        ] {
            ensure_clear(&mounts, &path)?;
        }
        Ok(Journal {
            layout: self,
            count: 0,
        })
    }

    pub fn stop(&self) -> Result<()> {
        // Even a damaged journal must not leave a ready store advertised.
        remove(self.runtime, &self.ready())?;
        if !self.journal().try_exists()? {
            return self
                .check_clear()
                .context("builder mounts exist without their journal");
        }
        let paths: Vec<PathBuf> = read(&self.journal()).context("invalid builder mount journal")?;
        let targets = self.targets();
        ensure!(
            targets
                .iter()
                .copied()
                .take(paths.len())
                .eq(paths.iter().map(PathBuf::as_path)),
            "invalid builder mount journal"
        );
        self.unwind(paths.len())
    }

    fn check_clear(&self) -> Result<()> {
        let mounts = mountpoints()?;
        for root in [&self.pool, &self.lower, &self.state.join("merged")] {
            ensure_clear(&mounts, root)?;
        }
        Ok(())
    }

    fn unwind(&self, count: usize) -> Result<()> {
        let targets = self.targets();
        let mounts = mountpoints()?;
        for path in &targets[count..] {
            ensure_clear(&mounts, path).context("builder mounts exist outside the journal")?;
        }
        for path in targets[..count].iter().rev() {
            if mounted(path)? {
                command("umount", &[text(path)?], None)?;
                ensure!(
                    !mounted(path)?,
                    "builder mount remains after unmount: {path:?}"
                );
            }
        }
        self.check_clear()?;
        remove(self.runtime, &self.journal())
    }
}

/// The count includes the current intent even if the mount process has yet to return.
pub(super) struct Journal<'a> {
    // Only paths from this layout can be mounted or removed.
    layout: &'a Layout<'a>,
    // Number of targets attempted in dependency order.
    count: usize,
}

impl Journal<'_> {
    pub fn mount(&mut self, target: &Path, options: &[&str]) -> Result<()> {
        let targets = self.layout.targets();
        ensure!(
            targets.get(self.count) == Some(&target),
            "out-of-order builder mount"
        );
        directory(target)?;
        ensure!(
            !mounted(target)?,
            "unsafe or already mounted builder path: {target:?}"
        );
        self.count += 1;
        atomic(&self.layout.journal(), &targets[..self.count])?;
        let mut args = options.to_vec();
        args.push(text(target)?);
        command("mount", &args, None)?;
        ensure!(
            mounted(target)?,
            "builder mount missing after mount: {target:?}"
        );
        Ok(())
    }

    pub fn completed(&self) -> Result<Vec<PathBuf>> {
        let targets = self.layout.targets();
        let mounts = mountpoints()?;
        ensure!(
            self.count == targets.len() && targets.iter().all(|p| mounts.iter().any(|m| m == p)),
            "builder mounts incomplete before readiness"
        );
        Ok(targets.into_iter().map(Path::to_owned).collect())
    }

    pub fn rollback(self) -> Result<()> {
        remove(self.layout.runtime, &self.layout.ready())?;
        self.layout.unwind(self.count)
    }
}

fn remove(root: &Path, path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(root)?.sync_all()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn mountpoints() -> Result<Vec<PathBuf>> {
    let mut mounts = Vec::new();
    for line in fs::read_to_string("/proc/self/mountinfo")?.lines() {
        let encoded = line
            .split_whitespace()
            .nth(4)
            .context("invalid kernel mount record")?;
        let mut decoded = Vec::new();
        let mut bytes = encoded.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'\\' {
                let octal = bytes.by_ref().take(3).collect::<Vec<_>>();
                ensure!(
                    octal.len() == 3 && octal.iter().all(|b| (b'0'..=b'7').contains(b)),
                    "invalid kernel mount escape"
                );
                let value = (octal[0] - b'0') as u16 * 64
                    + (octal[1] - b'0') as u16 * 8
                    + (octal[2] - b'0') as u16;
                decoded.push(u8::try_from(value)?);
            } else {
                decoded.push(byte);
            }
        }
        mounts.push(PathBuf::from(std::ffi::OsStr::from_bytes(&decoded)));
    }
    Ok(mounts)
}

fn mounted(path: &Path) -> Result<bool> {
    Ok(mountpoints()?.iter().any(|mount| mount == path))
}

pub(super) fn ensure_unmounted(path: &Path) -> Result<()> {
    ensure_clear(&mountpoints()?, path)
}

fn ensure_clear(mounts: &[PathBuf], path: &Path) -> Result<()> {
    ensure!(
        !mounts.iter().any(|mount| mount.starts_with(path)),
        "builder path has existing mounts: {path:?}"
    );
    Ok(())
}
