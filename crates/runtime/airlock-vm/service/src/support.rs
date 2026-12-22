//! Bounded child processes and durable user-owned records for desktop commands.

use airlock_nix_core::state::{OperationKind, OperationLock, OperationOwner, StateStore};
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

const RECORD_LIMIT: u64 = 32 * 1024 * 1024;

mod process;

pub use process::{Input, Output, run, run_files};

/// Resolve an executable override used by packaging or isolated command fixtures.
pub fn tool(variable: &str, default: &str) -> std::ffi::OsString {
    std::env::var_os(variable).unwrap_or_else(|| default.into())
}

/// Capture successful helper text with a deadline and reject invalid UTF-8.
pub fn text(command: &mut Command, timeout: Duration) -> Result<String> {
    Ok(String::from_utf8(run(command, None, timeout)?.checked()?)?
        .trim()
        .to_owned())
}

/// Return an absolute per-user state directory without creating it.
pub fn state_root(component: &str) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let root = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(home).join(".local/state"));
    ensure!(root.is_absolute(), "XDG state directory must be absolute");
    Ok(root.join(component))
}

/// Create user-owned state directories and reject symlinks or writable shared leaves.
pub fn directory(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "state directory must be absolute");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == rustix::process::geteuid().as_raw()
            && metadata.mode() & 0o022 == 0,
        "unsafe user state directory"
    );
    Ok(())
}

/// Publish a private JSON record with file and directory fsync.
pub fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("record has no parent")?;
    directory(parent)?;
    airlock_fs::replace(
        path,
        airlock_fs::ParentSymlinks::Reject,
        fs::Permissions::from_mode(0o600),
        |file| {
            serde_json::to_writer(&mut *file, value)?;
            file.write_all(b"\n")
        },
        || Ok(()),
    )?;
    Ok(())
}

/// Read bounded, duplicate-key-free JSON, treating only absence as no record.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(airlock_nix_core::state::read_json(
            path,
            RECORD_LIMIT,
        )?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Make directory-entry changes durable before acknowledging publication or removal.
pub fn sync(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Wait briefly for a named user operation and preserve verified contention diagnostics.
pub fn lock(root: &Path, key: &str, reason: &str) -> Result<OperationLock> {
    lock_for(root, key, reason, Duration::from_secs(15))
}

/// Skip an operation already owned by a peer without delaying independent work.
pub fn try_lock(root: &Path, key: &str, reason: &str) -> Result<Option<OperationLock>> {
    match lock_for(root, key, reason, Duration::ZERO) {
        Ok(guard) => Ok(Some(guard)),
        Err(error)
            if matches!(
                error.downcast_ref::<airlock_nix_core::Error>(),
                Some(airlock_nix_core::Error::Busy { .. })
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Bound contention while preserving the original owner diagnostics.
fn lock_for(root: &Path, key: &str, reason: &str, timeout: Duration) -> Result<OperationLock> {
    directory(root)?;
    let store = StateStore::initialize(root)?;
    let owner = OperationOwner::new(
        "Airlock desktop integration".into(),
        reason.into(),
        OperationKind::Maintenance,
    )?;
    let key = key.parse()?;
    let deadline = Instant::now() + timeout;
    loop {
        match store.try_operation(&key, owner.clone()) {
            Ok(guard) => return Ok(guard),
            Err(airlock_nix_core::Error::Busy { .. }) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(error) => return Err(error.into()),
        }
    }
}
