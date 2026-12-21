//! Refresh bootstrap-policy links while retaining the separate runtime-owned topology authority.

use airlock_machine_planning::ipc_policy::CheckedPolicy;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

/// A runtime policy is always a single file inside an absolute daemon directory.
fn checked(directory: PathBuf, name: String) -> Result<(PathBuf, String)> {
    crate::model::absolute(
        directory
            .to_str()
            .context("policy directory is not UTF-8")?,
    )?;
    ensure!(
        Path::new(&name)
            .file_name()
            .is_some_and(|file| file == name.as_str())
            && !name.chars().any(char::is_control),
        "invalid managed policy filename"
    );
    Ok((directory, name))
}

/// Explicit settings must identify the same managed entry for installation and observation.
fn resolve(directory: PathBuf, name: String) -> Result<(PathBuf, String)> {
    let directory = std::env::var_os("AIRLOCK_QUBES_POLICY_DIR")
        .map(PathBuf::from)
        .unwrap_or(directory);
    let name = match std::env::var_os("AIRLOCK_QUBES_MANAGED_POLICY_FILE") {
        Some(value) => value
            .into_string()
            .ok()
            .context("managed policy filename is not UTF-8")?,
        None => name,
    };
    checked(directory, name)
}

pub(crate) fn managed_policy() -> Result<PathBuf> {
    use airlock_machine_core::services;
    let (directory, name) = resolve(
        services::policy_directory().into(),
        services::policy_filename().into(),
    )?;
    Ok(directory.join(name))
}

/// Remove an obsolete policy entry without following directory symlinks.
fn remove(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Refuse unmanaged authority before changing any runtime-policy entries.
pub(super) fn execute(
    static_dir: PathBuf,
    runtime_dir: PathBuf,
    managed_file: String,
) -> Result<()> {
    let static_dir = std::env::var_os("AIRLOCK_QUBES_STATIC_POLICY_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or(static_dir);
    let (runtime_dir, managed_file) = resolve(runtime_dir, managed_file)?;
    let managed_path = runtime_dir.join(&managed_file);
    const MARKER: &str = "# Managed by Airlock setup-config.";
    let exists = managed_path.symlink_metadata().is_ok();
    if exists {
        ensure!(
            fs::read_to_string(&managed_path)?
                .lines()
                .any(|line| line == MARKER),
            "refusing unmanaged Airlock qrexec policy file: {path}",
            path = managed_path.display()
        );
    }
    // Resolve the complete static set before removing old links, so a broken source cannot leave a partial refresh.
    let mut sources = Vec::new();
    if static_dir.is_dir() {
        for entry in fs::read_dir(&static_dir)? {
            let entry = entry?;
            if entry.file_name() == managed_file.as_str() {
                continue;
            }
            sources.push((entry.file_name(), fs::canonicalize(entry.path())?));
        }
    }
    fs::create_dir_all(&runtime_dir)?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(&runtime_dir)? {
        let entry = entry?;
        if entry.file_name() != managed_file.as_str() {
            remove(&entry.path())?;
        }
    }
    for (name, source) in sources {
        symlink(source, runtime_dir.join(name))?;
    }
    if !exists {
        // create_new refuses a dangling link or concurrent publication instead of following it.
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&managed_path)?;
        let empty = CheckedPolicy::new(Vec::new());
        file.write_all(empty.text().as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::File::open(&runtime_dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_coordinates_require_one_file_inside_an_absolute_directory() -> Result<()> {
        checked("/policy".into(), "90-local.policy".into())?;
        for name in ["", ".", "..", "dir/name", "/policy/other", "file/"] {
            assert!(checked("/policy".into(), name.into()).is_err());
        }
        assert!(checked("relative".into(), "90-local.policy".into()).is_err());
        Ok(())
    }
}
