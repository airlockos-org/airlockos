//! File identity, inventory and incremental mirroring for captured compiler inputs.
use super::Result;
use airlock_nix_core::configuration::PreparedSourceReceipt;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

/// Hash both file bytes and permissions so executable source remains distinguishable.
pub(super) fn digest(path: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::symlink_metadata(path)?;
    let mut hash = Sha256::new();
    hash.update(metadata.permissions().mode().to_le_bytes());
    if metadata.file_type().is_symlink() {
        hash.update(fs::read_link(path)?.as_os_str().as_encoded_bytes());
    } else if metadata.is_file() {
        hash.update(fs::read(path)?);
    } else {
        return Err(format!("unsupported source file {path:?}").into());
    }

    Ok(format!("{hash:x}", hash = hash.finalize()))
}

/// Empty directory presence matters to Nix even when every file has the same digest.
#[derive(Default)]
pub(super) struct Inventory {
    /// Relative paths, including modes and symlink targets in the digest.
    pub files: BTreeMap<String, String>,
    /// All directories below the root, without traversing symlinks.
    pub directories: BTreeSet<String>,
}

impl Inventory {
    pub fn read(root: &Path) -> Result<Self> {
        let mut inventory = Self::default();
        inventory.visit(root, root)?;
        Ok(inventory)
    }

    fn visit(&mut self, root: &Path, directory: &Path) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let name = path
                .strip_prefix(root)?
                .to_str()
                .ok_or("non-UTF-8 prepared path")?
                .to_owned();
            if entry.file_type()?.is_dir() {
                self.directories.insert(name);
                self.visit(root, &path)?;
            } else {
                self.files.insert(name, digest(&path)?);
            }
        }
        Ok(())
    }

    /// The caller checks the receipt's own digest against the selected directory name.
    pub fn verify(tree: &Path, receipt: &PreparedSourceReceipt) -> Result<()> {
        let mut actual = Self::read(tree)?;
        actual.files.remove("airlock-prepared.json");
        if receipt.schema != PreparedSourceReceipt::SCHEMA
            || receipt.artifact_files.as_ref() != Some(&actual.files)
            || receipt.artifact_directories.as_ref() != Some(&actual.directories)
        {
            return Err(
                "existing prepared source was modified or has an incomplete receipt".into(),
            );
        }
        Ok(())
    }
}

/// Mirror captured sources without touching unchanged files or following source symlinks.
/// Removing stale inputs lets Cargo observe deletions as well as additions and edits.
pub(super) fn mirror(source: &Path, destination: &Path) -> Result<()> {
    if let Ok(existing) = fs::symlink_metadata(destination)
        && !existing.is_dir()
    {
        remove(destination)?;
    }
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        match fs::symlink_metadata(source.join(entry.file_name())) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => remove(&entry.path())?,
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
    }

    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from)?;
        if !metadata.is_dir() && !metadata.is_file() && !metadata.file_type().is_symlink() {
            return Err("source mirror contains an unsupported special file".into());
        }
        if metadata.is_dir() {
            mirror(&from, &to)?;
        } else {
            if fs::symlink_metadata(&to).is_ok_and(|m| !m.is_dir())
                && digest(&from)? == digest(&to)?
            {
                continue;
            }
            if fs::symlink_metadata(&to).is_ok() {
                remove(&to)?;
            }
            if metadata.file_type().is_symlink() {
                std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
            } else {
                fs::copy(&from, &to)?;
            }
        }
    }

    Ok(())
}

/// Delete one mirror entry without following a symlink to an external directory.
fn remove(path: &Path) -> Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mirroring new snapshots preserves compiler input timestamps and tracks changed or deleted user files.
    #[test]
    fn mirror_preserves_unchanged_inputs_and_replaces_stale_entries() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let source = temporary.path().join("source");
        let destination = temporary.path().join("compiler");
        fs::create_dir_all(source.join("vms"))?;
        fs::write(source.join("main.rs"), "fn main() {}")?;
        fs::write(source.join("vms/home.nix"), "{}")?;
        mirror(&source, &destination)?;
        let modified = fs::metadata(destination.join("main.rs"))?.modified()?;

        fs::write(
            source.join("vms/home.nix"),
            "{ imports = [ ./shared.nix ]; }",
        )?;
        fs::write(source.join("vms/shared.nix"), "{}")?;
        fs::write(destination.join("stale.rs"), "old input")?;
        mirror(&source, &destination)?;
        assert_eq!(
            fs::metadata(destination.join("main.rs"))?.modified()?,
            modified
        );
        assert_eq!(
            fs::read(source.join("vms/home.nix"))?,
            fs::read(destination.join("vms/home.nix"))?
        );
        assert!(destination.join("vms/shared.nix").is_file());
        assert!(!destination.join("stale.rs").exists());

        // A cached directory must not redirect synchronization outside the mirror.
        fs::remove_dir_all(destination.join("vms"))?;
        let external = temporary.path().join("external");
        fs::create_dir(&external)?;
        std::os::unix::fs::symlink(&external, destination.join("vms"))?;
        mirror(&source, &destination)?;
        assert!(destination.join("vms/home.nix").is_file());
        assert!(!external.join("home.nix").exists());
        Ok(())
    }
}
