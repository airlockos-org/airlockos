//! Read trusted release snapshots and publish bounded, durable dom0 records.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

pub mod lock;

mod journal;
pub use journal::{Journal, same_intent};

mod release;
pub use release::{Release, deployment_target, release_key};

use airlock_machine_core::model::{BootId, MachineProfile, StorePath};
use airlock_nix_core::state::read_json;
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::{
    fs::{self, File, Permissions},
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Publish a record that unprivileged boot observers may read.
pub fn public_save(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    save(path, value)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

/// Maximum encoded size of a machine record in bytes, including its trailing newline.
pub const LIMIT: u64 = 16 * 1024 * 1024;

struct RecordWriter<'a> {
    /// Temporary output file receiving the bounded serialized record.
    file: &'a mut File,
    /// Bytes still permitted before exceeding the record size limit.
    remaining: u64,
}

impl Write for RecordWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "record exceeds size limit",
            ));
        }
        let n = self.file.write(bytes)?;
        self.remaining -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Decode one bounded, duplicate-key-free regular-file record without repairing it.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    read_json(path, LIMIT).with_context(|| format!("read {}", path.display()))
}

/// Decode a bounded JSON request with the same size and duplicate-key checks as a file.
pub fn read_request<T: DeserializeOwned>(input: impl std::io::Read) -> Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    input.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "input exceeds size limit");
    Ok(airlock_nix_core::state::parse_json(
        &bytes,
        std::path::Path::new("<stdin>"),
    )?)
}

/// Decode configuration selected by the caller, resolving NixOS's generation symlinks.
///
/// This does not establish source trust or deployment authority. Use `read` for
/// mutable records, where a final-component symlink must remain an error.
pub fn configuration<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("resolve configuration {}", path.display()))?;
    read_json(&resolved, LIMIT).with_context(|| format!("read configuration {}", path.display()))
}

/// Read NixOS configuration only after resolving it to root-owned, read-only store content.
/// The store directory itself may be group-writable for Nix builders; its objects may not.
pub fn immutable_configuration<T: DeserializeOwned>(path: &Path) -> Result<T> {
    immutable_configuration_in(path, Path::new("/nix/store"), 0)
}

/// Check the store's ownership boundary independently of its platform-specific root and owner.
fn immutable_configuration_in<T: DeserializeOwned>(
    path: &Path,
    store: &Path,
    owner: u32,
) -> Result<T> {
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("resolve configuration {path}", path = path.display()))?;
    ensure!(
        resolved.starts_with(store) && resolved != store,
        "configuration must resolve inside the Nix store"
    );
    for entry in resolved.ancestors().take_while(|entry| *entry != store) {
        let metadata = fs::symlink_metadata(entry)?;
        ensure!(
            !metadata.file_type().is_symlink()
                && metadata.uid() == owner
                && metadata.mode() & 0o222 == 0,
            "configuration store content is not immutable: {entry}",
            entry = entry.display()
        );
    }

    configuration(&resolved)
}

/// Treat only an absent configuration entry as disabled; broken generation links remain errors.
pub fn optional_configuration<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(_) => configuration(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod configuration_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// NixOS-style generation links are configuration inputs, never mutable record aliases.
    #[test]
    fn generation_links_preserve_json_validation_and_record_symlink_rejection() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path();
        fs::create_dir(root.join("generation"))?;
        fs::create_dir(root.join("etc"))?;
        let data = root.join("generation/topology.json");
        fs::write(&data, br#"{"schema":"airlock.qubes-topology.v1"}"#)?;
        symlink("../generation", root.join("etc/static"))?;
        let configured = root.join("etc/topology.json");
        symlink("static/topology.json", &configured)?;

        let decoded: Value = configuration(&configured)?;
        assert_eq!(decoded["schema"], "airlock.qubes-topology.v1");
        assert_eq!(
            optional_configuration::<Value>(&configured)?,
            Some(decoded.clone())
        );
        assert!(optional_configuration::<Value>(&root.join("absent.json"))?.is_none());
        assert!(read::<Value>(&configured).is_err());
        assert!(optional::<Value>(&configured).is_err());

        // The clipboard additionally requires immutable, root-owned store content.
        // A local store and its owner exercise that boundary without changing the host store.
        let owner = fs::metadata(&data)?.uid();
        assert!(immutable_configuration_in::<Value>(&configured, root, owner).is_err());
        fs::set_permissions(&data, Permissions::from_mode(0o444))?;
        assert!(immutable_configuration_in::<Value>(&configured, root, owner).is_err());
        fs::set_permissions(root.join("generation"), Permissions::from_mode(0o555))?;
        assert_eq!(
            immutable_configuration_in::<Value>(&configured, root, owner)?,
            decoded
        );
        assert!(
            immutable_configuration_in::<Value>(&configured, root, owner.wrapping_add(1)).is_err()
        );
        assert!(
            immutable_configuration_in::<Value>(&configured, &root.join("etc"), owner).is_err()
        );
        assert!(read::<Value>(&configured).is_err());
        fs::set_permissions(root.join("generation"), Permissions::from_mode(0o755))?;
        fs::set_permissions(&data, Permissions::from_mode(0o644))?;

        let duplicate = br#"{"schema":"one","schema":"two"}"#;
        fs::write(&data, duplicate)?;
        assert!(configuration::<Value>(&configured).is_err());
        assert_eq!(fs::read(&data)?, duplicate);

        fs::remove_file(&data)?;
        assert!(configuration::<Value>(&configured).is_err());
        assert!(optional_configuration::<Value>(&configured).is_err());
        fs::create_dir(&data)?;
        assert!(configuration::<Value>(&configured).is_err());
        Ok(())
    }
}

/// Return `None` only for a missing path; propagate invalid or unreadable records.
pub fn optional<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(_) => read(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Reject symlinks, non-root ownership or group/other write permission along the path.
pub fn trusted(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "trusted path must be absolute");

    let mut p = PathBuf::from("/");
    for c in path.components().skip(1) {
        ensure!(
            matches!(c, std::path::Component::Normal(_)),
            "invalid trusted path"
        );
        p.push(c);
        let m = fs::symlink_metadata(&p).with_context(|| format!("inspect {}", p.display()))?;
        ensure!(
            !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "untrusted machine path: {}",
            p.display()
        );
    }

    Ok(())
}

/// List a trusted state directory in stable path order. A missing directory is empty.
pub fn trusted_entries(path: &Path) -> Result<Vec<PathBuf>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    trusted(path)?;
    let mut entries = fs::read_dir(path)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    Ok(entries)
}

/// Create and sync trusted state directories, rejecting unsafe existing ancestors.
pub fn directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(m.is_dir(), "state path is not a directory");
            trusted(path)?;

            // Also cover retry after an earlier mkdir's sync failed. Merely
            // finding a directory does not prove its entry is durable yet.
            if let Some(parent) = path.parent() {
                File::open(parent)?.sync_all()?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().context("directory has no parent")?;
            directory(parent)?;

            fs::DirBuilder::new().mode(0o700).create(path)?;
            trusted(path)?;

            // A synced record inside a directory does not make the directory's
            // own entry durable. Publish every new ancestor before its contents.
            File::open(path)?.sync_all()?;
            File::open(parent)?.sync_all()?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Publish bounded JSON through a private temporary file and atomic rename.
///
/// Sync the file and destination directory; a post-rename sync error still reports failure.
pub fn save<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path.parent().context("record has no parent")?;
    directory(parent)?;
    if fs::symlink_metadata(path).is_ok() {
        trusted(path)?;
    }
    replace(path, value, |_| Ok(()))
}

/// Boundaries used to exercise interrupted publication without production fault controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PublicationPoint {
    // Serialized bytes exist only in the private temporary file.
    Written,
    // Temporary contents are durable, but the destination still names the old record.
    Synced,
    // Destination was replaced; durability of its directory entry is uncertain.
    Renamed,
}

fn replace<T: Serialize>(
    path: &Path,
    value: &T,
    checkpoint: impl Fn(PublicationPoint) -> std::io::Result<()>,
) -> Result<()> {
    airlock_fs::replace_with(
        path,
        airlock_fs::ParentSymlinks::Reject,
        Permissions::from_mode(0o600),
        |file| {
            let mut writer = RecordWriter {
                file,
                remaining: LIMIT,
            };
            serde_json::to_writer_pretty(&mut writer, value)?;
            writer.write_all(b"\n")?;
            checkpoint(PublicationPoint::Written)
        },
        || checkpoint(PublicationPoint::Synced),
        || checkpoint(PublicationPoint::Renamed),
    )?;
    Ok(())
}

/// Exercise interrupted replacement in a private directory without requiring root ownership.
#[test]
fn interrupted_publication() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("interrupted.json");
    for boundary in [
        PublicationPoint::Written,
        PublicationPoint::Synced,
        PublicationPoint::Renamed,
    ] {
        replace(&path, &json!({"generation": "old"}), |_| Ok(()))?;
        let result = replace(&path, &json!({"generation": "new"}), |point| {
            if point == boundary {
                return Err(std::io::Error::other("injected persistence failure"));
            }
            Ok(())
        });
        let error = result.unwrap_err();
        assert_eq!(
            matches!(
                error.downcast_ref::<airlock_fs::ReplaceError<std::io::Error>>(),
                Some(airlock_fs::ReplaceError::PublishedButNotDurable { .. })
            ),
            boundary == PublicationPoint::Renamed
        );
        let visible: Value = read(&path)?;
        assert_eq!(
            visible["generation"],
            if boundary == PublicationPoint::Renamed {
                "new"
            } else {
                "old"
            }
        );
        // Retrying must sync and republish; a visible rename alone was not success.
        replace(&path, &json!({"generation": "new"}), |_| Ok(()))?;
        assert_eq!(read::<Value>(&path)?["generation"], "new");
    }
    Ok(())
}

/// Remove one state entry and sync its parent; a missing entry is already removed.
pub fn unlink(path: &Path) -> Result<()> {
    let parent = path.parent().context("entry has no parent")?;
    if !parent.try_exists()? {
        return Ok(());
    }
    trusted(parent)?;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Return Unix time in fractional seconds, falling back to zero before the epoch.
pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Read and validate the current host boot UUID from procfs.
pub fn boot_id() -> Result<BootId> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .parse()?)
}

/// Resolve the currently running dom0 system to its Nix store object.
pub fn host() -> Result<StorePath> {
    Ok(fs::canonicalize("/run/current-system")?
        .to_str()
        .context("non-UTF-8 host path")?
        .parse()?)
}

/// Read and validate the installed machine-profile token.
pub fn profile() -> Result<MachineProfile> {
    let p = fs::read_to_string("/etc/airlock/machine-profile")
        .context("this boot profile does not support machine deployment")?;
    p.trim().parse()
}

/// Hash canonical JSON using the Python-compatible encoding shared with existing records.
pub fn digest(value: &Value) -> Result<String> {
    Ok(airlock_nix_core::configuration::record_digest(value)?.to_string())
}

/// Canonical digest of a typed record using the same encoding as a raw wire document.
pub fn digest_record(record: &impl serde::Serialize) -> Result<String> {
    digest(&serde_json::to_value(record)?)
}
