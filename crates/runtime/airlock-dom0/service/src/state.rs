//! Read trusted release snapshots and publish bounded, durable dom0 records.

use crate::model::*;
use airlock_nix_core::state::read_json;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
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
pub(crate) fn public_save(path: &Path, value: &impl serde::Serialize) -> Result<()> {
    save(path, value)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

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

/// Decode configuration selected by the caller, resolving NixOS's generation symlinks.
///
/// This does not establish source trust or deployment authority. Use `read` for
/// mutable records, where a final-component symlink must remain an error.
pub(crate) fn configuration<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("resolve configuration {}", path.display()))?;
    read_json(&resolved, LIMIT).with_context(|| format!("read configuration {}", path.display()))
}

/// Read NixOS configuration only after resolving it to root-owned, read-only store content.
/// The store directory itself may be group-writable for Nix builders; its objects may not.
pub(crate) fn immutable_configuration<T: DeserializeOwned>(path: &Path) -> Result<T> {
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
pub(crate) fn optional_configuration<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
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
    save_with(path, value, |_| Ok(()))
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

fn save_with<T: Serialize>(
    path: &Path,
    value: &T,
    checkpoint: impl Fn(PublicationPoint) -> std::io::Result<()>,
) -> Result<()> {
    let parent = path.parent().context("record has no parent")?;
    directory(parent)?;
    if fs::symlink_metadata(path).is_ok() {
        trusted(path)?;
    }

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

/// Exercise old-or-new visibility with the production writer in the caller's private namespace.
#[cfg(test)]
pub(crate) fn test_interrupted_publication(directory: &Path) -> Result<()> {
    let path = directory.join("interrupted.json");
    for boundary in [
        PublicationPoint::Written,
        PublicationPoint::Synced,
        PublicationPoint::Renamed,
    ] {
        save(&path, &json!({"generation": "old"}))?;
        let result = save_with(&path, &json!({"generation": "new"}), |point| {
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
        save(&path, &json!({"generation": "new"}))?;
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

/// Single trusted manifest/topology snapshot and its canonical content fingerprint.
///
/// Recheck this snapshot before effects to reject release files changed since planning.
pub struct Release {
    /// Validated absolute location from which this release snapshot was read.
    pub path: PathBuf,
    /// Parsed build identities and system artifacts for this release.
    pub manifest: Manifest,
    /// Parsed intended Qubes configuration used for planning and activation.
    pub topology: Topology,
    /// Complete wire document retained for exact identity and lossless publication.
    topology_document: Value,
    /// Digest of the same manifest/topology snapshot used for planning.
    fingerprint: ReleaseFingerprint,
}

impl Release {
    /// Read and validate one release snapshot and fingerprint the same decoded source values.
    pub fn load(path: &Path) -> Result<Self> {
        let path = fs::canonicalize(path)
            .with_context(|| format!("resolve release {}", path.display()))?;
        let raw_manifest: Value = read(&path.join("release.json"))?;
        let raw_topology: Value = read(&path.join("topology.json"))?;

        #[derive(Serialize)]
        struct Snapshot<'a> {
            /// Complete manifest document, including extension fields and omissions.
            manifest: &'a Value,
            /// Complete topology document used to plan this release.
            topology: &'a Value,
        }

        let fingerprint = digest_record(&Snapshot {
            manifest: &raw_manifest,
            topology: &raw_topology,
        })?
        .parse()?;

        let manifest: Manifest = serde_json::from_value(raw_manifest)?;
        let topology = Topology::deserialize(&raw_topology)?;
        topology.validate()?;
        manifest.validate(&topology)?;

        Ok(Self {
            path,
            manifest,
            topology,
            topology_document: raw_topology,
            fingerprint,
        })
    }

    /// Borrow the canonical manifest/topology digest captured when this release was loaded.
    pub fn fingerprint(&self) -> &ReleaseFingerprint {
        &self.fingerprint
    }

    /// Borrow the complete topology when publishing, editing or fingerprinting it.
    pub(crate) fn topology_document(&self) -> &Value {
        &self.topology_document
    }

    /// Decode adapter-specific setup declarations without exposing the retained document to planning.
    pub(crate) fn setup_topology(&self) -> impl serde::Deserializer<'_, Error = serde_json::Error> {
        &self.topology_document
    }

    /// Compare a saved effective topology with the original release declaration.
    pub(crate) fn matches_topology(&self, document: &Value) -> bool {
        self.topology_document == *document
    }

    /// Require complete topology equality even for members the planner does not interpret.
    pub(crate) fn same_topology(&self, other: &Self) -> bool {
        self.matches_topology(&other.topology_document)
    }

    /// Return the canonical topology digest used by host repair.
    pub(crate) fn topology_digest(&self) -> Result<String> {
        digest(&self.topology_document)
    }

    /// Keep the complete declaration at the boot fingerprinting and scoped-edit boundary.
    pub(crate) fn into_boot(self) -> Result<(StoreFile, airlock_machine_core::boot::BootInputs)> {
        Ok((
            self.manifest.setup,
            airlock_machine_core::boot::BootInputs::new(self.topology_document)?,
        ))
    }

    /// Reload trusted release metadata and reject any change from the captured fingerprint.
    pub fn recheck(&self) -> Result<()> {
        let observed = Self::load(&self.path)?;
        observed.trust()?;

        ensure!(
            observed.fingerprint == self.fingerprint,
            "release metadata changed during operation"
        );
        Ok(())
    }

    /// Require the release directory and both metadata files to satisfy dom0 ownership constraints.
    pub fn trust(&self) -> Result<()> {
        // Nix's store directory permits builders to create objects. Admission
        // requires the release objects themselves to be root-owned and immutable,
        // using the same boundary as other store-backed configuration inputs.
        if self.path.starts_with("/nix/store") {
            for name in ["release.json", "topology.json"] {
                immutable_configuration::<serde::de::IgnoredAny>(&self.path.join(name))?;
            }
            return Ok(());
        }

        trusted(&self.path)?;
        trusted(&self.path.join("release.json"))?;
        trusted(&self.path.join("topology.json"))
    }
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
pub(super) fn digest_record(record: &impl serde::Serialize) -> Result<String> {
    digest(&serde_json::to_value(record)?)
}

/// Hash the host system, setup program and topology to identify a retention-equivalent release.
pub fn release_key(r: &Release) -> Result<String> {
    #[derive(Serialize)]
    struct RetainedRelease<'a> {
        /// Host closure needed to boot the retained release.
        host: &'a StorePath,
        /// Setup program used to reconstruct the retained topology.
        setup: &'a StoreFile,
        /// Complete topology, including settings outside the typed projection.
        topology: &'a Value,
    }

    digest_record(&RetainedRelease {
        host: &r.manifest.host,
        setup: &r.manifest.setup,
        topology: &r.topology_document,
    })
}

#[cfg(test)]
mod release_tests {
    use super::*;

    /// Preserve canonical release and retention fingerprints, including opaque fields and nulls.
    #[test]
    fn release_fingerprints_preserve_complete_documents() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path();
        let host = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-host";
        let setup = format!("{host}/bin/setup");
        let mut manifest = json!({
            "schema": MANIFEST_SCHEMA,
            "profile": "test",
            "host": host,
            "setup": setup,
            "revision": "a".repeat(40),
            "lockHash": "b".repeat(64),
            "extension": {"label": "café", "other": null},
        });
        let mut topology = json!({
            "schema": "airlock.qubes-topology.v1",
            "domains": {},
            "extension": [{"optional":null}, "雪"],
        });
        fs::write(path.join("release.json"), serde_json::to_vec(&manifest)?)?;
        fs::write(path.join("topology.json"), serde_json::to_vec(&topology)?)?;
        let release = Release::load(path)?;
        let original = digest(&json!({"manifest": manifest, "topology": topology}))?;
        assert_eq!(release.fingerprint().as_str(), original);
        assert_eq!(
            release_key(&release)?,
            digest(&json!({"host": host, "setup": setup, "topology": topology}))?
        );

        manifest["extension"]["other"] = json!(false);
        fs::write(path.join("release.json"), serde_json::to_vec(&manifest)?)?;
        let changed_manifest = Release::load(path)?;
        assert_ne!(changed_manifest.fingerprint(), release.fingerprint());
        assert_eq!(release_key(&changed_manifest)?, release_key(&release)?);

        topology["extension"][0] = json!({});
        fs::write(path.join("topology.json"), serde_json::to_vec(&topology)?)?;
        let changed_topology = Release::load(path)?;
        assert!(!release.same_topology(&changed_topology));
        assert_ne!(release_key(&changed_topology)?, release_key(&release)?);
        Ok(())
    }
}
