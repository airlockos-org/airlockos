//! Host software views keep independent boot artifacts and generation-specific writable state.
//! Publication retains the view before a boot entry can refer to it; selection never reboots.

use crate::HostReceiptExt;

use super::{
    HostReceipt, boot_artifacts, builder, database,
    fs::*,
    generations::{self, Admission},
    records::{
        self,
        manifest::{GenerationManifest, StoreView},
    },
    views::{self, ViewBinding},
};
use airlock_machine_core::model::guest_store_layout;
use airlock_nix_core::store_path::StorePath;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) const POOL: &str = "/var/lib/airlock/closure-store";

/// Persistent host-store layout shared with the generated boot configuration.
pub(super) const HOST: &str = airlock_machine_core::host_store::ROOT;

pub(super) const MACHINE: &str = "/var/lib/airlock/machine";

/// Prepared boot aliases map exact specialisation paths to immutable systems.
pub(super) type HostAliases = BTreeMap<String, StorePath>;

/// A retained host view whose records, files and complete inventory were authenticated.
/// Wire records are diagnostic claims and cannot construct this evidence.
///
/// ```compile_fail
/// use airlock_dom0_storage::ValidatedHost;
/// /// Deserializing a receipt must not bypass filesystem and retention checks.
/// fn bypass() {
///     fn deserialize<T: serde::de::DeserializeOwned>() {}
///     deserialize::<ValidatedHost>();
/// }
/// ```
pub struct ValidatedHost {
    // Authenticated record; immutable access cannot manufacture another checked view.
    receipt: HostReceipt,
    // Exact store objects in the checked manifest and registration.
    paths: BTreeSet<String>,
    // Canonical physical pool where the records and retained files were checked.
    pool: PathBuf,
}

impl ValidatedHost {
    pub(crate) fn receipt(&self) -> &HostReceipt {
        &self.receipt
    }

    pub(crate) fn paths(&self) -> &BTreeSet<String> {
        &self.paths
    }

    pub(crate) fn pool(&self) -> &Path {
        &self.pool
    }

    pub(crate) fn observation(&self) -> Result<airlock_deployment_core::host::Observation> {
        self.receipt.observation()
    }
}

impl serde::Serialize for ValidatedHost {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.receipt.serialize(serializer)
    }
}

pub(super) fn validate(
    root: &Path,
    logical: &Path,
    system: &str,
    allow_retired: bool,
) -> Result<ValidatedHost> {
    validate_record(
        root,
        logical,
        &boot_record_path(root, system)?,
        allow_retired,
    )
}

fn boot_record_path(root: &Path, system: &str) -> Result<PathBuf> {
    Ok(root
        .join("host/boots")
        .join(format!("{}.json", entry(system)?)))
}

pub(super) fn read_boot_record(root: &Path, path: &Path) -> Result<HostReceipt> {
    pool_path(root, path)?;
    let receipt: HostReceipt = read(path)?;
    ensure!(
        path == boot_record_path(root, receipt.system.as_str())?,
        "host boot record filename does not match its system"
    );
    Ok(receipt)
}

fn matches_store(receipt: &HostReceipt, store: &StoreView) -> bool {
    store.closure_hash.as_ref() == Some(&receipt.closure_hash)
        && store.binding.canonical_metadata_image.as_ref() == Some(&receipt.metadata_image)
        && store.binding.canonical_blob_map == receipt.blob_map
}

/// Authenticate a host receipt already located by the image or pool inventory.
pub(super) fn validate_record(
    root: &Path,
    logical: &Path,
    path: &Path,
    allow_retired: bool,
) -> Result<ValidatedHost> {
    Ok(validate_view(root, logical, path, allow_retired)?.0)
}

/// Keep the authenticated map used to check the retention pin through to boot.
pub(super) fn boot_view(root: &Path, system: &str) -> Result<(ValidatedHost, views::MapGeometry)> {
    let (checked, mut map) = validate_view(
        root,
        Path::new(POOL),
        &boot_record_path(root, system)?,
        false,
    )?;
    map.relocate_backings(POOL, root.to_str().context("invalid physical pool path")?)?;
    Ok((checked, map))
}

fn validate_view(
    root: &Path,
    logical: &Path,
    path: &Path,
    allow_retired: bool,
) -> Result<(ValidatedHost, views::MapGeometry)> {
    let receipt = read_boot_record(root, path)?;
    let system = receipt.system.as_str();
    ensure!(
        allow_retired || receipt.retired != Some(true),
        "host boot record retired"
    );
    let physical = |path: &Path| -> Result<PathBuf> {
        ensure!(
            !path
                .components()
                .any(|c| c == std::path::Component::ParentDir),
            "host metadata escapes pool"
        );
        Ok(root.join(path.strip_prefix(logical)?))
    };

    let manifest_path = physical(&receipt.manifest)?;
    ensure!(
        manifest_path == records::manifest_path(root, "dom0", receipt.generation.get())?,
        "host receipt names another generation manifest"
    );
    let manifest = records::load_generation(root, "dom0", receipt.generation.get())?;
    let store = manifest.store;
    ensure!(
        matches_store(&receipt, &store),
        "host generation differs from boot record"
    );

    let paths: BTreeSet<String> = store
        .paths
        .context("host view paths missing")?
        .into_iter()
        .map(Into::into)
        .collect();
    ensure!(
        paths.contains(system),
        "host system absent from admitted view"
    );
    for (key, path, expected) in [
        (
            "registration",
            &receipt.registration,
            &receipt.registration_sha256,
        ),
        (
            "metadata_image",
            &receipt.metadata_image,
            &receipt.metadata_image_sha256,
        ),
    ] {
        let path = physical(path)?;
        pool_path(root, &path)?;
        ensure!(
            hash(&path)? == expected.as_str(),
            "host {key} checksum mismatch"
        );
    }

    let registered = builder::registration(&fs::read_to_string(physical(&receipt.registration)?)?)?;
    ensure!(
        registered.keys().cloned().collect::<BTreeSet<_>>() == paths,
        "host registration differs from view"
    );

    let generation = receipt.generation.get();
    let pin_path = records::running_path(root, "dom0", generation, "host-retained")?;
    let pin = records::running::RunningRef::read(root, &pin_path)?;
    let map = views::MapGeometry::authenticated(
        root,
        &physical(&receipt.blob_map)?,
        &receipt.blob_map_sha256,
    )?;
    let refs = map.references(&format!("running:dom0:{generation}:host-retained"))?;
    ensure!(
        pin.manifest.as_ref() == Some(&receipt.manifest)
            && pin.closure_hash.as_ref() == Some(&receipt.closure_hash)
            && pin.physical_references.as_ref() == Some(&refs),
        "host retention pin mismatch"
    );
    Ok((
        ValidatedHost {
            receipt,
            paths,
            pool: fs::canonicalize(root)?,
        },
        map,
    ))
}

pub(super) fn admit_registered(
    root: &Path,
    domain: &str,
    system: &str,
    registration: &str,
    incremental: bool,
    previous: Option<&ViewBinding>,
) -> Result<generations::AdmittedGeneration> {
    let registered = builder::registration(registration)?;
    ensure!(
        registered.contains_key(system),
        "system missing from host/builder registration"
    );

    let temporary = tempfile::tempdir_in(root.join("tmp"))?;
    let paths = format!(
        "{}\n",
        registered.keys().cloned().collect::<Vec<_>>().join("\n")
    );
    atomic(
        &temporary.path().join("store-paths"),
        paths.as_bytes(),
        0o644,
    )?;
    #[derive(Serialize)]
    struct HostClosureManifest {}

    write(
        &temporary.path().join("manifest.json"),
        &HostClosureManifest {},
        0o644,
    )?;

    let result = generations::admit(&Admission {
        pool: root,
        domain,
        system,
        source: temporary.path(),
        source_identity: &temporary.path().to_string_lossy(),
        root_source: "",
        kernel: "",
        physical: Path::new("/nix/store"),
        segment_target: SEGMENT_TARGET,
        verification: if incremental { "incremental" } else { "tree" },
        approved_by: "dom0",
        approval_source: "host-publication",
        activate: false,
        retain: true,
        previous_index: previous,
        device: guest_store_layout::DEVICE,
        blob_device: guest_store_layout::BLOB_DEVICE,
        mountpoint: guest_store_layout::MOUNTPOINT,
    })?;

    let manifest = &result.manifest;
    atomic(
        &manifest
            .parent()
            .context("missing generation parent")?
            .join("registration"),
        registration.as_bytes(),
        0o444,
    )?;
    Ok(result)
}

pub(super) fn publish(
    root: &Path,
    system: &str,
    registration: &str,
    systems: &[String],
    incremental: bool,
) -> Result<ValidatedHost> {
    pool_path(root, &root.join("host/boots"))?;
    if boot_record_path(root, system)?.try_exists()? {
        return validate(root, root, system, false);
    }

    let running = root.join("host/running.json");
    let previous = if running.try_exists()? {
        let running: HostReceipt = read(&running)?;
        let old = validate(root, root, running.system.as_str(), false)?;
        ensure!(
            running.binding()? == old.receipt().binding()?,
            "running host receipt differs from its retained record"
        );
        Some(
            read::<GenerationManifest>(&old.receipt().manifest)?
                .store
                .binding,
        )
    } else {
        None
    };

    let result = admit_registered(
        root,
        "dom0",
        system,
        registration,
        incremental,
        previous.as_ref(),
    )?;
    let manifest_path = &result.manifest;
    let generation = result.identity.generation;
    let manifest = records::load_generation(root, "dom0", generation.get())?;

    let registered = builder::registration(registration)?;
    ensure!(
        systems.iter().all(|system| registered.contains_key(system)),
        "host boot choice absent from admitted closure"
    );
    let store = manifest.store;
    let metadata_image = store
        .binding
        .canonical_metadata_image
        .context("host metadata image missing")?;
    let blob_map = store.binding.canonical_blob_map;
    let record = HostReceipt {
        schema: airlock_machine_core::host_store::HostSchema::V1,
        system: system.parse()?,
        generation,
        manifest: manifest_path.clone(),
        registration: manifest_path
            .parent()
            .context("missing manifest parent")?
            .join("registration"),
        registration_sha256: hex(&Sha256::digest(registration)).parse()?,
        metadata_image_sha256: hash(&metadata_image)?.parse()?,
        metadata_image,
        blob_map_sha256: hash(&blob_map)?.parse()?,
        blob_map,
        closure_hash: store
            .closure_hash
            .context("host closure identity missing")?,
        retired: None,
        timings: None,
        extensions: BTreeMap::new(),
    };

    records::running(root, "dom0", generation.get(), "host-retained", true)?;
    let map: views::MapRows = read(&record.blob_map)?;
    let mut durable: BTreeSet<PathBuf> =
        map.extents.iter().map(|e| e.segment_blob.clone()).collect();
    durable.extend([
        record.registration.clone(),
        record.metadata_image.clone(),
        record.blob_map.clone(),
    ]);
    for path in durable {
        File::open(path)?.sync_all()?;
    }
    failpoint("host-before-boot-record")?;
    for choice in systems
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(system))
    {
        let mut selected = record.clone();
        selected.system = choice.parse()?;
        let path = boot_record_path(root, choice)?;
        pool_path(root, &path)?;
        write(&path, &selected, 0o644)?;
    }
    validate(root, root, system, false)
}

fn publication_registration(system: &str) -> Result<String> {
    // The QEMU carrier installs a regular local store. USB hosts open the
    // same overlay backend as their daemon, including when publication is
    // retried during recovery.
    let store = if crate::state::profile().is_ok_and(|profile| profile.as_str() == "qemu-lab")
        && !Path::new("/etc/airlock/host-store").try_exists()?
    {
        "local"
    } else {
        airlock_machine_core::host_store::URI
    };
    let live = super::exec::host::live_paths(store)?;
    let records = builder::registration(&super::exec::host::dump_database(store)?)?;
    let mut roots: BTreeSet<String> = live.lines().map(str::to_owned).collect();
    roots.insert(system.to_owned());
    for path in children(&Path::new(HOST).join("active/upper"))? {
        let logical = format!(
            "/nix/store/{}",
            path.file_name()
                .context("invalid upper object")?
                .to_string_lossy()
        );
        if records.contains_key(&logical) {
            roots.insert(logical);
        }
    }
    let needed = builder::reference_closure(&records, &roots)?;
    Ok(needed
        .iter()
        .map(|path| records[path].text.as_str())
        .collect())
}

pub(super) fn publish_live(system: &str) -> Result<ValidatedHost> {
    let root = Path::new(POOL);
    ensure_pool(root)?;
    let temporary = Path::new(HOST).join("publishing");
    mkdir_all(&temporary)?;

    let temporary = tempfile::tempdir_in(temporary)?;
    super::exec::host::pin_system(&temporary.path().join("root"), system)?;
    let registration = publication_registration(system)?;
    let _lock = PoolLock::acquire(&root.join("admission.lock"))?;
    let record = publish(root, system, &registration, &[], true)?;
    let directory = Path::new(HOST)
        .join("generations")
        .join(record.receipt().generation.to_string());
    if !directory.join("nix/var/nix/db/db.sqlite").try_exists()? {
        database::seed(
            Path::new("/nix/var/nix/db/db.sqlite"),
            &directory.join("seed-metadata.sqlite"),
        )?;
    }
    builder::refresh(root, "sys-ctrl", &registration, true, None, None)?;
    builder::refresh(
        root,
        "usr-assistant",
        &registration,
        true,
        Some("sys-ctrl"),
        None,
    )?;
    Ok(record)
}

pub(super) fn select(
    root: &Path,
    esp: &Path,
    system: &str,
    firmware: bool,
) -> Result<ValidatedHost> {
    select_record(
        root,
        esp,
        validate(root, root, system, false)?,
        firmware,
        |_| Ok(()),
    )
}

/// Verify the loader entry before publishing a candidate binding. Only a successful durable
/// publication can release the default switch. Administrative calls select an already retained entry.
pub(super) fn select_record(
    root: &Path,
    esp: &Path,
    record: ValidatedHost,
    firmware: bool,
    before_switch: impl FnOnce(&ValidatedHost) -> Result<()>,
) -> Result<ValidatedHost> {
    let entry = boot_artifacts::verify(
        root,
        esp,
        &record.receipt().system,
        record.receipt().generation,
    )?;
    before_switch(&record)?;
    boot_artifacts::select_entry(esp, &entry, firmware)?;
    write(&root.join("host/selected.json"), &record, 0o644)?;
    Ok(record)
}

/// Result of retiring a retained host boot entry.
#[derive(Serialize)]
pub(super) struct HostRetirement {
    /// NixOS system whose retained boot entry was retired.
    system: String,
    /// Confirmation that retirement completed.
    retired: bool,
}

pub(super) fn retire(root: &Path, esp: &Path, system: &str) -> Result<HostRetirement> {
    let path = boot_record_path(root, system)?;
    for name in ["selected", "running"] {
        let active = root.join(format!("host/{name}.json"));
        if active.try_exists()? {
            let receipt: HostReceipt = read(&active)?;
            ensure!(
                receipt.system.as_str() != system,
                "cannot retire {name} host"
            );
        }
    }
    if path.try_exists()? {
        let mut record = validate(root, root, system, true)?.receipt().clone();
        record.retired = Some(true);
        write(&path, &record, 0o644)?;
    }
    boot_artifacts::forget(root, esp, system)?;
    let mut groups: BTreeMap<u64, Vec<(PathBuf, HostReceipt)>> = BTreeMap::new();
    for path in children(&root.join("host/boots"))? {
        let record = read_boot_record(root, &path)?;
        groups
            .entry(record.generation.get())
            .or_default()
            .push((path, record));
    }
    for (generation, records) in groups {
        if !records
            .iter()
            .all(|(_, receipt)| receipt.retired == Some(true))
        {
            continue;
        }
        let refs = root.join("running/dom0").join(generation.to_string());
        if children(&refs)?
            .iter()
            .any(|p| p.file_name().is_none_or(|s| s != "host-retained.json"))
        {
            continue;
        }
        let path = records::manifest_path(root, "dom0", generation)?;
        let mut manifest = records::load_generation(root, "dom0", generation)?;
        ensure!(
            records
                .iter()
                .all(|(_, receipt)| receipt.manifest == path
                    && matches_store(receipt, &manifest.store)),
            "retired host receipt identifies another store view"
        );
        manifest
            .retention
            .as_mut()
            .context("host generation retention pin missing")?
            .retain = false;
        write(&path, &manifest, 0o644)?;
        for (path, _) in records {
            remove(&path)?;
        }
        sync_dir(&root.join("host/boots"))?;
        records::running(root, "dom0", generation, "host-retained", false)?;
    }
    Ok(HostRetirement {
        system: system.into(),
        retired: true,
    })
}

pub(super) fn allocated(path: &Path) -> Result<u64> {
    let mut seen = BTreeSet::new();
    let mut size = 0;
    for path in descendants(path)? {
        let stat = fs::symlink_metadata(path)?;
        if seen.insert((stat.dev(), stat.ino())) {
            size += stat.blocks() * 512;
        }
    }
    Ok(size)
}
