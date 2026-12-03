//! Host software views keep independent boot artifacts and generation-specific writable state.
//! Publication retains the view before a boot entry can refer to it; selection never reboots.

use crate::store::HostReceiptExt;

use super::{
    HostReceipt, boot_artifacts, builder, database,
    fs::*,
    generations::{self, Admission},
    records::{self, manifest::GenerationManifest},
    views::{self, ViewBinding},
};
use airlock_nix_core::build_cache::{BuilderDescriptor, BuilderSchema};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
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

/// A retained host view whose records, files and complete inventory were authenticated.
/// Wire records are diagnostic claims and cannot construct this evidence.
///
/// ```compile_fail
/// use airlock_dom0_service::ValidatedHost;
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
    /// Render the original wire record for diagnostics without granting a decoding constructor.
    pub fn report(&self) -> Result<Value> {
        Ok(serde_json::to_value(&self.receipt)?)
    }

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
    let path = root
        .join("host/boots")
        .join(format!("{}.json", entry(system)?));
    pool_path(root, &path)?;
    let receipt: HostReceipt = read(&path)?;
    ensure!(
        receipt.system.as_str() == system && (allow_retired || receipt.retired != Some(true)),
        "host boot record identity mismatch or retired"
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

    let manifest: Value = read(&physical(&receipt.manifest)?)?;
    ensure!(
        records::committed(root, &manifest)?
            && manifest["domain"] == "dom0"
            && manifest["generation"] == receipt.generation.get()
            && manifest["store"]["closure_hash"] == receipt.closure_hash.as_str()
            && manifest["store"]["canonical_metadata_image"]
                == receipt
                    .metadata_image
                    .to_str()
                    .context("non-UTF-8 host metadata path")?
            && manifest["store"]["canonical_blob_map"]
                == receipt
                    .blob_map
                    .to_str()
                    .context("non-UTF-8 host map path")?,
        "host generation differs from boot record"
    );

    let paths: BTreeSet<String> = serde_json::from_value(manifest["store"]["paths"].clone())?;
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
        ("blob_map", &receipt.blob_map, &receipt.blob_map_sha256),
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
    let map: Value = read(&physical(&receipt.blob_map)?)?;
    let refs = views::references(&map, &format!("running:dom0:{generation}:host-retained"))?;
    ensure!(
        pin.manifest.as_ref() == Some(&receipt.manifest)
            && pin.closure_hash.as_ref().map(|hash| hash.as_str())
                == Some(receipt.closure_hash.as_str())
            && pin.physical_references.as_ref() == Some(&refs),
        "host retention pin mismatch"
    );
    Ok(ValidatedHost {
        receipt,
        paths,
        pool: fs::canonicalize(root)?,
    })
}

fn admit(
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
    write(&temporary.path().join("manifest.json"), &json!({}), 0o644)?;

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
        device: "/dev/xvde",
        blob_device: "/dev/xvdf",
        mountpoint: "/nix/store",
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
    if root
        .join("host/boots")
        .join(format!("{}.json", entry(system)?))
        .try_exists()?
    {
        return validate(root, root, system, false);
    }

    let running = root.join("host/running.json");
    let previous = if running.try_exists()? {
        let running: Value = read(&running)?;
        let old = validate(root, root, &text(&running, "system")?, false)?;
        Some(
            read::<GenerationManifest>(&old.receipt().manifest)?
                .store
                .binding,
        )
    } else {
        None
    };

    let result = admit(
        root,
        "dom0",
        system,
        registration,
        incremental,
        previous.as_ref(),
    )?;
    let manifest_path = &result.manifest;
    let manifest: Value = read(manifest_path)?;

    let registered = builder::registration(registration)?;
    ensure!(
        systems.iter().all(|system| registered.contains_key(system)),
        "host boot choice absent from admitted closure"
    );
    let store = &manifest["store"];
    let record = HostReceipt {
        schema: airlock_machine_core::host_store::HostSchema::V1,
        system: system.parse()?,
        generation: result.identity.generation,
        manifest: manifest_path.clone(),
        registration: manifest_path
            .parent()
            .context("missing manifest parent")?
            .join("registration"),
        registration_sha256: hex(&Sha256::digest(registration)).parse()?,
        metadata_image: text(store, "canonical_metadata_image")?.into(),
        metadata_image_sha256: hash(Path::new(&text(store, "canonical_metadata_image")?))?
            .parse()?,
        blob_map: text(store, "canonical_blob_map")?.into(),
        blob_map_sha256: hash(Path::new(&text(store, "canonical_blob_map")?))?.parse()?,
        closure_hash: text(store, "closure_hash")?.parse()?,
        retired: None,
        timings: None,
        extensions: BTreeMap::new(),
    };

    records::running(
        root,
        "dom0",
        number(&manifest, "generation")?,
        "host-retained",
        true,
    )?;
    let map: Value = read(&record.blob_map)?;
    let mut durable: BTreeSet<PathBuf> = views::extents(&map)?
        .iter()
        .map(|e| e.segment_blob.clone())
        .collect();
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
        let path = root
            .join("host/boots")
            .join(format!("{}.json", entry(choice)?));
        pool_path(root, &path)?;
        write(&path, &selected, 0o644)?;
    }
    validate(root, root, system, false)
}

pub(super) fn refresh_builder(
    root: &Path,
    role: &str,
    host_registration: &str,
    incremental: bool,
    seed_role: Option<&str>,
    seed_metadata: Option<&Path>,
) -> Result<BuilderDescriptor> {
    BuilderSchema::for_role(role)?;
    let fresh = !root
        .join("builders")
        .join(format!("{role}.json"))
        .try_exists()?;
    let source = if fresh {
        seed_role.unwrap_or(role)
    } else {
        role
    };
    BuilderSchema::for_role(source)?;
    let descriptor_path = root.join("builders").join(format!("{source}.json"));
    pool_path(root, &descriptor_path)?;
    let previous: BuilderDescriptor = read(&descriptor_path)?;
    previous.identity.check_role(source)?;
    let namespace = previous.identity.domain.as_str();
    let generation = previous.identity.generation.get();
    let old_path = records::manifest_path(root, namespace, generation)?;
    let old = records::load_generation(root, namespace, generation)?;
    ensure!(
        old.details.builder.as_ref() == Some(&previous),
        "builder descriptor differs from committed generation"
    );
    let directory = old_path.parent().context("missing old builder directory")?;
    let registration = builder::merge(&[
        &fs::read_to_string(directory.join("registration"))?,
        host_registration,
    ])?;
    let old_seed = directory.join("build-seed.json");
    let seed = seed_metadata.unwrap_or(&old_seed);
    let seed_bytes = if seed.try_exists()? {
        Some(fs::read(seed)?)
    } else {
        None
    };
    let old_seed_bytes = if old_seed.try_exists()? {
        Some(fs::read(&old_seed)?)
    } else {
        None
    };
    let same_seed = seed_metadata.is_none() || seed_bytes == old_seed_bytes;
    if !fresh
        && same_seed
        && previous.identity.registration_sha256.as_str() == hex(&Sha256::digest(&registration))
    {
        return Ok(previous);
    }
    let result = admit(
        root,
        &format!("{role}-build-store"),
        old.system.as_str(),
        &registration,
        incremental,
        Some(&old.store.binding),
    )?;

    let manifest = &result.manifest;
    if let Some(bytes) = &seed_bytes {
        atomic(
            &manifest
                .parent()
                .context("missing builder directory")?
                .join("build-seed.json"),
            bytes,
            0o444,
        )?;
    }
    builder::prepare(
        root,
        &result.manifest,
        &manifest
            .parent()
            .context("missing new builder directory")?
            .join("registration"),
        Some(&directory.join("flake-inputs.json")),
        if fresh { None } else { Some(&previous) },
    )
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
    let live = command(
        "nix-store",
        &["--store", store, "--gc", "--print-live"],
        None,
    )?;
    let records = builder::registration(&command(
        "nix-store",
        &["--store", store, "--dump-db"],
        None,
    )?)?;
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
    command(
        "nix-store",
        &[
            "--add-root",
            &temporary.path().join("root").to_string_lossy(),
            "--realise",
            system,
        ],
        None,
    )?;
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
    refresh_builder(root, "sys-ctrl", &registration, true, None, None)?;
    refresh_builder(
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
    let record = validate(root, root, system, false)?;
    let entry = boot_artifacts::verify(
        root,
        esp,
        &record.receipt().system,
        record.receipt().generation,
    )?;
    boot_artifacts::select_entry(esp, &entry, firmware)?;
    write(&root.join("host/selected.json"), &record, 0o644)?;
    Ok(record)
}

pub(super) fn retire(root: &Path, esp: &Path, system: &str) -> Result<Value> {
    for name in ["selected", "running"] {
        let path = root.join(format!("host/{name}.json"));
        if path.try_exists()? {
            ensure!(
                read::<Value>(&path)?["system"] != system,
                "cannot retire {name} host"
            );
        }
    }
    let path = root
        .join("host/boots")
        .join(format!("{}.json", entry(system)?));
    if path.try_exists()? {
        let mut record = validate(root, root, system, true)?.receipt().clone();
        record.retired = Some(true);
        write(&path, &record, 0o644)?;
    }
    boot_artifacts::forget(root, esp, system)?;
    let mut groups: BTreeMap<u64, Vec<(PathBuf, Value)>> = BTreeMap::new();
    for path in children(&root.join("host/boots"))? {
        let value: Value = read(&path)?;
        groups
            .entry(number(&value, "generation")?)
            .or_default()
            .push((path, value));
    }
    for (generation, records) in groups {
        if !records.iter().all(|(_, v)| v["retired"] == true) {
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
        let mut manifest: Value = read(&path)?;
        manifest["retention"]["retain"] = json!(false);
        write(&path, &manifest, 0o644)?;
        for (path, _) in records {
            remove(&path)?;
        }
        sync_dir(&root.join("host/boots"))?;
        records::running(root, "dom0", generation, "host-retained", false)?;
    }
    Ok(json!({"system":system,"retired":true}))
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
