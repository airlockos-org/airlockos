//! Frozen builder bases share package payloads while retaining their own Nix metadata.
//! A successor must include its predecessor's registrations until stopped-VM handoff completes.

use super::{fs::*, records, records::manifest::GenerationManifest, views};
use airlock_deployment_core::attachment::{Definition, Slot};
use airlock_machine_core::model::ImmutableVolumeDeclaration;
use airlock_nix_core::{
    artifact::protocol::Object,
    build_cache::{
        BuilderDescriptor, BuilderIdentity, BuilderPredecessor, BuilderSchema, BuilderSeed,
        OfflineInputs,
    },
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Parsed registration record preserving Nix's exact dump/load representation.
#[derive(Clone)]
pub(super) struct Registration {
    // Exact record text, including informational deriver and hash encoding.
    pub(super) text: String,
    // Canonical hexadecimal NAR hash used to compare registrations.
    digest: String,
    // Uncompressed NAR size supplied to Nix's validity database.
    size: u64,
    // Complete set of referenced store roots, including self references.
    pub(super) references: BTreeSet<String>,
}

impl Registration {
    /// Read Nix's registered uncompressed size for observation without changing registration.
    pub(super) fn nar_size(&self) -> u64 {
        self.size
    }
}

pub(super) fn registration(source: &str) -> Result<BTreeMap<String, Registration>> {
    let lines: Vec<_> = source.lines().collect();
    let mut offset = 0;
    let mut output = BTreeMap::new();
    while offset < lines.len() {
        ensure!(lines.len() - offset >= 5, "truncated Nix registration");
        let path = lines[offset];
        entry(path)?;
        let raw_hash = lines[offset + 1];
        let digest = if let Some(encoded) = raw_hash.strip_prefix("sha256:") {
            ensure!(encoded.len() == 52, "invalid Nix hash length");
            let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
            let mut bytes = [0u8; 32];
            for character in encoded.bytes() {
                let mut carry = alphabet
                    .iter()
                    .position(|b| *b == character)
                    .context("invalid Nix base32 hash")? as u16;
                for byte in &mut bytes {
                    carry += *byte as u16 * 32;
                    *byte = carry as u8;
                    carry >>= 8;
                }
                ensure!(carry == 0, "Nix hash exceeds SHA256 width");
            }
            hex(&bytes)
        } else {
            ensure!(
                raw_hash.len() == 64
                    && raw_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid registration hash"
            );
            raw_hash.to_owned()
        };
        let size = lines[offset + 2].parse()?;
        let count: usize = lines[offset + 4].parse()?;
        let end = offset
            .checked_add(5)
            .and_then(|n| n.checked_add(count))
            .context("registration count overflow")?;
        ensure!(end <= lines.len(), "truncated registration references");
        let references = lines[offset + 5..end]
            .iter()
            .map(|path| {
                entry(path)?;
                Ok((*path).to_owned())
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let record = Registration {
            text: format!("{}\n", lines[offset..end].join("\n")),
            digest,
            size,
            references,
        };
        ensure!(
            output.insert(path.to_owned(), record).is_none(),
            "duplicate registration path"
        );
        offset = end;
    }
    ensure!(!output.is_empty(), "empty Nix registration");
    ensure!(
        output
            .values()
            .all(|r| r.references.iter().all(|path| output.contains_key(path))),
        "registration is not reference-complete"
    );
    Ok(output)
}

/// Cross-check the unchanged Nix dump/load bytes against the negotiated object inventory.
/// Nix owns hash-format conversion; this does not implement another Nix hash codec.
pub(super) fn verify_registration(source: &str, objects: &BTreeMap<String, &Object>) -> Result<()> {
    let records = registration(source)?;
    ensure!(
        records.keys().eq(objects.keys()),
        "build registration paths differ from inventory"
    );
    let ordered: Vec<_> = objects.iter().collect();
    for chunk in ordered.chunks(128) {
        let mut args = vec![
            "--extra-experimental-features",
            "nix-command",
            "hash",
            "convert",
            "--hash-algo",
            "sha256",
            "--to",
            "base16",
            "--",
        ];
        for (_, object) in chunk {
            let hash = &object.identity.nar_hash;
            ensure!(hash.len() <= 128, "oversized NAR hash");
            args.push(hash);
        }
        let converted = command("nix", &args, None)?;
        let hashes: Vec<_> = converted.lines().collect();
        ensure!(
            hashes.len() == chunk.len(),
            "incomplete Nix hash conversion"
        );
        for ((path, object), hash) in chunk.iter().zip(hashes) {
            let registered = records.get(*path).context("missing registration path")?;
            let references: BTreeSet<_> = object
                .identity
                .references
                .iter()
                .map(|path| path.as_str())
                .collect();
            ensure!(
                registered.digest == hash
                    && registered.size == object.identity.nar_size
                    && registered
                        .references
                        .iter()
                        .map(String::as_str)
                        .eq(references),
                "build registration differs from Nix object metadata"
            );
        }
    }
    Ok(())
}

pub(super) fn merge(inputs: &[&str]) -> Result<String> {
    let mut output: BTreeMap<String, Registration> = BTreeMap::new();
    for input in inputs {
        for (path, record) in registration(input)? {
            if let Some(old) = output.get(&path) {
                ensure!(
                    old.digest == record.digest
                        && old.size == record.size
                        && old.references == record.references,
                    "conflicting Nix registration: {path}"
                );
            } else {
                output.insert(path, record);
            }
        }
    }
    Ok(output.values().map(|r| r.text.as_str()).collect())
}

pub(super) fn reference_closure(
    records: &BTreeMap<String, Registration>,
    roots: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut needed = BTreeSet::new();
    let mut pending: Vec<_> = roots.iter().cloned().collect();
    while let Some(path) = pending.pop() {
        if needed.insert(path.clone()) {
            pending.extend(
                records
                    .get(&path)
                    .with_context(|| format!("unregistered upper reference: {path}"))?
                    .references
                    .iter()
                    .cloned(),
            );
        }
    }
    Ok(needed)
}

pub(super) fn descriptor_path(root: &Path, role: &str) -> PathBuf {
    root.join("builders").join(format!("{role}.json"))
}

/// Reuse a committed builder or admit a successor with its registration and seed lineage.
pub(super) fn refresh(
    root: &Path,
    role: &str,
    host_registration: &str,
    incremental: bool,
    seed_role: Option<&str>,
    seed_metadata: Option<&Path>,
) -> Result<BuilderDescriptor> {
    BuilderSchema::for_role(role)?;
    let fresh = !descriptor_path(root, role).try_exists()?;
    let source = if fresh {
        seed_role.unwrap_or(role)
    } else {
        role
    };
    BuilderSchema::for_role(source)?;
    let descriptor_path = descriptor_path(root, source);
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
    let registration = merge(&[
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
    let result = super::host::admit_registered(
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
    prepare(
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

pub(super) fn prepare(
    root: &Path,
    path: &Path,
    registration_source: &Path,
    offline: Option<&Path>,
    predecessor: Option<&BuilderDescriptor>,
) -> Result<BuilderDescriptor> {
    pool_path(root, path)?;
    let mut manifest: GenerationManifest = read(path)?;
    let domain = manifest.domain.clone();
    let generation = manifest.generation;
    let role = domain
        .strip_suffix("-build-store")
        .context("invalid builder role")?;
    let schema = BuilderSchema::for_role(role)?;
    ensure!(
        path == records::manifest_path(root, &domain, generation.get())?
            && records::checked_commit(root, &manifest)?,
        "builder generation is not committed"
    );
    let registration_bytes = fs::read(registration_source)?;
    let registration_text = std::str::from_utf8(&registration_bytes)?;
    let registered = registration(registration_text)?;
    let expected: BTreeSet<_> = manifest
        .store
        .paths
        .as_ref()
        .context("missing builder paths")?
        .iter()
        .map(StorePath::as_str)
        .collect();
    ensure!(
        registered
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == expected,
        "builder registration differs from frozen view"
    );
    let seed_path = registration_source
        .parent()
        .context("missing builder source directory")?
        .join("build-seed.json");
    let seed: Option<BuilderSeed> = crate::state::optional(&seed_path)?;
    if let Some(seed) = &seed {
        ensure!(
            !seed.inputs.roots.is_empty()
                && seed
                    .inputs
                    .roots
                    .iter()
                    .all(|path| expected.contains(path.as_str())),
            "seed inputs are absent from builder registration"
        );
    }
    let offline_bytes = match offline.filter(|path| path.exists()) {
        Some(path) => Some(fs::read(path)?),
        None => None,
    };
    if let Some(bytes) = &offline_bytes {
        let manifest: OfflineInputs = serde_json::from_slice(bytes)?;
        ensure!(!manifest.inputs.is_empty(), "empty offline inputs");
        for source in manifest.inputs.values() {
            ensure!(
                expected.contains(source.object().as_str()),
                "offline input absent from builder base"
            );
        }
    }
    let predecessors = if let Some(previous) = predecessor {
        previous.identity.check_role(role)?;
        let old = records::load_generation(root, &domain, previous.identity.generation.get())?;
        ensure!(
            old.details.builder.as_ref() == Some(previous),
            "builder predecessor differs from committed base"
        );
        let old_path = &previous.metadata_image;
        pool_path(root, old_path)?;
        let old_registration = fs::read_to_string(
            old_path
                .parent()
                .context("missing builder parent")?
                .join("registration"),
        )?;
        ensure!(
            merge(&[&old_registration, registration_text])? == merge(&[registration_text])?,
            "builder successor drops previous registrations"
        );
        let mut history = previous.identity.predecessors().to_vec();
        history.push(BuilderPredecessor {
            generation: previous.identity.generation,
            closure_hash: previous.identity.closure_hash.clone(),
            registration_sha256: previous.identity.registration_sha256.clone(),
            extra: BTreeMap::new(),
        });
        Some(history)
    } else {
        None
    };
    let identity = BuilderIdentity {
        schema,
        domain: domain.parse()?,
        generation,
        closure_hash: manifest
            .store
            .closure_hash
            .clone()
            .context("missing builder closure hash")?,
        registration_sha256: hex(&Sha256::digest(&registration_bytes)).parse()?,
        flake_inputs_sha256: offline_bytes
            .as_ref()
            .map(|bytes| hex(&Sha256::digest(bytes)).parse())
            .transpose()?,
        predecessors,
        extra: BTreeMap::new(),
    };
    let directory = path.parent().context("missing builder directory")?;
    let image = directory.join("builder-store.erofs");
    fs::copy(
        manifest
            .store
            .binding
            .canonical_metadata_image
            .as_deref()
            .context("missing canonical metadata image")?,
        &image,
    )?;
    fs::set_permissions(&image, fs::Permissions::from_mode(0o644))?;
    let temporary = tempfile::tempdir_in(root.join("tmp"))?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
    let metadata = temporary.path().join(".airlock-builder");
    mkdir(&metadata)?;
    atomic(&metadata.join("registration"), &registration_bytes, 0o644)?;
    if let Some(bytes) = &offline_bytes {
        atomic(&metadata.join("flake-inputs.json"), bytes, 0o644)?;
    }
    write(&metadata.join("identity.json"), &identity, 0o644)?;
    if let Some(seed) = &seed {
        write(&metadata.join("build-seed.json"), seed, 0o444)?;
        write(&directory.join("build-seed.json"), seed, 0o444)?;
    }
    manifest.details.build_seed = seed;
    mkdir(temporary.path().join(".links"))?;
    command(
        &tool("mkfs.erofs", "AIRLOCK_MKFS_EROFS"),
        &[
            "--quiet",
            "--incremental=data",
            "--all-root",
            "-T",
            "1",
            "-U",
            "00000000-0000-0000-0000-000000000001",
            image.to_str().context("invalid image path")?,
            temporary.path().to_str().context("invalid staging path")?,
        ],
        None,
    )?;
    fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
    File::open(&image)?.sync_all()?;
    let descriptor = BuilderDescriptor {
        identity,
        metadata_image_sha256: Some(hash(&image)?.parse()?),
        metadata_image: image,
    };
    manifest.details.builder = Some(descriptor.clone());
    atomic(&directory.join("registration"), &registration_bytes, 0o444)?;
    if let Some(bytes) = &offline_bytes {
        atomic(&directory.join("flake-inputs.json"), bytes, 0o444)?;
    }
    write(path, &manifest, 0o644)?;
    records::running(root, &domain, generation.get(), "builder-persistent", true)?;
    write(&descriptor_path(root, role), &descriptor, 0o644)?;
    Ok(descriptor)
}

pub(super) fn volume_configs(
    root: &Path,
    logical: &Path,
    pool: &str,
    role: &str,
) -> Result<Option<([ImmutableVolumeDeclaration; 2], BuilderDescriptor)>> {
    ensure!(
        ["sys-ctrl", "usr-assistant"].contains(&role),
        "invalid builder role"
    );
    let descriptor_path = descriptor_path(root, role);
    if !descriptor_path.try_exists()? {
        return Ok(None);
    }
    pool_path(root, &descriptor_path)?;
    let descriptor: BuilderDescriptor = read(&descriptor_path)?;
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let generation = descriptor.identity.generation.get();
    let manifest = records::load_generation(root, domain, generation)?;
    ensure!(
        manifest.details.builder.as_ref() == Some(&descriptor),
        "builder descriptor differs from committed generation"
    );
    let pin_path = records::running_path(root, domain, generation, "builder-persistent")?;
    let pin = records::running::RunningRef::read(root, &pin_path)?;
    let map_path = root.join(
        manifest
            .store
            .binding
            .canonical_blob_map
            .strip_prefix(logical)?,
    );
    pool_path(root, &map_path)?;
    let map: views::MapRows = read(&map_path)?;
    let references =
        map.references(&format!("running:{domain}:{generation}:builder-persistent"))?;
    ensure!(
        pin.physical_references.as_ref() == Some(&references)
            && pin.closure_hash.as_ref() == manifest.store.closure_hash.as_ref()
            && pin.closure_hash.is_some(),
        "builder persistent pin mismatch"
    );
    let definitions = configs_for_generation(root, logical, pool, domain, &manifest)?;
    Ok(Some((definitions, descriptor)))
}

/// Describe an authenticated retained builder base, including approved predecessors.
pub(super) fn configs_for_generation(
    root: &Path,
    logical: &Path,
    pool: &str,
    domain: &str,
    manifest: &GenerationManifest,
) -> Result<[ImmutableVolumeDeclaration; 2]> {
    let descriptor = manifest
        .details
        .builder
        .as_ref()
        .context("missing builder descriptor")?;
    let generation = manifest.generation.get();
    let closure_hash = manifest
        .store
        .closure_hash
        .as_ref()
        .context("missing builder closure hash")?;
    let role = domain
        .strip_suffix("-build-store")
        .context("invalid builder namespace")?;
    descriptor.identity.check_role(role)?;
    ensure!(
        descriptor.identity.generation == manifest.generation
            && descriptor.identity.closure_hash == *closure_hash
            && manifest.domain == domain,
        "builder manifest identity mismatch"
    );
    let map_path = &manifest.store.binding.canonical_blob_map;
    let relocate_path =
        |path: &Path| -> Result<PathBuf> { Ok(root.join(path.strip_prefix(logical)?)) };
    pool_path(root, &relocate_path(map_path)?)?;
    let metadata = &descriptor.metadata_image;
    let physical = relocate_path(metadata)?;
    pool_path(root, &physical)?;
    let file = fs::metadata(&physical)?;
    ensure!(
        file.permissions().mode() & 0o222 == 0,
        "builder metadata is writable"
    );
    let data_size = manifest
        .store
        .blob_logical_size
        .context("builder blob size missing")?;

    let record_path = records::manifest_path(logical, domain, generation)?;
    let encode = |slot, path: &Path, size| {
        ImmutableVolumeDeclaration::encode(&Definition {
            slot,
            pool: pool.into(),
            domain: domain.into(),
            generation,
            closure_hash: closure_hash.to_string(),
            manifest: record_path
                .to_str()
                .context("non-UTF-8 builder manifest")?
                .into(),
            path: path
                .to_str()
                .context("non-UTF-8 builder volume path")?
                .into(),
            size,
            writable: false,
            persistent: true,
            snap_on_start: false,
        })
    };
    Ok([
        encode(Slot::BuilderStore, metadata, file.len())?,
        encode(Slot::BuilderData, map_path, data_size)?,
    ])
}

fn predecessors_to_release(
    root: &Path,
    role: &str,
    descriptor: &BuilderDescriptor,
) -> Result<Vec<(GenerationManifest, PathBuf)>> {
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let current = descriptor.identity.generation;
    let mut seen = BTreeSet::new();
    let mut pending = Vec::new();
    for previous in descriptor.identity.predecessors() {
        let generation = previous.generation.get();
        ensure!(
            previous.generation < current && seen.insert(generation),
            "invalid builder predecessor history"
        );
        let path = records::manifest_path(root, domain, generation)?;
        let pin = records::running_path(root, domain, generation, "builder-persistent")?;
        pool_path(root, &path)?;
        pool_path(root, &pin)?;
        if !path.try_exists()? {
            ensure!(
                !pin.try_exists()?,
                "builder pin has no committed generation"
            );
            continue;
        }
        let manifest = records::load_generation(root, domain, generation)?;
        ensure!(
            manifest.store.closure_hash.as_ref() == Some(&previous.closure_hash)
                && manifest.details.builder.as_ref().is_some_and(|base| {
                    base.identity.registration_sha256 == previous.registration_sha256
                }),
            "builder predecessor identity mismatch"
        );
        let retained = manifest
            .retention
            .as_ref()
            .context("invalid builder retention")?
            .retain;
        if retained || pin.try_exists()? {
            pending.push((manifest, path));
        }
    }
    Ok(pending)
}

pub(super) fn release_predecessors(
    root: &Path,
    role: &str,
    descriptor: &BuilderDescriptor,
) -> Result<()> {
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let current = records::load_generation(root, domain, descriptor.identity.generation.get())?;
    let descriptor_path = descriptor_path(root, role);
    pool_path(root, &descriptor_path)?;
    ensure!(
        current.details.builder.as_ref() == Some(descriptor)
            && current.store.closure_hash.as_ref() == Some(&descriptor.identity.closure_hash)
            && read::<BuilderDescriptor>(&descriptor_path)? == *descriptor,
        "builder descriptor changed during attachment"
    );
    let pending = predecessors_to_release(root, role, descriptor)?;
    // Validate the whole history before releasing anything. A retry only needs
    // to finish entries whose retention flag or persistent pin still remains.
    for (mut manifest, path) in pending {
        use airlock_deployment_core::retention::Pin;
        let retention = manifest
            .retention
            .as_mut()
            .context("invalid builder retention")?;
        let pin = Pin::classify(retention.retain, retention.updated_at.is_some());
        if matches!(pin, Pin::Automatic) {
            retention.retain = false;
            write(&path, &manifest, 0o644)?;
        }
        records::running(
            root,
            &manifest.domain,
            manifest.generation.get(),
            "builder-persistent",
            false,
        )?;
    }
    Ok(())
}
