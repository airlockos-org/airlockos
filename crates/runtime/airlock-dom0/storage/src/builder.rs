//! One frozen builder registration and metadata image serve independently pinned consumers.
//! A successor must include its predecessor's registrations until stopped-VM handoff completes.

use super::{fs::*, records, records::manifest::GenerationManifest, views};
use airlock_deployment_core::attachment::{Definition, Slot};
use airlock_machine_core::model::ImmutableVolumeDeclaration;
use airlock_nix_core::{
    build_cache::{
        BuilderDescriptor, BuilderIdentity, BuilderPredecessor, BuilderSchema, BuilderSeed,
        OfflineInputs,
    },
    builder_store::{DOMAIN, Role},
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

pub(super) fn descriptor_path(root: &Path) -> PathBuf {
    root.join("builders/shared.json")
}

/// Reuse the committed base or publish one additive successor for all consumers.
pub(super) fn refresh(
    root: &Path,
    host_registration: &str,
    incremental: bool,
    seed_metadata: Option<&Path>,
) -> Result<BuilderDescriptor> {
    let descriptor_path = descriptor_path(root);
    pool_path(root, &descriptor_path)?;
    let previous: BuilderDescriptor = read(&descriptor_path)?;
    previous.identity.check()?;
    let namespace = previous.identity.domain.as_str();
    let generation = previous.identity.generation.get();
    let old_path = records::manifest_path(root, namespace, generation)?;
    let old = records::load_generation(root, namespace, generation)?;
    ensure!(
        bound_base(&old)? == &previous,
        "builder descriptor differs from committed generation"
    );
    let directory = old_path.parent().context("missing old builder directory")?;
    let registered = fs::read_to_string(directory.join("registration"))?;
    ensure!(
        hex(&Sha256::digest(&registered)) == previous.identity.registration_sha256.as_str(),
        "builder registration checksum differs"
    );
    let registration = crate::registration::merge(&[&registered, host_registration])?;
    // Image assembly extends the initial guest-only seed with the deployed
    // host and evaluation outputs. Keep its matching offline manifest. Later
    // additive registrations inherit those same read-only input coordinates.
    let offline = seed_metadata
        .and_then(Path::parent)
        .unwrap_or(directory)
        .join("flake-inputs.json");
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
    if same_seed
        && previous.identity.registration_sha256.as_str() == hex(&Sha256::digest(&registration))
    {
        if incremental {
            verify_base(root, &old, &previous)?;
        }
        return Ok(previous);
    }
    let result = super::host::admit_registered(
        root,
        DOMAIN,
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
        Some(&offline),
        &previous.consumers,
        Some(&previous),
    )
}

pub(super) fn prepare(
    root: &Path,
    path: &Path,
    registration_source: &Path,
    offline: Option<&Path>,
    consumers: &BTreeSet<Role>,
    predecessor: Option<&BuilderDescriptor>,
) -> Result<BuilderDescriptor> {
    pool_path(root, path)?;
    let mut manifest: GenerationManifest = read(path)?;
    let domain = manifest.domain.clone();
    let generation = manifest.generation;
    ensure!(
        domain == DOMAIN && !consumers.is_empty(),
        "invalid shared builder seed"
    );
    ensure!(
        path == records::manifest_path(root, &domain, generation.get())?
            && records::checked_commit(root, &manifest)?,
        "builder generation is not committed"
    );
    let registration_bytes = fs::read(registration_source)?;
    let registration_text = std::str::from_utf8(&registration_bytes)?;
    let registered = crate::registration::parse(registration_text)?;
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
    if let Some(expected) = &manifest.details.registration_sha256 {
        ensure!(
            hex(&Sha256::digest(&registration_bytes)) == expected.as_str(),
            "builder registration changed after admission"
        );
    }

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
        if let Some(output) = &manifest.evaluation_seed {
            let frozen = seed.as_ref().context("evaluation without builder seed")?;
            ensure!(
                frozen
                    .inputs
                    .provenance
                    .offline_inputs
                    .as_ref()
                    .and_then(Option::as_ref)
                    == Some(&manifest)
                    && frozen.inputs.roots.contains(output)
                    && expected.contains(output.as_str()),
                "evaluation seed differs from frozen builder inputs"
            );
        }
        for source in manifest.inputs.values() {
            ensure!(
                expected.contains(source.object().as_str()),
                "offline input absent from builder base"
            );
        }
    }
    let predecessors = if let Some(previous) = predecessor {
        previous.identity.check()?;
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
        crate::registration::require_extension(&old_registration, &registered)?;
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
        schema: BuilderSchema::Shared,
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
    super::exec::image::builder(&image, temporary.path())?;
    fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
    File::open(&image)?.sync_all()?;
    let descriptor = BuilderDescriptor {
        consumers: consumers.clone(),
        identity,
        metadata_image_sha256: hash(&image)?.parse()?,
        metadata_image: image,
    };
    manifest.details.builder = Some(descriptor.clone());
    atomic(&directory.join("registration"), &registration_bytes, 0o444)?;
    if let Some(bytes) = &offline_bytes {
        atomic(&directory.join("flake-inputs.json"), bytes, 0o444)?;
    }
    write(path, &manifest, 0o644)?;
    // Publish the pointer only once every independent consumer pin is durable.
    for role in consumers {
        records::running(root, &domain, generation.get(), role.pin(), true)?;
    }
    write(&descriptor_path(root), &descriptor, 0o644)?;
    Ok(descriptor)
}

/// Resolve only the shared base committed with this exact generation and closure.
pub(super) fn bound_base(manifest: &GenerationManifest) -> Result<&BuilderDescriptor> {
    let descriptor = manifest
        .details
        .builder
        .as_ref()
        .context("missing builder descriptor")?;
    descriptor.identity.check()?;
    ensure!(
        manifest.domain == DOMAIN
            && descriptor.identity.generation == manifest.generation
            && manifest.store.closure_hash.as_ref() == Some(&descriptor.identity.closure_hash)
            && manifest
                .store
                .blob_logical_size
                .is_some_and(|bytes| bytes > 0)
            && !descriptor.consumers.is_empty(),
        "builder manifest identity mismatch"
    );
    Ok(descriptor)
}

/// Check all handoff pins against one authenticated map before returning a cache hit.
pub(super) fn verify_base(
    root: &Path,
    manifest: &GenerationManifest,
    base: &BuilderDescriptor,
) -> Result<()> {
    ensure!(
        bound_base(manifest)? == base,
        "incomplete shared builder generation"
    );
    pool_path(root, &base.metadata_image)?;
    ensure!(
        fs::metadata(&base.metadata_image)?.permissions().mode() & 0o222 == 0
            && hash(&base.metadata_image)? == base.metadata_image_sha256.as_str(),
        "builder metadata checksum differs"
    );
    let map = views::verified_attachment(root, &manifest.store.binding)?;
    for role in &base.consumers {
        check_pin(root, manifest, *role, |label| map.references(label))?;
    }
    Ok(())
}

fn check_pin(
    root: &Path,
    manifest: &GenerationManifest,
    role: Role,
    references: impl FnOnce(&str) -> Result<Vec<records::running::SegmentReference>>,
) -> Result<()> {
    let generation = manifest.generation.get();
    let volume = role.pin();
    let path = records::running_path(root, DOMAIN, generation, volume)?;
    let pin = records::running::RunningRef::read(root, &path)?;
    let expected = references(&format!("running:{DOMAIN}:{generation}:{volume}"))?;
    ensure!(
        pin.physical_references.as_ref() == Some(&expected)
            && pin.blob_map.as_ref() == Some(&manifest.store.binding.canonical_blob_map)
            && pin.closure_hash.as_ref() == manifest.store.closure_hash.as_ref()
            && pin.closure_hash.is_some(),
        "builder persistent pin mismatch"
    );
    Ok(())
}

pub(super) fn volume_configs(
    root: &Path,
    logical: &Path,
    pool: &str,
    role: &str,
) -> Result<Option<([ImmutableVolumeDeclaration; 2], BuilderDescriptor)>> {
    let role = Role::parse(role).context("invalid builder role")?;
    let descriptor_path = descriptor_path(root);
    if !descriptor_path.try_exists()? {
        return Ok(None);
    }
    pool_path(root, &descriptor_path)?;
    let descriptor: BuilderDescriptor = read(&descriptor_path)?;
    descriptor.identity.check()?;
    ensure!(
        descriptor.consumers.contains(&role),
        "unprovisioned builder consumer"
    );
    let domain = DOMAIN;
    let generation = descriptor.identity.generation.get();
    let manifest = records::load_generation(root, domain, generation)?;
    ensure!(
        manifest.details.builder.as_ref() == Some(&descriptor),
        "builder descriptor differs from committed generation"
    );
    let map_path = root.join(
        manifest
            .store
            .binding
            .canonical_blob_map
            .strip_prefix(logical)?,
    );
    pool_path(root, &map_path)?;
    let map: views::MapRows = read(&map_path)?;
    check_pin(root, &manifest, role, |label| map.references(label))?;
    let definitions = configs_for_generation(root, logical, pool, role, &manifest)?;
    Ok(Some((definitions, descriptor)))
}

/// Describe an authenticated retained builder base, including approved predecessors.
pub(super) fn configs_for_generation(
    root: &Path,
    logical: &Path,
    pool: &str,
    role: Role,
    manifest: &GenerationManifest,
) -> Result<[ImmutableVolumeDeclaration; 2]> {
    let descriptor = bound_base(manifest)?;
    let generation = manifest.generation.get();
    let closure_hash = &descriptor.identity.closure_hash;
    ensure!(
        descriptor.consumers.contains(&role),
        "foreign builder attachment"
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

    let record_path = records::manifest_path(logical, DOMAIN, generation)?;
    let encode = |slot, path: &Path, size| {
        ImmutableVolumeDeclaration::encode(&Definition {
            slot,
            pool: pool.into(),
            domain: role.attachment().into(),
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
    role: Role,
    descriptor: &BuilderDescriptor,
) -> Result<Vec<(GenerationManifest, PathBuf)>> {
    let domain = DOMAIN;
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
        let pin = records::running_path(root, domain, generation, role.pin())?;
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
    let role = Role::parse(role).context("invalid builder consumer")?;
    descriptor.identity.check()?;
    ensure!(
        descriptor.consumers.contains(&role),
        "unprovisioned builder consumer"
    );
    let domain = descriptor.identity.domain.as_str();
    let current = records::load_generation(root, domain, descriptor.identity.generation.get())?;
    let descriptor_path = descriptor_path(root);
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
            role.pin(),
            false,
        )?;
    }
    Ok(())
}
