//! One frozen builder registration and metadata image serve independently pinned consumers.
//! A successor must include its predecessor's registrations until stopped-VM handoff completes.

use super::{fs::*, records, records::manifest::GenerationManifest, views};
use airlock_deployment_core::attachment::{Definition, Slot};
use airlock_machine_core::model::ImmutableVolumeDeclaration;
use airlock_nix_core::{
    build_cache::BuilderDescriptor,
    builder_store::{DOMAIN, Role},
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

mod publication;

mod retirement;

pub(super) use publication::prepare;
pub(super) use retirement::release_predecessors;

pub(super) fn descriptor_path(root: &Path) -> PathBuf {
    root.join("builders/shared.json")
}

/// Runtime extensions inherit the exact metadata of the previous generation.
pub(super) fn extend(root: &Path, registration: &str) -> Result<BuilderDescriptor> {
    refresh(root, registration, Source::Installed)
}

/// Image assembly may replace the guest-only seed with final host inputs.
pub(super) fn assemble(
    root: &Path,
    registration: &str,
    closure: Option<&Path>,
) -> Result<BuilderDescriptor> {
    refresh(root, registration, Source::Image(closure))
}

enum Source<'a> {
    Installed,
    Image(Option<&'a Path>),
}

fn refresh(root: &Path, host_registration: &str, source: Source<'_>) -> Result<BuilderDescriptor> {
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

    let incremental = matches!(source, Source::Installed);
    let inputs = match source {
        Source::Image(Some(closure)) => closure,
        _ => directory,
    };
    let metadata = publication::Metadata::load(inputs)?;
    let same_seed = inputs == directory || metadata.matches(directory)?;
    if inputs == directory {
        ensure!(
            metadata.offline_hash()? == previous.identity.flake_inputs_sha256,
            "builder offline manifest differs from committed identity"
        );
    }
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

    publication::successor(root, &result.manifest, metadata, &previous)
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
