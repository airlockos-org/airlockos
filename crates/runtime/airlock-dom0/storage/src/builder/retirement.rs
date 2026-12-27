//! Release only the predecessor pins belonging to a stopped consumer.
//! Validate all generations before changing the first one.
use super::descriptor_path;
use crate::{fs::*, records, records::manifest::GenerationManifest};
use airlock_nix_core::{
    build_cache::BuilderDescriptor,
    builder_store::{DOMAIN, Role},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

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

pub(crate) fn release_predecessors(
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
