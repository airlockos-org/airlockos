//! Decode complete immutable references before maintenance can remove storage.
//! Wire records and filesystem checks establish the inputs to the verified tracer.

use super::{fs::*, records::manifest::GenerationManifest, views};
use airlock_deployment_core::retention::tracing::Manifest;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, path::Path};

/// Validate root presence independently of whether its generation will survive GC.
pub(super) fn root_digest(manifest: &GenerationManifest) -> Result<Option<String>> {
    let root = manifest
        .details
        .root
        .as_ref()
        .context("generation root selection missing")?;
    let source = root
        .source
        .as_deref()
        .context("generation root source missing")?;
    let artifact = root
        .artifact
        .as_ref()
        .context("generation root artifact field missing")?;
    let Some(descriptor) = artifact else {
        ensure!(source.is_empty(), "generation root artifact missing");
        return Ok(None);
    };
    ensure!(!source.is_empty(), "root artifact lacks its source");
    descriptor.validate()?;
    Ok(Some(descriptor.sha256.clone()))
}

/// Require a complete, canonical view and root selection from a typed generation record.
pub(super) fn manifest(pool: &Path, manifest: &GenerationManifest) -> Result<Manifest> {
    let store = &manifest.store;
    let closure = store
        .closure_hash
        .as_ref()
        .context("generation closure identity missing")?;
    let directory = pool.join("views/by-closure").join(closure.as_str());
    pool_path(pool, &directory)?;
    let binding = &store.binding;
    let metadata_image = binding
        .canonical_metadata_image
        .as_deref()
        .context("generation metadata image missing")?;
    let object_refs = store
        .canonical_object_refs
        .as_deref()
        .context("generation object references missing")?;
    for (recorded, name) in [
        (binding.canonical_blob_map.as_path(), "store.blob-map.json"),
        (metadata_image, "store.erofs"),
        (object_refs, "object-refs"),
    ] {
        ensure!(
            recorded == directory.join(name),
            "generation canonical view identity mismatch"
        );
        pool_path(pool, recorded)?;
    }

    let paths = store
        .paths
        .as_ref()
        .context("generation store paths missing")?;
    let object_count = store
        .object_count
        .context("generation object count missing")?;
    let objects: Vec<_> = paths
        .iter()
        .map(|path| Ok(entry(path.as_str())?.to_owned()))
        .collect::<Result<_>>()?;
    let names: BTreeSet<_> = objects.iter().cloned().collect();
    ensure!(
        !objects.is_empty()
            && names.len() == objects.len()
            && u64::try_from(objects.len())? == object_count
            && paths.contains(&manifest.system),
        "generation closure references are incomplete or inconsistent"
    );
    // The map and object list must agree. Otherwise a shortened list could keep
    // physical bytes while discarding metadata needed to use those same bytes.
    let mapped: BTreeSet<_> = views::verify(pool, binding)?
        .into_iter()
        .map(|e| e.object)
        .collect();
    let mut expected = names;
    expected.insert(".tar-eof".to_owned());
    ensure!(
        mapped == expected,
        "generation object list differs from its view"
    );
    Ok(Manifest {
        objects,
        view: directory
            .to_str()
            .context("non-UTF-8 canonical view")?
            .to_owned(),
        root: root_digest(manifest)?,
    })
}
