//! Build-time seeds contain already admitted views, so first boot need not retain source packages.
//! Descriptor checks bind every required metadata file to the selected configuration.

use super::{
    builder,
    fs::*,
    generations::{self, Admission},
    host, progress, records,
    records::manifest::GenerationManifest,
    runtime_namespace, segments,
};
use airlock_machine_core::boot::PreparedIdentity;
use airlock_machine_core::model::guest_store_layout;
use airlock_nix_core::{build_cache::BuilderSeed, identity::ClosureHash, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

mod guests;

mod install;

mod relocation;

mod unified;

mod verify;

pub(super) use guests::{PreparedSpec, prepare_pool};
pub(super) use install::install_host;
pub(super) use relocation::relocate_pool;
pub(super) use unified::prepare_host;
pub(super) use verify::{Verification, verify_files, verify_outputs, verify_prepared};

/// Physical and installed roots of a pool that has finished accepting writes.
struct SealedPool<'a> {
    // Private image output supplying bytes and checksums.
    root: &'a Path,
    // Pool path embedded in metadata for the installed system.
    runtime: &'a Path,
}

fn seal<'a>(root: &'a Path, runtime: &'a Path) -> Result<SealedPool<'a>> {
    for id in segments::ids(root)? {
        segments::seal(root, &id, "image-build", "image-seed")?;
    }
    remove(&root.join("objects/current-segment"))?;
    failpoint("image-after-seal")?;
    relocate_pool(root, root, runtime)?;
    failpoint("image-after-relocation")?;
    Ok(SealedPool { root, runtime })
}

/// Exact inventories written by prepared image assembly and consumed by boot verification.
pub(super) type Fingerprints = BTreeMap<String, Fingerprint>;

/// Initial guest or builder generation selected by a prepared image.
#[derive(Deserialize, Serialize)]
pub(super) struct PreparedDescriptor {
    /// Boot coordinates also read by generation discovery without inspecting fingerprints.
    #[serde(flatten)]
    pub(super) binding: PreparedBinding,
    /// Relative file inventory that protects the generation and its required metadata.
    pub(super) files: Fingerprints,
}

/// Boot coordinates that must match the committed generation.
#[derive(Deserialize, Serialize)]
pub(super) struct PreparedBinding {
    /// Storage namespace, generation and descriptor protocol.
    #[serde(flatten)]
    pub(super) identity: PreparedIdentity,
    /// Pool path expected after the image boots.
    pub(super) pool_root: PathBuf,
    /// Software root selected for this generation.
    pub(super) system: StorePath,
    /// Expected root image source, or an empty path for a builder namespace.
    pub(super) root_source: String,
    /// Kernel bound to the generation.
    pub(super) kernel_name: String,
    /// Exact closure identity expected from the selected generation.
    pub(super) closure_hash: ClosureHash,
}

fn fingerprint(root: &Path, relative: &str) -> Result<Fingerprint> {
    let path = root.join(relative);
    Ok(Fingerprint {
        size: fs::metadata(&path)?.len(),
        sha256: hash(&path)?.try_into()?,
    })
}

// Derive the mandatory inventory from the committed generation, independently
// of the descriptor supplied by the image builder.
fn required_files(
    root: &Path,
    runtime: &Path,
    manifest: &GenerationManifest,
) -> Result<BTreeSet<String>> {
    let path = records::manifest_path(root, &manifest.domain, manifest.generation.get())?;
    let store = &manifest.store;
    let relative = path
        .strip_prefix(root)?
        .to_str()
        .context("invalid manifest path")?
        .to_owned();
    let mut files = BTreeSet::from([
        relative,
        format!("transactions/{}.json", component(&manifest.transaction)?),
    ]);
    if let Some(artifact) = manifest
        .details
        .root
        .as_ref()
        .and_then(|root| root.artifact())
    {
        let digest = &artifact.sha256;
        files.insert(format!("root-artifacts/{digest}/artifact.json"));
    }
    for path in [
        store
            .binding
            .canonical_metadata_image
            .as_deref()
            .context("missing metadata image")?,
        store.binding.canonical_blob_map.as_path(),
        store
            .canonical_object_refs
            .as_deref()
            .context("missing canonical object references")?,
    ] {
        files.insert(
            path.strip_prefix(runtime)?
                .to_str()
                .context("invalid view path")?
                .to_owned(),
        );
    }
    files.insert(
        crate::views::admission_path(&store.binding.canonical_blob_map)
            .strip_prefix(runtime)?
            .to_str()
            .context("invalid admission path")?
            .to_owned(),
    );
    if let Some(builder) = &manifest.details.builder {
        files.insert(
            builder
                .metadata_image
                .strip_prefix(runtime)?
                .to_str()
                .context("invalid builder path")?
                .to_owned(),
        );
        let domain = &manifest.domain;
        let generation = manifest.generation;
        files.insert(format!(
            "domains/{domain}/generations/{generation}/registration"
        ));
        builder.identity.check()?;
        files.insert("builders/shared.json".into());
        if path
            .parent()
            .context("missing builder directory")?
            .join("build-seed.json")
            .is_file()
        {
            files.insert(format!(
                "domains/{domain}/generations/{generation}/build-seed.json"
            ));
        }
        for role in &builder.consumers {
            files.insert(format!(
                "running/{domain}/{generation}/{pin}.json",
                pin = role.pin()
            ));
        }
    }
    let map = root.join(store.binding.canonical_blob_map.strip_prefix(runtime)?);
    pool_path(root, &map)?;
    segments::include_prepared_files(&map, &mut files)?;
    Ok(files)
}
