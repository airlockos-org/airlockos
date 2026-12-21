//! Collection resolves every logical request and segment protection before mutation.
use super::{
    inventory::{Collection, IncompleteGeneration, Inventory},
    retirement::{Retirement, Snapshot},
};
use crate::{fs::*, logical_retirement, records};
use airlock_deployment_core::retention::{Protection, ReclaimRequest, logical::Target};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// The only GC generation-forget adapter accepts an exact verified request.
fn reclaim(root: &Path, request: &ReclaimRequest) -> Result<()> {
    records::forget(
        root,
        request.domain(),
        request.generation(),
        "garbage-collected",
    )
}

#[derive(Deserialize, Serialize)]
struct CollectedGeneration {
    /// Pool namespace that owns the generation.
    domain: String,
    /// Exact generation number reported by collection.
    generation: u64,
}

/// Diagnostic results of one guarded pool collection.
#[derive(Deserialize, Serialize)]
pub struct CollectionReport {
    /// Version of the pool collection report.
    schema: String,
    /// Successful collection outcome.
    status: String,
    /// Pool that was inspected and collected.
    pool_root: PathBuf,
    /// Committed generations retained under live protection.
    retained_generations: Vec<CollectedGeneration>,
    /// Running references whose generation was absent.
    stale_running_refs: Vec<PathBuf>,
    /// Runtime mappings that supplied stale diagnostic references.
    stale_runtime_view_refs: Vec<PathBuf>,
    /// Incomplete generation evidence protected for recovery.
    in_progress_generations: Vec<IncompleteGeneration>,
    /// Transaction identities with unfinished admissions.
    active_transaction_ids: BTreeSet<String>,
    /// Generations removed under verified reclaim requests.
    removed_generations: Vec<CollectedGeneration>,
    /// Removed object metadata entries.
    removed_object_metadata: Vec<String>,
    /// Removed fragment metadata entries.
    removed_object_blobs: Vec<String>,
    /// Removed metadata for special extents.
    removed_special_extents: Vec<String>,
    /// Removed canonical view identities.
    removed_views: Vec<String>,
    /// Removed independent root artifacts.
    removed_root_artifacts: Vec<String>,
    /// Physical segment directory.
    segments_dir: PathBuf,
    /// Whether object records are packed into append-only segments.
    segment_store_append_only: bool,
    /// Compaction capability of this store.
    segment_compaction: String,
    /// Physical retirement observations and reclaimed bytes.
    #[serde(flatten)]
    retirement: Retirement,
}

pub(super) fn collect(
    root: &Path,
    keep: usize,
    references: Vec<Protection>,
) -> Result<CollectionReport> {
    let Collection {
        live,
        trace,
        requests,
    } = Inventory::collection(root, keep, references)?;
    let logical_requests = logical_retirement::prepare(root, &trace)?;
    let physical = Snapshot::observe(root, &trace)?;

    let mut removed_generations = Vec::new();
    for request in requests {
        reclaim(root, &request)?;
        removed_generations.push(CollectedGeneration {
            domain: request.domain().into(),
            generation: request.generation(),
        });
        failpoint("gc-after-generation-remove")?;
    }
    let mut removed_metadata = Vec::new();
    let mut removed_blobs = Vec::new();
    let mut removed_special = Vec::new();
    let mut removed_views = Vec::new();
    let mut removed_roots = Vec::new();
    for request in logical_requests {
        // These copies report successful effects only. Execution consumes the original permission.
        let reported = match request.target() {
            Target::ObjectMetadata(name) => Target::ObjectMetadata(name.clone()),
            Target::FragmentMetadata(name) => Target::FragmentMetadata(name.clone()),
            Target::View(path) => Target::View(path.clone()),
            Target::Root(name) => Target::Root(name.clone()),
        };
        logical_retirement::execute(request)?;
        match reported {
            Target::ObjectMetadata(name) | Target::FragmentMetadata(name) if name == ".tar-eof" => {
                removed_special.push(name);
            }
            Target::ObjectMetadata(name) => {
                removed_metadata.push(name);
                failpoint("gc-after-object-metadata-remove")?;
            }
            Target::FragmentMetadata(name) => {
                removed_blobs.push(name);
                failpoint("gc-after-object-metadata-remove")?;
            }
            Target::View(path) => removed_views.push(
                Path::new(&path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .context("invalid view identity")?
                    .to_owned(),
            ),
            Target::Root(name) => removed_roots.push(name),
        }
    }
    let (retirement, stale) = physical.retire()?;
    Ok(CollectionReport {
        schema: "airlock.closure-store.gc.v1".into(),
        status: "passed".into(),
        pool_root: root.to_path_buf(),
        retained_generations: live
            .generations
            .into_iter()
            .map(|(domain, generation)| CollectedGeneration { domain, generation })
            .collect(),
        stale_running_refs: live.stale_running,
        stale_runtime_view_refs: stale,
        in_progress_generations: live.incomplete,
        active_transaction_ids: live.transactions,
        removed_generations,
        removed_object_metadata: removed_metadata,
        removed_object_blobs: removed_blobs,
        removed_special_extents: removed_special,
        removed_views,
        removed_root_artifacts: removed_roots,
        segments_dir: root.join("objects/segments"),
        segment_store_append_only: true,
        segment_compaction: "available".into(),
        retirement,
    })
}
