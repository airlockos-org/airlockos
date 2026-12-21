//! Read-only pool diagnostics use the same generation and placement evidence as maintenance.
use super::{
    inventory::Inventory,
    retirement::{SegmentSummary, Snapshot},
};
use crate::{
    fs::*,
    records::{self, running::RunningRef},
};
use airlock_nix_core::{identity::ClosureHash, store_path::StorePath};
use anyhow::Result;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Committed generation listed in a pool status report.
#[derive(Serialize)]
struct GenerationSummary {
    /// Generation reported within its domain.
    generation: u64,
    /// Path to the committed manifest.
    manifest: PathBuf,
    /// Nix system path frozen into the generation.
    system: StorePath,
    /// Content identity of the store view, when recorded.
    closure_hash: Option<ClosureHash>,
    /// Object count recorded in the manifest, when available.
    object_count: Option<u64>,
    /// Filesystem presented by the runtime store.
    filesystem: &'static str,
    /// Backend supplying the immutable filesystem extents.
    view_backend: &'static str,
}

#[derive(Serialize)]
struct DomainSummary {
    /// Currently selected generation, if any.
    current: Option<u64>,
    /// Committed generations and their view metadata for display.
    generations: Vec<GenerationSummary>,
}

/// Observed state of the pool and its published generations.
#[derive(Serialize)]
pub(crate) struct PoolStatus {
    /// Version of the storage status protocol.
    schema: &'static str,
    /// Successful pool inspection.
    status: &'static str,
    /// Root of the inspected pool.
    pool_root: PathBuf,
    /// Count of published object metadata records.
    object_count: usize,
    /// Count of individual object fragments excluding the tar end marker.
    object_blob_count: usize,
    /// Fragment count under the historical segment-count field for objects.
    object_segment_count: usize,
    /// Directory containing physical segments.
    segments_dir: PathBuf,
    /// Total observed physical segments.
    segment_count: usize,
    /// Segments closed to further appends.
    sealed_segment_count: usize,
    /// Segments that can still accept appends.
    open_segment_count: usize,
    /// Bytes used across observed segments.
    segment_bytes_total: u64,
    /// Per-segment usage and protection evidence.
    segments: Vec<SegmentSummary>,
    /// Attached builder accounting and seed evidence.
    builder_cache: crate::build_cache::CacheSummary,
    /// Generation state grouped by domain.
    domains: BTreeMap<String, DomainSummary>,
    /// Persisted references protecting running generations.
    running: Vec<RunningRef>,
    /// Physical view references whose runtime identity could not be confirmed.
    stale_runtime_view_refs: Vec<PathBuf>,
    /// Available maintenance capability.
    segment_compaction: &'static str,
}

pub(super) fn observe(root: &Path) -> Result<PoolStatus> {
    let live = Inventory::observe(root, 2)?;
    let trace = live.trace()?;
    let (inventory, stale) = Snapshot::observe(root, &trace)?.diagnostics();

    let mut domains = BTreeMap::new();
    for ((domain, generation), (path, manifest)) in live.manifests {
        let summary = match domains.entry(domain) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let current = records::current(root, entry.key())?;
                entry.insert(DomainSummary {
                    current,
                    generations: Vec::new(),
                })
            }
        };
        summary.generations.push(GenerationSummary {
            generation,
            manifest: path,
            system: manifest.system,
            closure_hash: manifest.store.closure_hash,
            object_count: manifest.store.object_count,
            filesystem: "erofs",
            view_backend: "erofs-objectmap",
        });
    }

    let objects = children(&root.join("objects/metadata"))?
        .iter()
        .filter(|p| p.extension().is_some_and(|s| s == "json"))
        .count();
    let blobs = children(&root.join("objects/blob-metadata"))?
        .iter()
        .filter(|p| {
            p.extension().is_some_and(|s| s == "json")
                && p.file_stem().is_some_and(|s| s != ".tar-eof")
        })
        .count();
    Ok(PoolStatus {
        schema: "airlock.closure-store.status.v1",
        status: "passed",
        pool_root: root.to_path_buf(),
        object_count: objects,
        object_blob_count: blobs,
        object_segment_count: blobs,
        segments_dir: root.join("objects/segments"),
        segment_count: inventory.len(),
        sealed_segment_count: inventory.iter().filter(|segment| segment.sealed).count(),
        open_segment_count: inventory.iter().filter(|segment| !segment.sealed).count(),
        segment_bytes_total: inventory.iter().map(|segment| segment.used_bytes).sum(),
        segments: inventory,
        builder_cache: crate::build_cache::summary(root)?,
        domains,
        running: records::running_refs(root)?
            .into_iter()
            .map(|(_, reference)| reference)
            .collect(),
        stale_runtime_view_refs: stale,
        segment_compaction: "available",
    })
}
