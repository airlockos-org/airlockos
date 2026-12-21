//! Copy and publish replacements before retiring any old backing. The plan
//! deliberately retains locations without the authority to delete from them.
use super::{
    inventory::Inventory,
    retirement::{SegmentSummary, Snapshot},
};
use crate::{
    fs::*, physical::Locations, records::transaction::PoolTransaction, relocation, segments,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(crate) struct Compaction {
    // Recent generations retained for each domain.
    pub(crate) keep: usize,
    // Upper utilization bound for replacement candidates.
    pub(crate) threshold: u64,
    // Maximum source segments copied during one transaction.
    pub(crate) maximum: usize,
    // Allocator rollover limit for replacements.
    pub(crate) target: u64,
    // Estimates return before creating any transaction.
    pub(crate) dry_run: bool,
}

#[derive(Serialize)]
struct CompactionHeader {
    /// Version of the compaction result protocol.
    schema: &'static str,
    /// Successful planning or application.
    status: &'static str,
    /// Whether the operation only measured eligible work.
    dry_run: bool,
    /// Pool which was inspected.
    pool_root: PathBuf,
    /// Utilization ceiling used when selecting candidates.
    threshold_percent: u64,
    /// Maximum number of candidates considered in this pass.
    max_segments: usize,
    /// Configured size for new segment files.
    segment_target_bytes: u64,
    /// Candidates selected from the original inventory.
    candidate_segments: Vec<SegmentSummary>,
    /// Implemented compaction strategy.
    segment_compaction: &'static str,
}

#[derive(Serialize)]
pub(crate) struct CompactionReport {
    /// Fields shared by estimated and applied compaction reports.
    #[serde(flatten)]
    header: CompactionHeader,
    /// Measurements specific to the planning or execution path.
    #[serde(flatten)]
    details: CompactionDetails,
}

#[derive(Serialize)]
#[serde(untagged)]
enum CompactionDetails {
    /// Measurements from a dry run without any store changes.
    Estimate(CompactionEstimate),
    /// Outcome of copying fragments and retiring eligible backing files.
    Applied(CompactionApplied),
}

#[derive(Serialize)]
struct CompactionEstimate {
    /// Complete inventory at planning time.
    segments: Vec<SegmentSummary>,
    /// Number of observed segments.
    segment_count: usize,
    /// Segments with neither current contents nor physical references.
    directly_reclaimable_segments: Vec<SegmentSummary>,
    /// Number of fragments that would move.
    objects_to_move: usize,
    /// Estimated bytes to copy.
    bytes_to_copy: u64,
    /// Bytes available to reclaim directly.
    bytes_reclaimable_now: u64,
}

#[derive(Serialize)]
struct MovedFragment {
    /// Immutable object whose placement changed.
    entry: String,
    /// Original segment coordinate.
    old_segment_id: String,
    /// Original offset within the segment.
    old_segment_offset: u64,
    /// Replacement segment written by this attempt.
    new_segment_id: String,
    /// Byte offset of the replacement.
    new_segment_offset: u64,
    /// Exact number of verified bytes copied.
    size: u64,
    /// Digest shared by both copies.
    sha256: String,
}

#[derive(Serialize)]
struct CompactionApplied {
    /// No segment qualified for copying or immediate retirement.
    noop: bool,
    /// Durable compaction operation, null for an empty pass.
    transaction: Option<String>,
    /// Successful location publications.
    objects_moved: Vec<MovedFragment>,
    /// Historical field retained as an empty list for this compaction strategy.
    objects_reused: [(); 0],
    /// Observed bytes written to replacement segments.
    bytes_copied: u64,
    /// Observed bytes reclaimed by retirement.
    bytes_reclaimed: u64,
    /// Segments actually deleted.
    segments_retired: Vec<String>,
    /// Segments that remain pinned.
    segments_blocked_from_deletion: Vec<String>,
    /// Canonical views refreshed after moving locations.
    views_refreshed: Vec<PathBuf>,
    /// Ratio of written bytes to dead bytes in the original candidate set.
    write_amplification: f64,
}

impl Compaction {
    pub(super) fn execute(self, root: &Path) -> Result<CompactionReport> {
        let Self {
            keep,
            threshold,
            maximum,
            target,
            dry_run,
        } = self;
        ensure!(
            (1..=100).contains(&threshold) && maximum > 0,
            "invalid compaction bounds"
        );

        let trace = Inventory::observe(root, keep)?.trace()?;
        let (plan_inventory, locations) = Snapshot::observe(root, &trace)?.into_sources();
        let mut candidates: Vec<_> = plan_inventory
            .iter()
            .filter(|segment| {
                segment.sealed
                    && segment.oversized != Some(true)
                    && segment.current_live_bytes > 0
                    && segment.utilization_percent <= threshold as f64
            })
            .collect();
        candidates.sort_by(|a, b| {
            a.utilization_percent
                .total_cmp(&b.utilization_percent)
                .then_with(|| a.id.cmp(&b.id))
        });
        candidates.truncate(maximum);
        let zero: Vec<_> = plan_inventory
            .iter()
            .filter(|segment| {
                segment.sealed
                    && segment.current_live_bytes == 0
                    && segment.physical_reference_count == 0
            })
            .collect();
        let header = CompactionHeader {
            schema: "airlock.closure-store.compaction.v1",
            status: "passed",
            dry_run,
            pool_root: root.to_path_buf(),
            threshold_percent: threshold,
            max_segments: maximum,
            segment_target_bytes: target,
            candidate_segments: candidates.iter().map(|item| (*item).clone()).collect(),
            segment_compaction: "copy-and-switch",
        };
        if dry_run {
            return Ok(CompactionReport {
                details: CompactionDetails::Estimate(CompactionEstimate {
                    segment_count: plan_inventory.len(),
                    directly_reclaimable_segments: zero
                        .iter()
                        .map(|item| (*item).clone())
                        .collect(),
                    objects_to_move: candidates
                        .iter()
                        .map(|segment| segment.current_live_entries.len())
                        .sum(),
                    bytes_to_copy: candidates
                        .iter()
                        .map(|segment| segment.current_live_bytes)
                        .sum(),
                    bytes_reclaimable_now: zero.iter().map(|segment| segment.used_bytes).sum(),
                    segments: plan_inventory,
                }),
                header,
            });
        }

        let noop = candidates.is_empty() && zero.is_empty();
        let dead: u64 = candidates.iter().map(|segment| segment.dead_bytes).sum();
        let published = publish(root, &header.candidate_segments, locations, target, noop)?;

        // Include replacement locations and every pin still holding the original backing.
        let trace = Inventory::observe(root, keep)?.trace()?;
        let (retirement, _) = Snapshot::observe(root, &trace)?.retire()?;
        failpoint("compact-after-retirement")?;
        let Published {
            transaction,
            moved,
            copied,
            refreshed,
        } = published;
        Ok(CompactionReport {
            details: CompactionDetails::Applied(CompactionApplied {
                noop,
                transaction,
                objects_moved: moved,
                objects_reused: [],
                bytes_copied: copied,
                bytes_reclaimed: retirement.bytes_reclaimed,
                segments_retired: retirement.removed_segments,
                segments_blocked_from_deletion: retirement.blocked_segments,
                views_refreshed: refreshed,
                write_amplification: copied as f64 / dead.max(1) as f64,
            }),
            header,
        })
    }
}

struct Published {
    // Committed compaction identity, absent for a no-op.
    transaction: Option<String>,
    // Fragments whose canonical location was changed.
    moved: Vec<MovedFragment>,
    // Bytes copied to replacement segments.
    copied: u64,
    // View maps refreshed after replacement sealing.
    refreshed: Vec<PathBuf>,
}

fn publish(
    root: &Path,
    candidates: &[SegmentSummary],
    locations: Locations,
    target: u64,
    noop: bool,
) -> Result<Published> {
    let tx = transaction("compaction")?;
    let tx_path = root.join("transactions").join(format!("{tx}.json"));
    let mut journal = if noop {
        None
    } else {
        let candidates = candidates
            .iter()
            .map(|segment| segment.id.clone())
            .collect();
        let journal = PoolTransaction::compaction_intent(&tx, candidates);
        write(&tx_path, &journal, 0o644)?;
        Some(journal)
    };
    failpoint("compact-after-tx-create")?;

    let current = root.join("objects/current-segment");
    if !candidates.is_empty() && current.try_exists()? {
        let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
        segments::seal(
            root,
            fs::read_to_string(&current)?.trim(),
            &tx,
            "pre-compaction-open-segment",
        )?;
    }

    let (moved, copied) = relocate(root, &tx, candidates, locations, target)?;
    let refreshed = if moved.is_empty() {
        Vec::new()
    } else {
        relocation::refresh_maps(root)?
    };
    failpoint("compact-after-view-refresh")?;
    if let Some(journal) = &mut journal {
        journal.commit_compaction(moved.len(), copied)?;
        write(&tx_path, journal, 0o644)?;
    }
    failpoint("compact-after-tx-commit")?;

    Ok(Published {
        transaction: (!noop).then_some(tx),
        moved,
        copied,
        refreshed,
    })
}

fn relocate(
    root: &Path,
    tx: &str,
    candidates: &[SegmentSummary],
    live_locations: Locations,
    target: u64,
) -> Result<(Vec<MovedFragment>, u64)> {
    let mut moved = Vec::new();
    let mut new_segments = BTreeSet::new();
    let mut copied = 0;
    for candidate in candidates {
        for name in &candidate.current_live_entries {
            let (original, old) = live_locations.get(name).context("missing live object")?;
            ensure!(
                old.segment_id == candidate.id,
                "compaction segment mismatch"
            );
            let plan = relocation::plan(root, name, original, old, tx)?;
            let mut temporary = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
            let mut source = File::open(&old.segment_blob)?;
            source.seek(SeekFrom::Start(old.segment_offset))?;
            ensure!(
                std::io::copy(&mut source.take(old.size), temporary.as_file_mut())? == old.size,
                "compaction source truncated"
            );
            temporary.flush()?;
            ensure!(
                hash(temporary.path())? == old.sha256,
                "compaction source checksum mismatch"
            );
            failpoint("compact-after-object-copy")?;
            let extent = segments::append(root, temporary.path(), name, tx, target)?;
            let request = relocation::copied(plan, &extent)?;
            failpoint("compact-before-location-publish")?;
            relocation::publish(request)?;
            failpoint("compact-after-location-publish")?;
            copied += extent.size;
            new_segments.insert(extent.segment_id.clone());
            moved.push(MovedFragment {
                entry: name.clone(),
                old_segment_id: old.segment_id.clone(),
                old_segment_offset: old.segment_offset,
                new_segment_id: extent.segment_id,
                new_segment_offset: extent.segment_offset,
                size: extent.size,
                sha256: extent.sha256,
            });
        }
    }

    for id in new_segments {
        let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
        failpoint("compact-before-replacement-seal")?;
        segments::seal(root, &id, tx, "compaction-replacement")?;
    }

    Ok((moved, copied))
}
