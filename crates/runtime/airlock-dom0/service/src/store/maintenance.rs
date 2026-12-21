//! Storage reclamation traces logical generations and physical pins before deleting bytes.
//! Relocation publishes verified replacement extents before refreshing unpinned views.

use super::records::{
    manifest::{GenerationManifest, Status as ManifestStatus},
    running::RunningRef,
    transaction::{PoolTransaction, Status as TransactionStatus},
};
use super::{
    fs::*, logical_retirement, physical, records, relocation, runtime, segment_retirement,
    segments, tracing,
};
use airlock_deployment_core::retention::{
    Candidate, Generation, Protection, ReclaimRequest,
    inventory::{self as protection_inventory, PoolSources, ProtectionInventory, StoredGeneration},
    logical::Target,
    physical::PhysicalProtection,
    runtime::Context as ReleaseContext,
    tracing::{Sources, Trace},
};
use airlock_nix_core::{
    identity::{ClosureHash, GenerationId},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

/// Objects and generations protected by selection, retention, running guests or unfinished work.
struct Liveness {
    // Complete decoded sources; one verified constructor accounts for every source.
    sources: Sources,
    // Verified union of retained manifest references and unfinished object admissions.
    trace: Trace,
    // Committed domain/generation pairs which must survive maintenance.
    generations: BTreeSet<(String, u64)>,
    // Unfinished transactions whose newly appended objects remain protected.
    transactions: BTreeSet<String>,
    // Committed manifests indexed by their domain and generation.
    manifests: BTreeMap<(String, u64), (PathBuf, GenerationManifest)>,
    // Incomplete generation records retained for recovery rather than activation.
    incomplete: Vec<IncompleteGeneration>,
    // Running references lacking a committed generation, reported without discarding pins.
    stale_running: Vec<PathBuf>,
}

/// Manifest coordinates held for recovery while admission is unfinished.
#[derive(Deserialize, Serialize)]
struct IncompleteGeneration {
    /// Pool namespace that owns the generation.
    domain: String,
    /// Generation protected by the unfinished transaction.
    generation: GenerationId,
    /// Transaction retaining the generation's objects.
    transaction: String,
    /// Path to the uncommitted manifest.
    manifest: PathBuf,
}

/// Authenticate each manifest's namespace and generation before it enters the inventory.
fn inventory_manifest(root: &Path, path: &Path) -> Result<GenerationManifest> {
    let manifest: GenerationManifest = read(path)?;
    ensure!(
        path == records::manifest_path(root, &manifest.domain, manifest.generation.get())?,
        "generation record path identity mismatch"
    );
    Ok(manifest)
}

/// Preserve the complete original logical trace without intermediate lookup-set projections.
fn index_trace(live: &mut Liveness) -> Result<()> {
    live.trace =
        Trace::from_sources(&live.sources).context("invalid retained resource references")?;
    Ok(())
}

fn liveness(root: &Path, keep: usize) -> Result<(Liveness, ProtectionInventory)> {
    let mut live = Liveness {
        sources: Sources {
            manifests: Vec::new(),
            pending_objects: Vec::new(),
        },
        trace: Trace::new(),
        generations: BTreeSet::new(),
        transactions: BTreeSet::new(),
        manifests: BTreeMap::new(),
        incomplete: Vec::new(),
        stale_running: Vec::new(),
    };
    for path in children(&root.join("transactions"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let transaction = PoolTransaction::read(root, &path)?;
        if transaction.status == TransactionStatus::Preparing {
            live.transactions.insert(transaction.id);
        }
    }

    let mut committed = Vec::new();
    let mut by_domain: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for path in records::manifests(root)? {
        let manifest = inventory_manifest(root, &path)?;
        let domain = manifest.domain.clone();
        let generation = manifest.generation.get();
        if records::checked_commit(root, &manifest)? {
            by_domain
                .entry(domain.clone())
                .or_default()
                .push(generation);
            committed.push(StoredGeneration {
                generation: Generation {
                    domain: domain.clone(),
                    number: generation,
                },
                retained: manifest
                    .retention
                    .as_ref()
                    .context("invalid generation retention pin")?
                    .retain,
            });
            ensure!(
                live.manifests
                    .insert((domain, generation), (path, manifest))
                    .is_none(),
                "duplicate committed generation identity"
            );
        } else {
            let id = manifest.transaction.as_str();
            let tx_path = root
                .join("transactions")
                .join(format!("{}.json", component(id)?));
            if tx_path.try_exists()? {
                let tx = PoolTransaction::read(root, &tx_path)?;
                tx.check_generation(id, &domain, generation)?;
                if tx.status == TransactionStatus::Aborted {
                    continue;
                }
                live.transactions.insert(id.to_owned());
                live.sources
                    .manifests
                    .push(tracing::manifest(root, &manifest)?);
                live.incomplete.push(IncompleteGeneration {
                    domain,
                    generation: manifest.generation,
                    transaction: id.to_owned(),
                    manifest: path,
                });
            }
        }
    }

    let mut recent = Vec::new();
    for (domain, mut generations) in by_domain {
        generations.sort_unstable_by(|a, b| b.cmp(a));
        recent.extend(generations.into_iter().take(keep).map(|number| Generation {
            domain: domain.clone(),
            number,
        }));
    }

    let mut selected = Vec::new();
    for directory in children(&root.join("domains"))? {
        let domain = directory
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid domain namespace")?;
        if let Some(number) = records::current(root, domain)? {
            selected.push(Generation {
                domain: domain.to_owned(),
                number,
            });
        }
    }

    let mut running = Vec::new();
    for (path, value) in records::running_refs(root)? {
        let g = Generation {
            domain: value.domain,
            number: value.generation.get(),
        };
        if !protection_inventory::committed(&committed, &g) {
            live.stale_running.push(path);
        }
        running.push(g);
    }

    let sources = PoolSources {
        committed,
        selected,
        running,
        recent,
    };

    let protected = ProtectionInventory::pool(&sources)
        .context("invalid or missing selected pool generation")?;

    for reference in protected.references() {
        match reference {
            Protection::Exact(g) => {
                live.generations.insert((g.domain.clone(), g.number));
            }
            Protection::System { .. } => {
                anyhow::bail!("unexpected system reference in pool inventory")
            }
        }
    }

    for key in &live.generations {
        let (_, manifest) = live
            .manifests
            .get(key)
            .context("current or running generation missing")?;
        live.sources
            .manifests
            .push(tracing::manifest(root, manifest)?);
    }

    #[derive(Deserialize)]
    struct FragmentTransaction {
        // Admission transaction claiming this fragment. Only a pending one adds a pin.
        transaction: String,
    }

    for path in children(&root.join("objects/blob-metadata"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let document: Box<RawValue> = read(&path)?;
        let fragment: FragmentTransaction = serde_json::from_str(document.get())?;
        if live.transactions.contains(&fragment.transaction) {
            let owner = serde_json::from_str::<segments::FragmentOwner>(document.get())?;
            let name = owner.name()?;
            ensure!(
                path.file_stem().and_then(|s| s.to_str()) == Some(name),
                "pending object path identity mismatch"
            );
            live.sources.pending_objects.push(name.to_owned());
        }
    }
    index_trace(&mut live)?;
    Ok((live, protected))
}

/// One segment's observed backing, current contents, and optional diagnostic references.
#[derive(Clone, Deserialize, Serialize)]
struct SegmentSummary {
    // Numeric segment identity used to select a fresh checked retirement observation.
    id: String,
    // Canonical file containing the appended bytes.
    blob: PathBuf,
    // Record describing the segment's lifecycle and original members.
    metadata: PathBuf,
    // Reported lifecycle, checked against the sealed flag on read.
    status: segments::SegmentStatus,
    // Whether new fragments can still be appended.
    sealed: bool,
    // Explicit reservation for a large object or artifact transfer, if recorded.
    oversized: Option<bool>,
    // Configured rollover size, when recorded by the original allocator.
    target_bytes: Option<u64>,
    // Observed length of the backing file.
    used_bytes: u64,
    // Count reported by the append journal, if present.
    object_count: Option<u64>,
    // Bytes occupied by live objects at their current location.
    current_live_bytes: u64,
    // Names eligible to move from this segment, including the trailer when retained.
    current_live_entries: Vec<String>,
    // Bytes outside currently live entries, which may still be pinned physically.
    dead_bytes: u64,
    // Percentage used to rank compaction candidates.
    utilization_percent: f64,
    // All reported references, including those omitted from the preview.
    physical_reference_count: usize,
    // Whether the diagnostic trace includes at least one physical reference.
    blocked_by_physical_refs: bool,
    // First fifty observations for display.
    references: Vec<physical::PinDiagnostic>,
    // Legacy diagnostic field carrying the same total as physical_reference_count.
    reference_count: usize,
}

fn inventory(
    root: &Path,
    locations: &physical::Locations,
    references: &BTreeMap<String, Vec<physical::PinDiagnostic>>,
) -> Result<Vec<SegmentSummary>> {
    let mut by_segment = BTreeMap::<&str, (u64, Vec<String>)>::new();
    for (name, (_, extent)) in locations {
        let (bytes, entries) = by_segment.entry(&extent.segment_id).or_default();
        *bytes = bytes
            .checked_add(extent.size)
            .context("live segment size overflow")?;
        entries.push(name.clone());
    }
    let mut output = Vec::new();
    for id in segments::ids(root)? {
        let path = segments::blob(root, &id)?;
        let metadata = segments::metadata(root, &id)?;
        let value = segments::SegmentRecord::load(root, &id)?;
        let used = segment_retirement::bytes(root, &id)?;
        let (live, current_live_entries) = by_segment.remove(id.as_str()).unwrap_or_default();
        let refs = references.get(&id).map(Vec::as_slice).unwrap_or_default();
        let utilization_percent = if used == 0 {
            100.0
        } else {
            live as f64 * 100.0 / used as f64
        };
        output.push(SegmentSummary {
            id,
            blob: path,
            metadata,
            status: value.header.status,
            sealed: value.header.sealed,
            oversized: value.details.oversized,
            target_bytes: value.details.target_bytes,
            used_bytes: used,
            object_count: value.details.object_count,
            current_live_bytes: live,
            current_live_entries,
            dead_bytes: used.saturating_sub(live),
            utilization_percent,
            physical_reference_count: refs.len(),
            blocked_by_physical_refs: !refs.is_empty(),
            references: refs[..refs.len().min(50)].to_vec(),
            reference_count: refs.len(),
        });
    }
    ensure!(
        by_segment.is_empty(),
        "live object references an unknown segment"
    );
    Ok(output)
}

/// Outcome of independently authorized physical retirement.
#[derive(Deserialize, Serialize)]
struct Retirement {
    // Backing files actually removed.
    removed_segments: Vec<String>,
    // Segments left in place, including the original diagnostic summaries.
    retained_segments: Vec<SegmentSummary>,
    // Retained segments with both live and dead bytes.
    partially_live_segments: Vec<String>,
    // Segments with physical references but no current live bytes.
    blocked_segments: Vec<String>,
    // Observed bytes reclaimed by completed deletions.
    bytes_reclaimed: u64,
}

fn delete_segments(
    root: &Path,
    inventory: &[SegmentSummary],
    protection: &PhysicalProtection<'_>,
) -> Result<Retirement> {
    ensure!(
        root == Path::new(protection.pool()),
        "physical protection pool mismatch"
    );
    let index = protection
        .index()
        .context("invalid segment protection index")?;
    let current = segment_retirement::current(root)?;
    // Select every request before starting physical deletion. Report
    // flags and reference counts are diagnostics, never permission to unlink.
    let mut selected = Vec::new();
    let mut seen = BTreeSet::new();
    for segment in inventory {
        ensure!(
            seen.insert(segment.id.as_str()),
            "duplicate segment deletion candidate"
        );
        let observed = segment_retirement::observe(root, &segment.id)?;
        selected.push((segment, index.reclaim(observed, &current)));
    }

    let mut removed = Vec::new();
    let mut retained = Vec::new();
    let mut partial = Vec::new();
    let mut blocked = Vec::new();
    let mut reclaimed = 0;
    for (segment, request) in selected {
        if let Some(request) = request {
            let id = request.id().to_owned();
            reclaimed += segment_retirement::execute(request)?;
            removed.push(id);
        } else {
            if segment.current_live_bytes == 0 && segment.physical_reference_count > 0 {
                blocked.push(segment.id.clone());
            }
            if segment.current_live_bytes > 0 && segment.dead_bytes > 0 {
                partial.push(segment.id.clone());
            }
            retained.push(segment.clone());
        }
    }
    Ok(Retirement {
        removed_segments: removed,
        retained_segments: retained,
        partially_live_segments: partial,
        blocked_segments: blocked,
        bytes_reclaimed: reclaimed,
    })
}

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
pub(crate) struct CollectionReport {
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

pub(super) fn gc(
    root: &Path,
    keep: usize,
    references: Vec<Protection>,
) -> Result<CollectionReport> {
    let (mut live, pool_inventory) = liveness(root, keep)?;
    // A missing journal pin is uncertain authority, not an empty protection set.
    for reference in &references {
        if let Protection::Exact(g) = reference {
            ensure!(
                live.manifests.contains_key(&(g.domain.clone(), g.number)),
                "protected generation missing: {domain}:{number}",
                domain = g.domain,
                number = g.number
            );
        }
    }
    let protected = pool_inventory
        .with_references(references)
        .context("invalid collection protections")?;
    let mut requests = Vec::new();
    for ((domain, number), (_, manifest)) in &live.manifests {
        let candidate = Candidate {
            generation: Generation {
                domain: domain.clone(),
                number: *number,
            },
            system: manifest.system.to_string(),
        };
        if let Some(request) = protected.reclaim(candidate) {
            requests.push(request);
        } else if live.generations.insert((domain.clone(), *number)) {
            // An additional machine pin also retains the objects and views.
            live.sources
                .manifests
                .push(tracing::manifest(root, manifest)?);
        }
    }
    // Decode every surviving root before any deletion, including inactive manifests
    // retained for recovery. Invalid roots must not be discovered after object removal.
    index_trace(&mut live)?;
    let retiring: BTreeSet<_> = requests
        .iter()
        .map(|r| (r.domain().to_owned(), r.generation()))
        .collect();
    for path in records::manifests(root)? {
        let manifest = inventory_manifest(root, &path)?;
        let digest = tracing::root_digest(&manifest)?;
        let key = (manifest.domain, manifest.generation.get());
        if !retiring.contains(&key)
            && let Some(digest) = digest
        {
            ensure!(live.trace.include_root(digest), "invalid root reference");
        }
    }
    let logical_requests = logical_retirement::prepare(root, &live.trace)?;
    // Resolve every retained pin before the first deletion, so damaged metadata fails closed.
    let locations = physical::locations(root, &live.trace)?;
    let physical::References {
        by_segment: references,
        stale_runtime: stale,
        protection,
    } = physical::resolve(root, &live.trace, &locations)?;
    let inventory = inventory(root, &locations, &references)?;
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
    let retirement = delete_segments(root, &inventory, &protection)?;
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

/// Refresh immutable view placements through checked per-entry relocation requests.
pub(super) fn refresh_maps(root: &Path) -> Result<Vec<PathBuf>> {
    relocation::refresh_maps(root)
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
pub(super) struct CompactionReport {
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

pub(super) fn compact(
    root: &Path,
    keep: usize,
    threshold: u64,
    maximum: usize,
    target: u64,
    dry_run: bool,
) -> Result<CompactionReport> {
    ensure!(
        (1..=100).contains(&threshold) && maximum > 0,
        "invalid compaction bounds"
    );
    let (live, _inventory) = liveness(root, keep)?;
    let live_locations = physical::locations(root, &live.trace)?;
    let physical::References {
        by_segment: references,
        ..
    } = physical::resolve(root, &live.trace, &live_locations)?;
    let plan_inventory = inventory(root, &live_locations, &references)?;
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
                directly_reclaimable_segments: zero.iter().map(|item| (*item).clone()).collect(),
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

    let tx = transaction("compaction")?;
    let tx_path = root.join("transactions").join(format!("{tx}.json"));
    let noop = candidates.is_empty() && zero.is_empty();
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

    let mut moved = Vec::new();
    let mut new_segments = BTreeSet::new();
    let mut copied = 0;
    for candidate in &candidates {
        for name in &candidate.current_live_entries {
            let (original, old) = live_locations.get(name).context("missing live object")?;
            ensure!(
                old.segment_id == candidate.id,
                "compaction segment mismatch"
            );
            let plan = relocation::plan(root, name, original, old, &tx)?;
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
            let extent = segments::append(root, temporary.path(), name, &tx, target)?;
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
        segments::seal(root, &id, &tx, "compaction-replacement")?;
    }

    let refreshed = if moved.is_empty() {
        Vec::new()
    } else {
        refresh_maps(root)?
    };
    failpoint("compact-after-view-refresh")?;
    if let Some(journal) = &mut journal {
        journal.commit_compaction(moved.len(), copied)?;
        write(&tx_path, journal, 0o644)?;
    }
    failpoint("compact-after-tx-commit")?;
    let (live, _inventory) = liveness(root, keep)?;
    let live_locations = physical::locations(root, &live.trace)?;
    let physical::References {
        by_segment: references,
        protection,
        ..
    } = physical::resolve(root, &live.trace, &live_locations)?;
    let retirement_inventory = inventory(root, &live_locations, &references)?;
    let retirement = delete_segments(root, &retirement_inventory, &protection)?;
    failpoint("compact-after-retirement")?;
    let dead: u64 = candidates.iter().map(|segment| segment.dead_bytes).sum();
    Ok(CompactionReport {
        details: CompactionDetails::Applied(CompactionApplied {
            noop,
            transaction: (!noop).then_some(tx),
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

/// State repaired or discarded by one recovery pass.
#[derive(Serialize)]
pub(super) struct RecoveryReport {
    /// Version of the recovery report.
    schema: &'static str,
    /// Successful completion of the pass.
    status: &'static str,
    /// Pool inspected and repaired.
    pool_root: PathBuf,
    /// Preparing transactions marked aborted.
    aborted_transactions: Vec<PathBuf>,
    /// Prepared manifests finalized from committed transactions.
    finalized_generations: Vec<PathBuf>,
    /// Unprotected generation directories discarded after incomplete admission.
    removed_incomplete_generations: Vec<PathBuf>,
    /// Runtime references released after reconciling attachment state.
    removed_runtime_refs: Vec<PathBuf>,
    /// Open segments sealed after their owning transaction aborted.
    sealed_aborted_segments: Vec<String>,
    /// Objects whose published fragment metadata was reconciled.
    reconciled_objects: Vec<String>,
    /// Canonical view maps refreshed after repair.
    refreshed_blob_maps: Vec<PathBuf>,
}

/// An uncommitted directory may predate its manifest. Once present, the manifest
/// must identify this exact abandoned admission before recovery can remove it.
fn incomplete_generation<'a>(
    root: &Path,
    domain: &'a Path,
    path: &Path,
    protected: &BTreeSet<(String, u64)>,
    aborted_ids: &BTreeSet<String>,
) -> Result<Option<(&'a str, u64)>> {
    let manifest_path = path.join("manifest.json");
    let manifest = if manifest_path.try_exists()? {
        let manifest: GenerationManifest = read(&manifest_path)?;
        if records::checked_commit(root, &manifest)? {
            return Ok(None);
        }
        Some(manifest)
    } else {
        None
    };
    let name = domain
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid generation domain")?;
    let generation = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid generation id")?
        .parse()?;
    ensure!(
        !protected.contains(&(name.to_owned(), generation)),
        "recovery cannot discard a selected or running generation"
    );
    if let Some(manifest) = &manifest {
        ensure!(
            manifest.status == ManifestStatus::Prepared
                && manifest.domain == name
                && manifest.generation.get() == generation
                && aborted_ids.contains(&manifest.transaction),
            "damaged generation is not an unfinished admission"
        );
    }
    Ok(Some((name, generation)))
}

pub(super) fn recover(root: &Path) -> Result<RecoveryReport> {
    let mut protected: BTreeSet<(String, u64)> = records::running_refs(root)?
        .into_iter()
        .map(|(_, value)| (value.domain, value.generation.get()))
        .collect();
    for domain in children(&root.join("domains"))? {
        pool_path(root, &domain)?;
        let name = domain
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid domain directory")?;
        if let Some(generation) = records::current(root, name)? {
            protected.insert((name.to_owned(), generation));
        }
    }

    let mut transactions = Vec::new();
    for path in children(&root.join("transactions"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let tx = PoolTransaction::read(root, &path)?;
        transactions.push((path, tx));
    }

    let mut aborted = Vec::new();
    let mut finalized = Vec::new();
    let mut aborted_ids = BTreeSet::new();
    for (path, mut tx) in transactions {
        if tx.status == TransactionStatus::Committed {
            if let Some(path) = tx.manifest.as_deref() {
                pool_path(root, path)?;
                if path.try_exists()? {
                    let mut manifest: GenerationManifest = read(path)?;
                    tx.check_generation(
                        &manifest.transaction,
                        &manifest.domain,
                        manifest.generation.get(),
                    )?;
                    if manifest.status == ManifestStatus::Prepared {
                        manifest.status = ManifestStatus::Committed;
                        ensure!(
                            records::checked_commit(root, &manifest)?,
                            "recovery transaction is not committed"
                        );
                        manifest.recovered_at = Some(now());
                        write(path, &manifest, 0o644)?;
                        finalized.push(path.to_path_buf());
                    }
                }
            }
        } else {
            aborted_ids.insert(tx.id.clone());
            if tx.status == TransactionStatus::Preparing {
                tx.abort()?;
                write(&path, &tx, 0o644)?;
                aborted.push(path);
            }
        }
    }
    for path in children(&root.join("tmp"))? {
        remove(&path)?;
    }

    let mut removed_runtime = Vec::new();
    for path in children(&root.join("runtime"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let reference = runtime::load(root, &path)?;
        if let Some(request) = runtime::observe(&reference.name).release(
            root.to_str().context("non-UTF-8 pool path")?.to_owned(),
            reference.phase,
            ReleaseContext::Reconciliation,
        ) {
            runtime::release(request)?;
            removed_runtime.push(path);
        }
    }

    let mut sealed = Vec::new();
    for id in segments::ids(root)? {
        let value = segments::SegmentRecord::load(root, &id)?;
        if !value.header.sealed
            && let Some(transaction) = value.details.created_by_transaction
            && aborted_ids.contains(&transaction)
        {
            let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
            segments::seal(
                root,
                &id,
                &transaction,
                "recovery-after-aborted-transaction",
            )?;
            sealed.push(id);
        }
    }

    let mut removed = Vec::new();
    for domain in children(&root.join("domains"))? {
        pool_path(root, &domain.join("generations"))?;
        for path in children(&domain)? {
            if path
                .file_name()
                .is_some_and(|s| s.to_string_lossy().starts_with(".current.tmp-"))
            {
                remove(&path)?;
            }
        }
        for path in children(&domain.join("generations"))? {
            pool_path(root, &path)?;
            if let Some((name, generation)) =
                incomplete_generation(root, &domain, &path, &protected, &aborted_ids)?
            {
                records::forget(root, name, generation, "incomplete-admission")?;
                removed.push(path);
            }
        }
    }
    let mut reconciled = Vec::new();
    for path in children(&root.join("objects/blob-metadata"))? {
        if path.extension().is_none_or(|s| s != "json")
            || path.file_stem().is_some_and(|s| s == ".tar-eof")
        {
            continue;
        }
        let owner: segments::FragmentOwner = read(&path)?;
        let name = owner.name()?;
        ensure!(
            path == segments::object_metadata(root, name)?,
            "recovery object filename identity mismatch"
        );
        if relocation::reconcile(root, name)? {
            reconciled.push(name.to_owned());
        }
    }

    let refreshed = refresh_maps(root)?;
    Ok(RecoveryReport {
        schema: "airlock.closure-store.recovery.v1",
        status: "passed",
        pool_root: root.to_path_buf(),
        aborted_transactions: aborted,
        finalized_generations: finalized,
        removed_incomplete_generations: removed,
        removed_runtime_refs: removed_runtime,
        sealed_aborted_segments: sealed,
        reconciled_objects: reconciled,
        refreshed_blob_maps: refreshed,
    })
}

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
pub(super) struct PoolStatus {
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
    builder_cache: super::build_cache::CacheSummary,
    /// Generation state grouped by domain.
    domains: BTreeMap<String, DomainSummary>,
    /// Persisted references protecting running generations.
    running: Vec<RunningRef>,
    /// Physical view references whose runtime identity could not be confirmed.
    stale_runtime_view_refs: Vec<PathBuf>,
    /// Available maintenance capability.
    segment_compaction: &'static str,
}

pub(super) fn status(root: &Path) -> Result<PoolStatus> {
    let (live, _inventory) = liveness(root, 2)?;
    let locations = physical::locations(root, &live.trace)?;
    let physical::References {
        by_segment: references,
        stale_runtime: stale,
        ..
    } = physical::resolve(root, &live.trace, &locations)?;
    let inventory = inventory(root, &locations, &references)?;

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
        builder_cache: super::build_cache::summary(root)?,
        domains,
        running: records::running_refs(root)?
            .into_iter()
            .map(|(_, reference)| reference)
            .collect(),
        stale_runtime_view_refs: stale,
        segment_compaction: "available",
    })
}
