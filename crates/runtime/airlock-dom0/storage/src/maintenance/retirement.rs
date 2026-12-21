//! Resolve placement and physical pin evidence together. Only this module can
//! combine an inventory with its protection authority for segment retirement.
use crate::{physical, segment_retirement, segments};
use airlock_deployment_core::retention::{physical::PhysicalProtection, tracing::Trace};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub(super) struct Snapshot<'a> {
    // Pool used to resolve all observed references.
    root: &'a Path,
    // Authoritative protections borrow the original logical trace.
    protection: PhysicalProtection<'a>,
    // Placement information needed to copy retained fragments.
    locations: physical::Locations,
    // Display and selection data cannot by themselves authorize deletion.
    segments: Vec<SegmentSummary>,
    // Runtime references whose named devices have disappeared.
    stale: Vec<PathBuf>,
}

impl<'a> Snapshot<'a> {
    pub(super) fn observe(root: &'a Path, trace: &'a Trace) -> Result<Self> {
        let locations = physical::locations(root, trace)?;
        let physical::References {
            by_segment,
            protection,
            stale_runtime: stale,
        } = physical::resolve(root, trace, &locations)?;
        let segments = inventory(root, &locations, &by_segment)?;
        Ok(Self {
            root,
            protection,
            locations,
            segments,
            stale,
        })
    }

    /// Planning keeps copy sources but drops pre-publication deletion permissions.
    pub(super) fn into_sources(self) -> (Vec<SegmentSummary>, physical::Locations) {
        (self.segments, self.locations)
    }

    pub(super) fn diagnostics(self) -> (Vec<SegmentSummary>, Vec<PathBuf>) {
        (self.segments, self.stale)
    }

    pub(super) fn retire(self) -> Result<(Retirement, Vec<PathBuf>)> {
        let retirement = delete_segments(self.root, &self.segments, &self.protection)?;
        Ok((retirement, self.stale))
    }
}

/// One segment's observed backing, current contents, and optional diagnostic references.
#[derive(Clone, Deserialize, Serialize)]
pub(super) struct SegmentSummary {
    // Numeric segment identity used to select a fresh checked retirement observation.
    pub(super) id: String,
    // Canonical file containing the appended bytes.
    blob: PathBuf,
    // Record describing the segment's lifecycle and original members.
    metadata: PathBuf,
    // Reported lifecycle, checked against the sealed flag on read.
    status: segments::SegmentStatus,
    // Whether new fragments can still be appended.
    pub(super) sealed: bool,
    // Explicit reservation for a large object or artifact transfer, if recorded.
    pub(super) oversized: Option<bool>,
    // Configured rollover size, when recorded by the original allocator.
    target_bytes: Option<u64>,
    // Observed length of the backing file.
    pub(super) used_bytes: u64,
    // Count reported by the append journal, if present.
    object_count: Option<u64>,
    // Bytes occupied by live objects at their current location.
    pub(super) current_live_bytes: u64,
    // Names eligible to move from this segment, including the trailer when retained.
    pub(super) current_live_entries: Vec<String>,
    // Bytes outside currently live entries, which may still be pinned physically.
    pub(super) dead_bytes: u64,
    // Percentage used to rank compaction candidates.
    pub(super) utilization_percent: f64,
    // All reported references, including those omitted from the preview.
    pub(super) physical_reference_count: usize,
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
    let selected = segments::selected(root)?;
    for id in segments::ids(root)? {
        let path = segments::blob(root, &id)?;
        let metadata = segments::metadata(root, &id)?;
        let value = segments::SegmentRecord::load(root, &id)?;
        let used = segments::accounted_length(&value, selected.as_ref() == Some(&id))?;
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
pub(super) struct Retirement {
    // Backing files actually removed.
    pub(super) removed_segments: Vec<String>,
    // Segments left in place, including the original diagnostic summaries.
    retained_segments: Vec<SegmentSummary>,
    // Retained segments with both live and dead bytes.
    partially_live_segments: Vec<String>,
    // Segments with physical references but no current live bytes.
    pub(super) blocked_segments: Vec<String>,
    // Observed bytes reclaimed by completed deletions.
    pub(super) bytes_reclaimed: u64,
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
    let current = segments::selected(root)?;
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
