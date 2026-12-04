//! Decode the current and retired physical locations of an object.

use super::{Extent, blob, now};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// Physical coordinates recorded for one version of an object's placement.
#[derive(Clone, Deserialize, Serialize)]
pub(in crate::store) struct RecordedExtent {
    /// Segment identity used to resolve the backing relative to the physical pool.
    pub(in crate::store) segment_id: String,
    /// Installed path retained for wire compatibility with relocated and image records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    segment_blob: Option<PathBuf>,
    /// Offset of this fragment within the segment.
    pub(in crate::store) segment_offset: u64,
    /// Length of this fragment, independently checked at the backing file.
    pub(in crate::store) size: u64,
    /// Digest of the recorded range.
    pub(in crate::store) sha256: String,
}

impl From<&Extent> for RecordedExtent {
    fn from(extent: &Extent) -> Self {
        Self {
            segment_id: extent.segment_id.clone(),
            segment_blob: Some(extent.segment_blob.clone()),
            segment_offset: extent.segment_offset,
            size: extent.size,
            sha256: extent.sha256.clone(),
        }
    }
}

impl RecordedExtent {
    /// Resolve the recorded segment against the currently open physical pool.
    pub(super) fn resolve(&self, root: &Path) -> Result<Extent> {
        Ok(Extent {
            segment_blob: blob(root, &self.segment_id)?,
            segment_id: self.segment_id.clone(),
            segment_offset: self.segment_offset,
            size: self.size,
            sha256: self.sha256.clone(),
        })
    }
}

/// Whether a placement is selected for new readers or retained for existing views.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    /// The sole current location for this object.
    Current,
    /// A previous location that can still be referenced by a retained view.
    Retired,
}

/// One placement and its durable publication history.
#[derive(Clone, Deserialize, Serialize)]
pub(in crate::store) struct Entry {
    /// Whether this placement is currently selected.
    status: Status,
    /// Original recorded coordinates, preserved even after retirement.
    #[serde(flatten)]
    extent: RecordedExtent,
    /// Time when this placement was published, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    /// Transaction that wrote these coordinates, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transaction: Option<String>,
    /// Time when another placement replaced this one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at: Option<String>,
    /// Transaction that replaced this placement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_by_transaction: Option<String>,
    /// Extensions that belong to this placement's immutable history.
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Entry {
    /// Create the current record for coordinates supplied by placement or relocation.
    pub(in crate::store) fn new(extent: &Extent, transaction: &str) -> Self {
        Self {
            status: Status::Current,
            extent: extent.into(),
            created_at: Some(now()),
            transaction: Some(transaction.into()),
            retired_at: None,
            retired_by_transaction: None,
            extra: Map::new(),
        }
    }
}

/// A decoded location record with exactly one current coordinate set.
#[derive(Clone)]
pub(in crate::store) struct History {
    /// Current and retired placements in publication order.
    entries: Vec<Entry>,
    /// Position of the sole current entry.
    current: usize,
}

#[derive(Deserialize)]
struct Wire {
    /// All placements. Every written object has one current entry.
    locations: Vec<Entry>,
}

impl History {
    /// Require one current row in the object's location history.
    pub(in crate::store) fn decode(record: &Value) -> Result<Self> {
        let Wire { locations: entries } = Wire::deserialize(record)?;
        let mut current = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.status == Status::Current);
        let (index, _) = current
            .next()
            .context("object location history has no current entry")?;
        ensure!(
            current.next().is_none(),
            "ambiguous current object location"
        );
        Ok(Self {
            entries,
            current: index,
        })
    }

    /// Resolve the selected coordinates without requiring the backing file to remain present.
    pub(in crate::store) fn current(&self, root: &Path) -> Result<Extent> {
        self.entries[self.current].extent.resolve(root)
    }

    /// Coordinates available to authenticate a retained view, including its older placement.
    pub(in crate::store) fn extents(&self) -> impl Iterator<Item = &RecordedExtent> {
        self.entries.iter().map(|entry| &entry.extent)
    }

    /// Retire the checked source and append the new current placement.
    pub(in crate::store) fn replace(
        mut self,
        replacement: &Extent,
        transaction: &str,
    ) -> Vec<Entry> {
        let prior = &mut self.entries[self.current];
        prior.status = Status::Retired;
        prior.retired_at = Some(now());
        prior.retired_by_transaction = Some(transaction.into());
        self.entries.push(Entry::new(replacement, transaction));
        self.entries
    }
}
