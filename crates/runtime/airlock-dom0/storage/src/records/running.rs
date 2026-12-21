//! Persisted physical pins for running guests, retained host generations and builder stores.

use super::{Path, PathBuf, Result, ensure, pool_path, read, running_path};
use airlock_deployment_core::retention::tracing::Extent;
use airlock_nix_core::identity::{ClosureHash, GenerationId};
use serde::{Deserialize, Serialize};

/// Running reference format, distinct from transient release requests.
#[derive(Deserialize, Serialize)]
enum Schema {
    /// Pin a generation and the physical ranges in its attached view.
    #[serde(rename = "airlock.closure-store.running-ref.v1")]
    V1,
}

/// Only a running flag represents a persisted reference.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    /// This view still owns a physical pin.
    Running,
}

/// One recorded physical range retained by a running or persistent attachment.
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct SegmentReference {
    /// Pool segment backing the attachment's view.
    pub(crate) segment_id: String,
    /// Start of the retained range.
    pub(crate) offset: u64,
    /// Number of retained bytes.
    pub(crate) length: u64,
    /// Attachment label accompanying the range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
    /// Entry whose data occupies this range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entry: Option<String>,
    /// Position of the recorded range in the logical stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) logical_offset: Option<u64>,
}

impl From<SegmentReference> for Extent {
    fn from(value: SegmentReference) -> Self {
        Self {
            segment: value.segment_id,
            offset: value.offset,
            length: value.length,
        }
    }
}

/// Filename-bound pin kept until the owner releases its software view.
#[derive(Deserialize, Serialize)]
pub(crate) struct RunningRef {
    /// Supported pin layout.
    schema: Schema,
    /// This record still owns its attachment pin.
    status: Status,
    /// Logical pool namespace owning the attachment.
    pub(crate) domain: String,
    /// Generation whose view remains protected.
    pub(crate) generation: GenerationId,
    /// Owner-specific volume or retention label.
    pub(crate) volume: String,
    /// Canonical manifest for the attached generation, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) manifest: Option<PathBuf>,
    /// Closure identity recorded at attachment time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) closure_hash: Option<ClosureHash>,
    /// Exact view map to preserve during relocation, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) blob_map: Option<PathBuf>,
    /// Pins required by the physical protection collector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) physical_references: Option<Vec<SegmentReference>>,
    /// Time the attachment was recorded, where available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) started_at: Option<String>,
}

impl RunningRef {
    /// Decode and compare the exact record path to the pin's owner identity.
    pub(crate) fn read(root: &Path, path: &Path) -> Result<Self> {
        pool_path(root, path)?;
        let value: Self = read(path)?;
        ensure!(
            path == running_path(root, &value.domain, value.generation.get(), &value.volume)?,
            "running reference identity mismatch"
        );
        Ok(value)
    }

    /// Bind a retained generation to the physical ranges captured at attachment.
    pub(crate) fn new(
        domain: &str,
        generation: u64,
        volume: &str,
        manifest: PathBuf,
        closure_hash: ClosureHash,
        references: Vec<SegmentReference>,
    ) -> Result<Self> {
        Ok(Self {
            schema: Schema::V1,
            status: Status::Running,
            domain: domain.into(),
            generation: generation.try_into()?,
            volume: volume.into(),
            manifest: Some(manifest),
            closure_hash: Some(closure_hash),
            blob_map: None,
            physical_references: Some(references),
            started_at: None,
        })
    }
}
