//! Physical segment metadata shared by append, recovery, views, and retirement.

use super::{blob, metadata, read};
use airlock_deployment_core::retention::allocation::{Accounting, Inventory, Range, Snapshot};
use airlock_deployment_core::retention::segments::{Candidate, State};
pub(crate) use airlock_machine_core::model::SegmentStatus as Status;
use airlock_nix_core::identity::FileHash;
use anyhow::{Context, Result, ensure};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, value::StrDeserializer},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Serialize)]
pub(crate) enum Schema {
    /// Physical segment backed by a single pool blob.
    #[serde(rename = "airlock.closure-store.segment.v1")]
    V1,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Header {
    /// Supported physical metadata format.
    #[serde(deserialize_with = "wire_string")]
    pub schema: Schema,
    /// Numeric identity that must match the metadata filename.
    pub id: String,
    /// Physical backing file, checked against the selected pool and identity.
    pub blob: PathBuf,
    /// Stage reported by the append and seal writers.
    #[serde(deserialize_with = "wire_string")]
    pub status: Status,
    /// Redundant evidence checked against the recorded status before use.
    pub sealed: bool,
}

pub(super) fn wire_string<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    decoder: D,
) -> Result<T, D::Error> {
    let name = String::deserialize(decoder)?;
    T::deserialize(StrDeserializer::new(&name))
}

impl Header {
    /// Read physical identity and lifecycle without allocating the append inventory.
    pub(crate) fn load(root: &Path, id: &str) -> Result<Self> {
        let record: Self = read(&metadata(root, id)?)?;
        record.check(root, id)?;
        Ok(record)
    }

    fn check(&self, root: &Path, id: &str) -> Result<()> {
        ensure!(self.id == id, "segment record identity mismatch");
        ensure!(
            self.blob == blob(root, id)?,
            "segment record names another pool or blob"
        );
        self.state()?;
        Ok(())
    }

    /// Carry the verified lifecycle and the exact identity into retirement planning.
    pub(crate) fn candidate(&self) -> Result<Candidate> {
        Ok(Candidate {
            id: self.id.clone(),
            state: self.state()?,
        })
    }

    fn state(&self) -> Result<State> {
        State::decode(self.status.as_str(), self.sealed)
            .context("unknown or contradictory segment lifecycle")
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Record {
    /// Physical identity and lifecycle, kept flat in the existing wire format.
    #[serde(flatten)]
    pub header: Header,
    /// Append accounting and informational details.
    #[serde(flatten)]
    pub details: Details,
}

impl Record {
    /// Read append accounting together with its checked physical identity and lifecycle.
    pub(crate) fn load(root: &Path, id: &str) -> Result<Self> {
        let record: Self = read(&metadata(root, id)?)?;
        record.header.check(root, id)?;
        Ok(record)
    }

    /// Validate recorded counts, offsets and capacity independently of the file length.
    pub(super) fn inventory(&self) -> Result<Inventory> {
        let d = &self.details;
        let accounting = Accounting {
            target: d.target_bytes.context("missing segment target")?,
            count: d.object_count.context("missing segment count")?,
            used: d.used_bytes.context("missing segment length")?,
            oversized: d.oversized.context("missing segment capacity class")?,
            received: d.received,
        };
        let members = d.objects.as_ref().context("missing segment inventory")?;
        let rows: Vec<_> = members
            .iter()
            .map(|m| Range {
                offset: m.offset,
                size: m.size,
            })
            .collect();
        Inventory::check(accounting, &rows)
            .with_context(|| format!("invalid accounting for segment {}", self.header.id))
    }

    /// Observe the canonical backing under segment exclusion. A missing file is
    /// distinct from permission errors, redirection or an invalid object type.
    pub(super) fn snapshot(
        &self,
        selected: bool,
        aborted: bool,
        close_requested: bool,
    ) -> Result<Snapshot> {
        let (length, writable) = match fs::symlink_metadata(&self.header.blob) {
            Ok(stat) => {
                ensure!(stat.is_file(), "segment backing is not a regular file");
                ensure!(
                    self.header.sealed || stat.nlink() == 1,
                    "aliased open segment"
                );
                ensure!(stat.mode() & 0o022 == 0, "shared writable segment");
                (Some(stat.len()), stat.mode() & 0o200 != 0)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (None, false),
            Err(error) => return Err(error.into()),
        };
        Ok(Snapshot {
            state: self.header.state()?,
            length,
            writable,
            tail: self.details.unpublished_bytes,
            selected,
            aborted,
            close_requested,
        })
    }
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Details {
    /// Time of creation, for recovery diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    /// Transaction that allocated this segment, used to find abandoned append targets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by_transaction: Option<String>,
    /// Intended capacity before rolling over to a new segment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_bytes: Option<u64>,
    /// Last published backing length, including alignment gaps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    /// Published extent count, checked before updating append accounting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_count: Option<u64>,
    /// Descriptions of recorded extents. Deletion uses the independent live reference index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objects: Option<Vec<Member>>,
    /// Bytes after the last published end, permanently excluded from append and membership.
    #[serde(default)]
    pub unpublished_bytes: u64,
    /// Received groups can contain unused entries skipped during admission.
    #[serde(default)]
    pub received: bool,
    /// Whether one member exceeded the configured target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oversized: Option<bool>,
    /// Last append update, for display.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Published time of sealing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_at: Option<String>,
    /// Transaction that changed this segment to sealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_by_transaction: Option<String>,
    /// Reason the seal was requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_reason: Option<String>,
    /// While open, bytes are published only by appending at the end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub append_only_while_open: Option<bool>,
    /// Sealed segment data is never overwritten.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub immutable_after_seal: Option<bool>,
    /// Additional wire descriptions retained across updates.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Member {
    /// Object entry associated with these physical bytes.
    pub entry: String,
    /// Byte offset in the segment.
    pub offset: u64,
    /// Length of the recorded fragment.
    pub size: u64,
    /// Digest of exactly this range.
    pub sha256: FileHash,
}
