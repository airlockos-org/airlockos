//! Content-bound configuration validation shared by the offline validator, dom0 and vault.
//! Qubes policy and explicit administration supply permission.
//!
//! [Checking a candidate](crate::configuration::ValidatedConfiguration::check) binds
//! submitted files to complete validator evidence. Both
//! [resolution](crate::configuration::ValidatedConfiguration::resolved) and
//! [restoration](crate::configuration::ResolvedConfiguration::restore) enforce the
//! same constraints before exposing
//! [private snapshots](crate::configuration::ResolvedConfiguration::inputs).

use crate::Error;
use serde::{Deserialize, Serialize};

mod candidate;

pub use candidate::{
    ApplyInputs, CandidateDocuments, CandidateFiles, ResolutionRecord, ResolutionSchema,
    ResolvedConfiguration, ValidatedConfiguration,
};

mod resolution;

pub use resolution::{SourceLocation, SourceUpdate};

/// Validated candidate archive in wire order. Only the final prepared source is optional.
pub const CANDIDATE_MEMBERS: &[&str] = &[
    "config.bundle",
    "validation.json",
    "manifest.json",
    "topology.json",
    "system.json",
    "prepared-source.tar",
];

/// Required files exported even when the validator omits the prepared source.
pub const REQUIRED_CANDIDATE_MEMBERS: &[&str] = CANDIDATE_MEMBERS.split_last().unwrap().1;

mod digest;

pub use digest::{content_hash, file_hash, record_digest};

mod inputs;

pub use inputs::*;

mod validation;

pub use validation::*;

mod optional_revision {
    use crate::identity::GitRevision;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Retain the existing empty string representation when there is no commit.
    pub(super) fn serialize<S: Serializer>(
        commit: &Option<GitRevision>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(commit.as_ref().map_or("", GitRevision::as_str))
    }

    /// Check populated commit identities and accept the explicit legacy empty string.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        decoder: D,
    ) -> Result<Option<GitRevision>, D::Error> {
        let value = String::deserialize(decoder)?;
        if value.is_empty() {
            Ok(None)
        } else {
            value.try_into().map(Some).map_err(D::Error::custom)
        }
    }
}

mod archive;

pub use archive::*;

mod materialization;

pub use materialization::*;

pub mod system;

pub mod vault;

pub mod setup;

pub mod references;

pub mod topology;

/// Recorded outcome of an attempted operation or one of its phases.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    /// The operation completed successfully.
    Passed,
    /// The operation returned an error.
    Failed,
    /// No operation was requested or attempted.
    Skipped,
    /// An attempt started and has yet to publish its result.
    Unknown,
}

/// Keep correspondence failures distinguishable from transport errors.
fn invalid(expected: &'static str) -> Error {
    Error::InvalidField {
        field: "validated configuration",
        expected,
    }
}

/// Source-defined GUI border style, optionally bound to a reviewed revision.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuiStyleRequest {
    /// Version of the border-style protocol.
    pub schema: String,
    /// Width of the colored border in pixels.
    pub color_width: u8,
    /// Source revision authorizing a runtime change, absent in boot defaults.
    pub revision: Option<crate::identity::GitRevision>,
}

impl GuiStyleRequest {
    /// Check the protocol version and the supported range of border widths.
    pub fn is_supported(&self) -> bool {
        self.schema == "airlock.gui-style.v1" && (1..=16).contains(&self.color_width)
    }
}

/// Receipt binding generated files to a prepared source snapshot.
#[derive(serde::Deserialize, serde::Serialize)]
pub struct PreparedSourceReceipt {
    /// Wire format of the preparation receipt.
    pub schema: String,
    /// Digest of the compiler that emitted the artifacts.
    pub compiler_sha256: Option<String>,
    /// Git revision of the source snapshot.
    pub revision: Option<crate::identity::GitRevision>,
    /// Whether the source includes tracked changes outside the revision.
    pub dirty: Option<bool>,
    /// File checksums before emitting generated artifacts.
    pub source_files: Option<std::collections::BTreeMap<String, String>>,
    /// Digest of the complete artifact file inventory.
    pub artifact_sha256: Option<String>,
    /// File checksums after artifact generation, including executability.
    pub artifact_files: Option<std::collections::BTreeMap<String, String>>,
    /// Directory inventory, omitted by older receipts.
    pub artifact_directories: Option<std::collections::BTreeSet<String>>,
}

impl PreparedSourceReceipt {
    /// Version emitted by the preparation command.
    pub const SCHEMA: &str = "airlock.prepared-source.v1";
}

/// Git metadata captured before discarding the source tree's Git directory.
#[derive(Deserialize, Serialize)]
pub struct CapturedSource {
    /// Commit checked out when the snapshot was made.
    pub revision: crate::identity::GitRevision,
    /// Commit time in seconds since the Unix epoch, absent in older exports.
    pub timestamp: Option<u64>,
    /// Whether tracked files differ from the recorded commit.
    pub dirty: Option<bool>,
}
