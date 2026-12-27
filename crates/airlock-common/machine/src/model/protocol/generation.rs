//! Generation evidence for machine storage.
use super::*;

/// Version marker accepted for closure-store generation inspection replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenerationSchema {
    #[serde(rename = "airlock.closure-store.generation-info.v1")]
    /// Version one of this enclosing wire record.
    V1,
}

/// Guest-facing closure storage view reported by generation inspection.
#[derive(Debug, Serialize, Deserialize)]
pub struct GenerationStore {
    /// Required shared-closure protocol marker, validated during decoding.
    #[serde(rename = "mode")]
    pub _mode: StoreMode,
    /// Content identity shared by the inspected generation's immutable volumes.
    pub closure_hash: ClosureHash,
    /// Unique user profile in the same committed inventory, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_profile: Option<StorePath>,
    /// Guest mount location exposing the shared Nix closure.
    pub mountpoint: String,
    /// Block-device identifier providing the guest closure view.
    pub device: String,
    /// Block-device identifier providing shared closure data blobs.
    pub blob_device: String,
    /// Storage implementation used to expose the closure to the guest.
    pub view_backend: String,
}

/// Storage-integrity outcome attached to an inspected guest generation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerificationReport<Status = CheckStatus> {
    /// Whether the storage helper reports verification succeeded.
    pub status: Status,
    /// Common verification evidence shared by both local and transferred admissions.
    #[serde(flatten)]
    pub evidence: VerificationEvidence,
    /// Additional verification diagnostics retained only for wire publication.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

/// Measurements and command observations recorded during storage verification.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VerificationEvidence {
    /// Verification method that was selected.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<Option<String>>,
    /// Explanation when no verification command was needed.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<Option<String>>,
    /// Exact command that verified objects, from executable through arguments.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub command: Option<Option<Vec<String>>>,
    /// Output captured from successful verification.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stdout: Option<Option<String>>,
    /// Reported diagnostic output from the verification command.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub stderr: Option<Option<String>>,
    /// Number of objects verified for this admission.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub verified_objects: Option<Option<usize>>,
    /// Number of objects reused without another verification command.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reused_objects: Option<Option<usize>>,
}

/// Storage retention protection attached to an inspected guest generation.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct RetentionReport {
    /// Whether this guest generation must be kept during retention planning.
    #[serde(default)]
    pub retain: bool,
    /// Time of a manual retention change, when recorded.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub updated_at: Option<Option<String>>,
    /// Time at which this generation was retired, if known.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retired_at: Option<Option<String>>,
    /// Retention diagnostics preserved without treating unknown keys as protection.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

/// Existing storage generation and its artifacts, selection and verification metadata.
#[derive(Debug, Serialize, Deserialize)]
pub struct GenerationInfo {
    /// Required generation-info version, validated during decoding.
    #[serde(rename = "schema")]
    pub _schema: GenerationSchema,
    /// Whether the storage helper successfully inspected this generation.
    pub status: CheckStatus,
    /// Runtime storage namespace, named after the consuming VM with a `-runtime-store` suffix.
    pub domain: StoreNamespace,
    /// Nonzero storage generation number identifying the admitted guest system.
    pub generation: GenerationId,
    /// Committed manifest whose path is compared when binding admission receipts.
    pub manifest: std::path::PathBuf,
    /// NixOS system closure selected for the guest to boot.
    pub system: StorePath,
    /// Immutable guest root image inside the Nix store.
    pub root_source: StoreFile,
    /// Qubes kernel directory name used when starting the guest.
    pub kernel_name: String,
    /// Closure descriptor artifact against which the declared backend is checked.
    pub closure_source: StoreArtifact,
    /// Guest-facing storage view reported for the admitted generation.
    pub store: GenerationStore,
    /// Storage-integrity result returned by the generation helper.
    pub verification: VerificationReport,
    /// Active generation observed by the same command, including explicit absence.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_generation: Option<Option<u64>>,
    /// Whether this generation is currently selected; omission cannot mean inactive.
    pub selected: bool,
    /// Optional protection from automatic generation removal.
    #[serde(default)]
    pub retention: Option<RetentionReport>,
    /// Root, approval and source evidence shared with the publisher's inspection response.
    #[serde(flatten)]
    pub evidence: GenerationEvidence,
    /// Additional inspection diagnostics retained without extending the typed decision fields.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

/// Optional storage claims present in both guest and administrative inspection replies.
#[derive(Debug, Deserialize, Serialize)]
pub struct GenerationEvidence {
    /// Retained immutable root artifact, absent when there is no separate root disk.
    #[serde(default)]
    pub root_artifact: Option<RootDescriptor>,
    /// Admission supplied by a local publisher or an authenticated Qubes sender.
    #[serde(default)]
    pub approval: Option<GenerationApproval>,
    /// Build identity. The compatibility reply used an empty object when no build was recorded.
    #[serde(default, with = "inspection_provenance")]
    pub provenance: Option<GenerationProvenance>,
}

/// Admission context shared by manifest writers and inspection readers.
#[derive(Debug, Deserialize, Serialize)]
pub struct GenerationApproval {
    /// Local approval label or authenticated submitting VM.
    pub approved_by: String,
    /// Original source identity, which may be a local path for administrative admission.
    pub source: String,
    /// Protocol used for a transfer. Local admission has no transport marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<AdmissionTransport>,
    /// Additional provenance retained for inspection.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

impl GenerationApproval {
    /// Classify local factory evidence. Callers must independently match the
    /// exact generation to the trusted boot handoff before using it.
    pub fn prepared_image(&self, source: &str) -> bool {
        self.approved_by == "image-build"
            && self.transport.is_none()
            && self.diagnostics.is_empty()
            && self.source == source
    }

    /// Require a recognized qrexec sender and a valid Nix source before using transfer claims.
    pub fn transferred(&self) -> Result<(AdmissionSender, StoreArtifact)> {
        ensure!(
            matches!(self.transport, Some(AdmissionTransport::Qrexec)),
            "generation approval came from local admission"
        );
        let sender = match self.approved_by.as_str() {
            "usr-assistant" => AdmissionSender::Assistant,
            "sys-ctrl" => AdmissionSender::Controller,
            _ => bail!("unrecognized generation approval sender"),
        };
        Ok((sender, self.source.parse()?))
    }
}

/// Build source identities required when validating newly staged guest output.
#[derive(Debug, Deserialize, Serialize)]
pub struct GenerationProvenance {
    /// Git commit from which this guest system was built.
    pub source_revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: LockHash,
    /// Artifact transport format reported with the admitted source.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_schema: Option<Option<airlock_nix_core::admission::ArtifactSchema>>,
    /// Transport details retained alongside the source coordinates.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

mod inspection_provenance {
    use super::GenerationProvenance;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeMap};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Wire {
        /// Complete source coordinates with optional transport details.
        Recorded(GenerationProvenance),
        /// Compatibility placeholder for locally admitted generations.
        Absent(Empty),
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        decoder: D,
    ) -> Result<Option<GenerationProvenance>, D::Error> {
        Ok(match Option::<Wire>::deserialize(decoder)? {
            Some(Wire::Recorded(provenance)) => Some(provenance),
            Some(Wire::Absent(_)) | None => None,
        })
    }

    pub(super) fn serialize<S: Serializer>(
        provenance: &Option<GenerationProvenance>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match provenance {
            Some(provenance) => provenance.serialize(serializer),
            None => serializer.serialize_map(Some(0))?.end(),
        }
    }
}
