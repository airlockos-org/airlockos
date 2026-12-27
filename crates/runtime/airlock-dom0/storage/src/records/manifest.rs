//! Generation identity and retention fields shared by admission and pool recovery.

use super::Result;
pub(crate) use airlock_machine_core::model::StoreView;

use airlock_deployment_core::retention::{Candidate, Generation, Pin};
use airlock_machine_core::model::{GenerationApproval, GenerationProvenance, VerificationReport};
use airlock_nix_core::{
    admission::AdmissionTransport,
    artifact::RootDescriptor,
    build_cache::{BuilderDescriptor, BuilderSeed},
    configuration::CheckOutcome,
    identity::GenerationId,
    store_path::StorePath,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};

/// Supported persisted generation format.
#[derive(Deserialize, Serialize)]
enum Schema {
    /// Closure, root and attached store view of one generation.
    #[serde(rename = "airlock.closure-store.generation.v1")]
    V1,
}

/// A manifest is usable only after both it and its transaction have committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    /// Artifacts were prepared but the generation is not yet usable.
    Prepared,
    /// The manifest claims commit, to be checked against its original transaction.
    Committed,
}

/// Retention state persisted on the generation.
#[derive(Deserialize, Serialize)]
pub(crate) struct Retention {
    /// Keep this generation even when it is no longer current.
    pub(crate) retain: bool,
    /// Time of a manual retention change. Missing denotes an automatic admission pin.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) updated_at: Option<String>,
    /// Time at which the generation was retired from use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) retired_at: Option<String>,
}

impl Retention {
    /// Start with the admission's requested automatic retention.
    pub(crate) fn new(retain: bool) -> Self {
        Self {
            retain,
            updated_at: None,
            retired_at: None,
        }
    }
}

/// Immutable root source and the corresponding sparse artifact.
#[derive(Deserialize, Serialize)]
pub(crate) struct GenerationRoot {
    /// Configured root source. Host and build views can use an empty string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source: Option<String>,
    /// Missing on incomplete metadata. Explicit null declares a store-only generation.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) artifact: Option<Option<RootDescriptor>>,
}

impl GenerationRoot {
    /// Borrow the retained disk descriptor, where this selection records one.
    pub(crate) fn artifact(&self) -> Option<&RootDescriptor> {
        self.artifact.as_ref()?.as_ref()
    }
}

/// Kernel choice made during admission.
#[derive(Deserialize, Serialize)]
pub(crate) struct GenerationKernel {
    /// Kernel name in the Qubes kernel directory.
    pub(crate) name: String,
}

/// Boot and approval fields associated with a generation and its storage view.
#[derive(Deserialize, Serialize)]
pub(crate) struct GenerationDetails {
    /// Digest of registration installed before this generation's commit decision.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) registration_sha256: Option<airlock_nix_core::identity::FileHash>,
    /// Newly received application binaries, eligible for verification only after selection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) binaries: Vec<crate::worker::binaries::Binary>,
    /// Separate root image selection, absent for manifests with no root record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) root: Option<GenerationRoot>,
    /// Kernel selection, absent on older manifests without a kernel record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kernel: Option<GenerationKernel>,
    /// Original admission context, absent on manifests without an approval record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) approval: Option<GenerationApproval>,
    /// Source coordinates supplied by an authenticated transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) provenance: Option<GenerationProvenance>,
    /// Object verification result, including deliberately disabled local verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) verification: Option<VerificationReport<CheckOutcome>>,
    /// Persisted builder base if a publisher augmented this generation for compilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) builder: Option<BuilderDescriptor>,
    /// Original image seed used to initialize the builder's software view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) build_seed: Option<BuilderSeed>,
    /// Last selected generation before this admission. Older records can omit this field.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) previous_generation: Option<Option<GenerationId>>,
    /// Time at which admission recorded the generation metadata.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) created_at: Option<Option<String>>,
}

impl GenerationDetails {
    /// Borrow the recorded root source without substituting an empty source for a missing record.
    pub(crate) fn root_source(&self) -> Option<&str> {
        self.root.as_ref()?.source.as_deref()
    }

    /// Borrow the recorded kernel name without choosing a fallback.
    pub(crate) fn kernel_name(&self) -> Option<&str> {
        self.kernel.as_ref().map(|kernel| kernel.name.as_str())
    }
}

/// Protected scope of one generation admission.
#[derive(Deserialize, Serialize)]
pub(crate) struct GenerationManifest {
    /// Supported wire version.
    schema: Schema,
    /// Whether the generation writer completed publication.
    pub(crate) status: Status,
    /// Logical pool namespace whose generation number was reserved.
    pub(crate) domain: String,
    /// Positive generation in that namespace.
    pub(crate) generation: GenerationId,
    /// Durable transaction that owns this generation.
    pub(crate) transaction: String,
    /// Exact software root of the generation.
    pub(crate) system: StorePath,
    /// View authorized by the committed generation.
    pub(crate) store: StoreView,
    /// Explicit pin, required by retention and collection operations.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) retention: Option<Retention>,
    /// Recovery completion time for a manifest finalized after an interrupted publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recovered_at: Option<String>,
    /// Additional boot and storage fields retained with the generation.
    #[serde(flatten)]
    pub(crate) details: GenerationDetails,
}

/// A present field must contain a value of the indicated type.
pub(crate) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl GenerationManifest {
    /// Check the common retained-transfer evidence before matching a particular
    /// offer or machine release. Local image admission does not satisfy this.
    pub(crate) fn retained_transfer(&self, approved_by: &str) -> bool {
        let details = &self.details;
        details.approval.as_ref().is_some_and(|approval| {
            approval.approved_by == approved_by
                && Some(&approval.source) == self.store.source.as_ref()
                && matches!(approval.transport, Some(AdmissionTransport::Qrexec))
                && approval.diagnostics.is_empty()
        }) && details
            .verification
            .as_ref()
            .is_some_and(|result| result.status == CheckOutcome::Passed)
            && self
                .retention
                .as_ref()
                .is_some_and(|retention| retention.retain)
    }

    /// Project the same observed generation and pin into advisory and locked retention decisions.
    pub(crate) fn retention_candidate(&self) -> Result<(Candidate, Pin)> {
        let retention = self.retention.as_ref().context("invalid retention pin")?;
        let candidate = Candidate {
            generation: Generation {
                domain: self.domain.clone(),
                number: self.generation.get(),
            },
            system: self.system.to_string(),
        };
        Ok((
            candidate,
            Pin::classify(retention.retain, retention.updated_at.is_some()),
        ))
    }

    /// Bind typed identity fields before publishing the prepared manifest.
    pub(crate) fn prepared(
        domain: &str,
        generation: u64,
        transaction: &str,
        system: StorePath,
        store: StoreView,
        retention: Retention,
        details: GenerationDetails,
    ) -> Result<Self> {
        super::component(domain)?;
        super::component(transaction)?;
        Ok(Self {
            schema: Schema::V1,
            status: Status::Prepared,
            domain: domain.into(),
            generation: generation.try_into()?,
            transaction: transaction.into(),
            system,
            store,
            retention: Some(retention),
            recovered_at: None,
            details,
        })
    }
}
