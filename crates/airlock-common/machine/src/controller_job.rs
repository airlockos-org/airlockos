//! Controller wire records shared by the worker and clients that display its results.

use crate::model::{Phase, ReviewProgress, ReviewStatus, TransferredMachineAdmission};
use airlock_nix_core::{
    admission::{AdmissionReceipt, ArtifactTimings},
    build_cache::{PreparedBuild, PublicationSchema, PublishedBuild, TransferredBuildPreparation},
    identity::{GuestName, LockHash, SourceIdentity},
    job::{ApprovedStatus, JobOutcome, JobSnapshot},
    root_artifact::RootDescriptor,
    runtime::protocol::deployment::{
        MachineDeploymentSchema, PlanReport, PlannedDeployment, StartedDeployment,
    },
    state::LockObservation,
    store_path::StorePath,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Durable controller state and the latest observations, as delivered to a status client.
#[derive(Deserialize, Serialize)]
pub struct JobStatusReply {
    /// Volatile observations kept separate from the persisted command state.
    #[serde(flatten)]
    pub observation: JobObservation,
    /// Snapshot projected into its current operator-visible status.
    #[serde(flatten)]
    pub job: JobSnapshot<Outcome>,
}

/// Live measurements attached by the controller's read-only status endpoint.
#[derive(Default, Deserialize, Serialize)]
pub struct JobObservation {
    /// Latest progress published by the controller worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<ReviewProgress>,
    /// Diagnostic from reading local progress.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_error: Option<String>,
    /// Current local controller operation lock observation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_lock: Option<LockObservation>,
    /// Remote lock observation retained verbatim, including explicit null when idle.
    #[serde(
        default,
        deserialize_with = "present_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub lock: Option<serde_json::Value>,
    /// Most recent deployment, build or preparation progress.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_progress: Option<ReviewProgress>,
    /// Phase observed on the coordinator when reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_phase: Option<Phase>,
    /// Complete remote observation retained for clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_observation: Option<ReviewStatus>,
    /// Failure to observe the coordinator or worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_error: Option<String>,
}

fn present_value<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(decoder).map(Some)
}

/// Payload accepted for the requested action after validating the reply and its scope.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    /// A locally built release and publication evidence.
    Built(BuiltRelease),
    /// Activation handed off to a detached worker.
    Started(StartedDeployment<ControllerReport>),
    /// Checked deployment effects without activation.
    Planned(PlannedDeployment<ControllerReport>),
}

/// A locally built release with its source identity and build-cache publication result.
#[derive(Deserialize, Serialize)]
pub struct BuiltRelease {
    /// Machine release wire version used by this worker.
    pub schema: MachineDeploymentSchema,
    /// Store object whose manifest the builder checked.
    pub release: StorePath,
    /// Exact commit and dependency lock of the approved request.
    #[serde(flatten)]
    pub source: SourceIdentity,
    /// Diagnostic receipt from cache publication.
    pub build_publication: PublicationRecord,
}

impl JobOutcome for Outcome {
    fn completed_status(&self) -> ApprovedStatus {
        match self {
            Self::Built(_) => ApprovedStatus::Built,
            Self::Planned(_) => ApprovedStatus::Planned,
            Self::Started(_) => ApprovedStatus::DeploymentStarted,
        }
    }
}

/// Transport measurements and controller observations sent back to the caller.
#[derive(Deserialize, Serialize)]
pub struct ControllerReport {
    /// Effects-independent evidence produced by dom0, plus the combined counters.
    #[serde(flatten)]
    pub transport: PlanReport,
    /// Evidence that the guest build cache was published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_publication: Option<PublicationRecord>,
    /// Original producer evidence for candidate preparation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_preparation: Option<TransferredMachineAdmission>,
    /// Elapsed time since candidate preparation began.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_seconds: Option<f64>,
    /// Transfer observations for each guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_transfer: Option<BTreeMap<GuestName, GuestTransfer>>,
    /// Root sizes grouped by content identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_inventory: Option<BTreeMap<String, RootSizes>>,
}

#[derive(Deserialize, Serialize)]
/// Artifact traffic and reuse observed while admitting one guest.
pub struct GuestTransfer {
    /// Whether an existing guest generation was reused.
    pub generation_reused: Option<bool>,
    /// Number of objects in the closure.
    pub objects_total: Option<usize>,
    /// Number of objects reused from the receiver.
    pub objects_reused: Option<usize>,
    /// Number of objects sent by the controller.
    pub objects_transferred: Option<usize>,
    /// Number of payload bytes sent for objects.
    pub payload_bytes_transferred: Option<u64>,
    /// Identity of the admitted root image when present.
    pub root_artifact: Option<RootDescriptor>,
    /// Whether the receiver already had the root image.
    pub root_reused: Option<bool>,
    /// Number of payload bytes sent for the root image.
    pub root_payload_bytes_transferred: Option<u64>,
    /// Logical size of the root image when supplied.
    pub root_logical_bytes: Option<u64>,
    /// Allocated bytes recorded for the root image.
    pub root_allocated_bytes: Option<u64>,
    /// Receiver-specific timing diagnostics.
    pub timings: Option<ArtifactTimings>,
}

impl From<&AdmissionReceipt> for GuestTransfer {
    fn from(receipt: &AdmissionReceipt) -> Self {
        let traffic = &receipt.traffic;
        Self {
            generation_reused: receipt.generation_reused,
            objects_total: traffic.objects_total,
            objects_reused: traffic.objects_reused,
            objects_transferred: traffic.objects_transferred,
            payload_bytes_transferred: traffic.payload_bytes_transferred,
            root_artifact: receipt.root_artifact.clone(),
            root_reused: traffic.root_reused,
            root_payload_bytes_transferred: traffic.root_payload_bytes_transferred,
            root_logical_bytes: traffic.root_logical_bytes.flatten(),
            root_allocated_bytes: traffic.root_allocated_bytes,
            timings: receipt.timings.clone().flatten(),
        }
    }
}

#[derive(Deserialize, Serialize)]
/// Retained root-image sizes reported with a machine plan.
pub struct RootSizes {
    /// Logical size of the root before sparse encoding.
    pub logical_bytes: Option<u64>,
    /// Bytes allocated for the retained root.
    pub allocated_bytes: Option<u64>,
}

/// Controller record written before transfer, after an uncertain reply, and on completion.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum PublicationRecord {
    /// Both builder views were published and checked for this build.
    Completed(Box<PublicationReport>),
    /// A transfer is pending or its final outcome is uncertain.
    Incomplete(IncompletePublication),
}

/// A completed build whose publication outcome is pending or uncertain.
#[derive(Deserialize, Serialize)]
pub struct IncompletePublication {
    /// Wire version of the protected publication.
    pub schema: PublicationSchema,
    /// Fingerprint of the build input request submitted to dom0.
    pub request_hash: LockHash,
    /// The local compilation finished before publication started.
    pub build: CompletedLocalBuild,
    /// Diagnostic stages observed by the controller.
    #[serde(flatten)]
    pub progress: PublicationProgress,
}

/// Status of the local build before publication begins.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletedLocalBuild {
    /// Compilation succeeded locally.
    Complete,
}

/// Transfer stages observed by the controller.
#[derive(Deserialize, Serialize)]
#[serde(tag = "publication", rename_all = "snake_case")]
pub enum PublicationProgress {
    /// Dom0 accepted preparation and transfer is pending.
    Pending {
        /// Dom0 accepted the request for admission.
        admission: PreparedAdmission,
    },
    /// Transfer failed before it could confirm the admitted state.
    Uncertain {
        /// The transfer error does not establish the admission outcome.
        admission: UncertainAdmission,
        /// Transport error for diagnostics and operator follow-up.
        error: String,
    },
}

/// Admission acknowledgement before sending build inputs.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PreparedAdmission {
    /// Dom0 accepted the request for admission.
    Prepared,
}

/// Admission status when transfer did not return a final result.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertainAdmission {
    /// The transfer did not establish admission outcome.
    Uncertain,
}

/// Completed publication with the transfer measurements reported to the caller.
#[derive(Deserialize, Serialize)]
pub struct PublicationReport {
    /// Checked publication and the metadata traffic associated with it.
    #[serde(flatten)]
    pub details: PublicationDetails,
    /// Total object count, when reported by the admitting dom0 version.
    pub objects_total: Option<usize>,
    /// Number of build input fragments sent, excluding metadata.
    pub objects_transferred: Option<usize>,
    /// Bytes of build input fragments sent, excluding metadata.
    pub payload_bytes_transferred: Option<u64>,
    /// Controller time spent checking or publishing the build inputs.
    pub elapsed_seconds: f64,
}

/// Origin of a completed publication and its transfer evidence.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum PublicationDetails {
    /// An existing publication was checked during metadata transfer.
    Reused(TransferredBuildPreparation<PublishedBuild>),
    /// Inputs were transferred following preparation of a new publication.
    Published {
        /// Evidence that the prepared publication completed.
        #[serde(flatten)]
        published: PublishedBuild,
        /// Earlier metadata transfer and the corresponding prepared admission.
        metadata_transfer: TransferredBuildPreparation<PreparedBuild>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A started result belongs only to the started phase and shares one status response format.
    #[test]
    fn controller_status_preserves_the_typed_result_and_null_remote_lock() -> serde_json::Result<()>
    {
        let plan = airlock_nix_core::review::DeploymentPlan::default();
        let mut wire = json!({
            "request_id": "1".repeat(32),
            "authorization_id": "a".repeat(64),
            "decision": "approved",
            "status": "deployment_started",
            "controller_lock": {"state": "unlocked"},
            "lock": null,
            "result": {
                "unit": "airlock-machine-deploy-123-456",
                "plan": plan,
            },
        });
        let reply: JobStatusReply = serde_json::from_value(wire.clone())?;
        assert_eq!(serde_json::to_value(&reply)?, wire);
        wire["status"] = json!("planned");
        assert!(serde_json::from_value::<JobStatusReply>(wire).is_err());
        Ok(())
    }
}
