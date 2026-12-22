//! Records exchanged with existing approval and closure-storage helpers.
//! Decoding checks shape and identity; protected state and Qubes policy supply trust.

pub use airlock_nix_core::admission::{
    AdmissionSender, AdmissionTransport, CheckStatus, GuestTransport,
};

use super::{GenerationId, ReleasePath, StoreArtifact, StoreFile, StorePath};
use airlock_nix_core::{
    admission::{TransferCounts, TransferTimings},
    identity::{
        BaselineFingerprint, CandidateAdmissionId, ClosureHash, GitRevision, GuestName, LockHash,
        ReviewFingerprint, ReviewId, StoreNamespace,
    },
    review::{Decision, Scope},
    root_artifact::RootDescriptor,
    runtime::protocol::deployment::PlanningTimings,
};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize, de::value::StrDeserializer};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf, str::FromStr};

/// Guest backend protocol supported by this coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendKind {
    #[serde(rename = "nix-closure")]
    /// Boot an immutable NixOS closure with Airlock storage artifacts.
    NixClosure,
    /// Boot an immutable native Hermit PVH executable.
    #[serde(rename = "hermit")]
    Hermit,
}

/// Sharing protocol used to expose an immutable Nix closure to a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreMode {
    #[serde(rename = "shared-closure")]
    /// Expose immutable software through the shared-closure storage protocol.
    SharedClosure,
}

impl StoreMode {
    /// Return the upstream spelling of the shared store protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SharedClosure => super::guest_store_layout::MODE,
        }
    }
}

impl FromStr for StoreMode {
    type Err = serde::de::value::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::deserialize(StrDeserializer::new(value))
    }
}

/// Protected link from one admitted release to its human source approval.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBinding {
    /// Correlation identity used to associate requests, decisions and status replies.
    pub request_id: ReviewId,
    /// Release path to associate with the protected source approval.
    pub release: ReleasePath,
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: LockHash,
}

/// Whole-machine or guest-only target bound to a human source review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "family", rename_all = "snake_case")]
pub enum ReviewTarget {
    /// Apply the enclosing operation to the whole machine, including dom0.
    Machine {
        /// Explicit null target required by the whole-machine wire protocol.
        target: (),
    },
    /// Apply the enclosing operation to one non-dom0 VM.
    Guest {
        /// Guest VM targeted by this operation; dom0 is excluded.
        target: GuestName,
    },
}

/// Exact source and target whose effects a protected approval may authorize.
/// Equality includes every declared field and all retained extension metadata.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "ReviewBindingWire")]
pub struct ReviewBinding {
    /// Git commit identifying the candidate source tree.
    pub revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: LockHash,
    /// Guest target, or absent/null for whole-machine work.
    #[serde(flatten)]
    pub target: ReviewTarget,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ReviewBinding {
    /// Project every declared field explicitly; added fields require updating this handoff.
    fn comparison(
        &self,
    ) -> (
        airlock_machine_planning::review_identity::Identity<'_>,
        &BTreeMap<String, Value>,
    ) {
        use airlock_machine_planning::review_identity::{Identity, Target};
        let Self {
            revision,
            lock_hash,
            target,
            extra,
        } = self;
        let target = match target {
            ReviewTarget::Machine { target: () } => Target::Machine,
            ReviewTarget::Guest { target } => Target::Guest(target.as_str()),
        };
        (
            Identity {
                revision: revision.as_str(),
                lock: lock_hash.as_str(),
                target,
            },
            extra,
        )
    }

    /// Match the complete binding and deployed baseline before reusing a protected review.
    /// Verus checks the source, lock, target and baseline; ordinary typed map equality
    /// also requires every retained extension to match. No approval is granted by equality.
    pub fn matches_context(
        &self,
        baseline: &BaselineFingerprint,
        requested: &Self,
        requested_baseline: &BaselineFingerprint,
    ) -> bool {
        let (saved, saved_extra) = self.comparison();
        let (requested, requested_extra) = requested.comparison();
        airlock_machine_planning::review_identity::same_context(
            &saved,
            baseline.as_str(),
            &requested,
            requested_baseline.as_str(),
        ) && saved_extra == requested_extra
    }
}

impl PartialEq for ReviewBinding {
    fn eq(&self, other: &Self) -> bool {
        let (left, left_extra) = self.comparison();
        let (right, right_extra) = other.comparison();
        airlock_machine_planning::review_identity::equal(&left, &right) && left_extra == right_extra
    }
}

impl Eq for ReviewBinding {}

/// Requests exchanged with dom0's protected review-control service.
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewControl {
    /// Obtain or create the review associated with one source and target.
    Context {
        /// Exact committed source proposed for review.
        revision: GitRevision,
        /// Dependency selection proposed for review.
        lock_hash: LockHash,
        /// Whether the source changes the whole machine or one guest.
        family: ReviewFamily,
        /// Null for a machine review; required guest name otherwise.
        #[serde(deserialize_with = "review_context_target")]
        target: Option<GuestName>,
    },
    /// Record a human decision for a pending review.
    Decide {
        /// Protected request whose pending decision is being recorded.
        request_id: ReviewId,
        /// Human answer from the trusted review window.
        decision: Decision,
        /// Maximum machine effects covered by the answer.
        scope: Scope,
        /// Digest of the source and effects shown to the user.
        review_fingerprint: ReviewFingerprint,
    },
    /// Check that approval still covers an exact source.
    Check {
        /// Previously approved request to validate without changing it.
        request_id: ReviewId,
        /// Source commit the caller intends to build.
        revision: GitRevision,
        /// Lock digest the caller intends to build.
        lock_hash: LockHash,
    },
    /// Hold a preparation lease for the lifetime of the qrexec channel.
    Preparation {
        /// Approved source whose worker owns the open qrexec channel.
        request_id: ReviewId,
        /// Exact source checked before acknowledging the preparation lifetime.
        revision: GitRevision,
        /// Exact dependency selection checked against protected approval.
        lock_hash: LockHash,
    },
    /// Observe the protected state of a review.
    Status {
        /// Protected request to observe without taking a writer lock.
        request_id: ReviewId,
    },
}

/// Acknowledgments for an authenticated preparation lease.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PreparationReply {
    /// Dom0 holds the preparation lock for this source review.
    Preparing {
        /// Review that owns this open lease.
        request_id: ReviewId,
    },
    /// Dom0 finished serving the lease after the caller closed its request stream.
    Released {
        /// Review whose lease was released.
        request_id: ReviewId,
    },
}

/// Decode an explicitly supplied guest target or the null used for machine reviews.
fn review_context_target<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<GuestName>, D::Error> {
    Option::<GuestName>::deserialize(deserializer)
}

/// Whether a source-review request targets the whole machine or one guest.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewFamily {
    /// Apply the enclosing operation to the whole machine, including dom0.
    Machine,
    /// Apply the enclosing operation to one non-dom0 VM.
    Guest,
}

#[derive(Deserialize)]
struct ReviewBindingWire {
    /// Git commit identifying the candidate source tree.
    revision: GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    lock_hash: LockHash,
    /// Selects whole-machine work or an operation on one guest.
    family: ReviewFamily,
    /// Guest target, or absent/null for whole-machine work.
    target: Option<GuestName>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl TryFrom<ReviewBindingWire> for ReviewBinding {
    type Error = anyhow::Error;

    fn try_from(w: ReviewBindingWire) -> anyhow::Result<Self> {
        let target = match (w.family, w.target) {
            (ReviewFamily::Machine, None) => ReviewTarget::Machine { target: () },
            (ReviewFamily::Guest, Some(target)) => ReviewTarget::Guest { target },
            _ => anyhow::bail!("invalid approval target"),
        };

        Ok(Self {
            revision: w.revision,
            lock_hash: w.lock_hash,
            target,
            extra: w.extra,
        })
    }
}

/// Protected review state consulted before starting or continuing activation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Wait for the human decision bound to this source and scope.
    AwaitingApproval,
    /// The recorded review accepted the proposed source and effect limits.
    Approved,
    /// The approved request has entered the deployment workflow.
    DeploymentStarted,
    /// The reviewer declined this request.
    Rejected,
    /// The request was withdrawn before completion.
    Cancelled,
    /// The computed effects exceed the approved limits.
    ScopeExceeded,
}

impl ApprovalStatus {
    /// Return whether protected review state is approved or already handed to deployment.
    pub fn permits_activation(self) -> bool {
        matches!(self, Self::Approved | Self::DeploymentStarted)
    }
}

/// Dom0-protected source approval, its scope and any associated deployment start.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRecord {
    /// Correlation identity used to associate requests, decisions and status replies.
    pub request_id: ReviewId,
    /// Reviewed source and operation target bound to this approval.
    pub binding: ReviewBinding,
    /// Digest of the material shown to the user; absent until a human decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_fingerprint: Option<ReviewFingerprint>,
    /// Fingerprint of the deployed selection, used to detect a stale review.
    pub baseline_state: BaselineFingerprint,
    /// Deployed source commit observed at review time. Older records can omit it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "review_baseline_revision"
    )]
    pub baseline: Option<GitRevision>,
    /// Maximum VM impact and reboot permission recorded for this review.
    pub scope: Scope,
    /// Protected human-review/deployment state read from dom0.
    pub status: ApprovalStatus,
    /// Candidate release location containing its manifest and topology.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ReleasePath>,
    /// Unix timestamp at which deployment began, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<f64>,
    /// Durable operation that consumed this decision, if deployment has started.
    #[serde(
        default,
        deserialize_with = "operation_identity",
        skip_serializing_if = "Option::is_none"
    )]
    pub deployment_operation: Option<super::TransactionId>,
    /// Unix timestamp when the review was requested.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub created_at: Option<Option<f64>>,
    /// Unix timestamp when the decision was recorded.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub decided_at: Option<Option<f64>>,
    /// Plan that exceeded the approved scope, retained for diagnosis.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plan: Option<Option<super::Plan>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Progress observation used for choosing which status to display.
pub use airlock_nix_core::runtime::progress::ProgressSnapshot as ReviewProgress;

/// Protected approval with current deployment and progress observations attached.
#[derive(Debug, Deserialize, Serialize)]
pub struct ReviewStatus {
    /// Approval whose job is being observed.
    #[serde(flatten)]
    pub approval: ApprovalRecord,
    /// Phase of the current deployment when it consumed this approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_phase: Option<super::Phase>,
    /// Latest deployment progress, if the deployment has recorded any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<ReviewProgress>,
    /// Latest reusable compilation input publication progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_progress: Option<ReviewProgress>,
    /// Latest preparation progress for the reviewed source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preparation_progress: Option<ReviewProgress>,
    /// Last failure to read observational progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_error: Option<String>,
    /// Lock owner information for display, or null when the machine is idle.
    #[serde(deserialize_with = "Option::deserialize")]
    pub lock: Option<crate::lock_status::HeldLockStatus>,
}

/// A baseline revision, when recorded, must identify a Git commit.
fn review_baseline_revision<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<GitRevision>, D::Error> {
    GitRevision::deserialize(deserializer).map(Some)
}

/// Only omission is valid before a deployment binds the approval to its operation.
fn operation_identity<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<super::TransactionId>, D::Error> {
    super::TransactionId::deserialize(deserializer).map(Some)
}

/// Version of the coordinator's machine admission response and saved admission intent.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum MachineAdmissionSchema {
    /// Prepare permitted artifacts for one exact release before admitting any of them.
    #[serde(rename = "airlock.machine-admission.v1")]
    V1,
}

/// Protected intent published by dom0 after checking one candidate's admitted scope.
#[derive(Debug, Deserialize, Serialize)]
pub struct MachineAdmission {
    /// Supported admission protocol version.
    pub schema: MachineAdmissionSchema,
    /// Protected intent identity to include in each guest's artifact submission.
    pub admission: CandidateAdmissionId,
    /// Exact guest namespaces covered by this intent.
    pub domains: Vec<GuestName>,
    /// Candidate whose artifacts may be admitted.
    pub release: ReleasePath,
    /// Informational effects of applying the prepared release.
    pub plan: super::Plan,
    /// Preparation must report false because it only permits inactive import.
    pub activated: bool,
}

/// Machine admission reply with measurements from the RPC transfer adapter.
#[derive(Debug, Deserialize, Serialize)]
pub struct TransferredMachineAdmission {
    /// Candidate intent issued by the coordinator.
    #[serde(flatten)]
    pub admission: MachineAdmission,
    /// Number of objects and bytes sent to make the candidate available.
    #[serde(flatten)]
    pub counts: TransferCounts,
    /// Time spent validating and importing the inventory.
    pub timings: TransferTimings,
}

/// Candidate produced by binding admitted guest generations and host storage to a release.
#[derive(Debug, Deserialize, Serialize)]
pub struct MachineBinding {
    /// Immutable candidate location. The caller still checks its local namespace.
    pub candidate: ReleasePath,
    /// Optional host publication diagnostics, whose keys vary by build and storage path.
    #[serde(default)]
    pub timings: PlanningTimings,
}

/// Guest-only admission context restricting a release to one VM.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuestAdmission {
    /// Guest VM to which this stored generation or observation belongs.
    pub domain: GuestName,
    /// Admitted guest storage generation.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub generation: Option<Option<super::GenerationId>>,
    /// Retained storage manifest used to bind the candidate.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub manifest: Option<Option<PathBuf>>,
    /// Account dom0 read from this generation before publishing the immutable candidate.
    /// Earlier guest candidates have no recorded account and require a storage lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_account: Option<String>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

mod generation;
pub use generation::*;

mod retention;
pub use retention::*;

/// Named mutation category exposed in whole-machine lock diagnostics.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineOperation {
    /// Activate a selected machine release.
    Apply,
    /// Resume or roll back an interrupted transaction.
    Recover,
    /// Observe and verify the selected machine generation.
    Verify,
    /// Manage source-bound review records.
    Review,
    /// Validate and admit a candidate through the protected runtime workflow.
    Admission,
    /// Prepare or inspect a proposed machine release.
    Candidate,
    /// Configure or observe machine startup.
    Boot,
    /// Remove unretained release artifacts.
    Prune,
    /// Permanently remove retired VM recovery data.
    Purge,
    /// Perform the existing generation-maintenance operation.
    Maintenance,
    /// Change the explicit retention selection for a release.
    Retain,
}

/// Status carried by a failed machine or review-control request.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineFailureKind {
    /// The request failed for a reason described in the response.
    Failed,
    /// The request could not obtain its operation lock.
    Busy,
}

/// Failure evidence used by sys-ctrl when deciding whether to wait for existing maintenance.
#[derive(Deserialize)]
pub struct MachineFailureStatus {
    /// Failure category reported by the machine endpoint.
    #[serde(deserialize_with = "machine_failure_kind")]
    status: MachineFailureKind,
    /// Observation of the process holding exclusion, if the endpoint provided one.
    lock: Option<MachineFailureLock>,
}

#[derive(Deserialize)]
struct MachineFailureLock {
    /// Whether the reported owner was correlated with the live kernel lock.
    verified: bool,
    /// Recorded kind of the verified operation.
    #[serde(default, deserialize_with = "machine_failure_operation")]
    operation: Option<MachineOperation>,
}

fn machine_failure_kind<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<MachineFailureKind, D::Error> {
    let name = String::deserialize(decoder)?;
    MachineFailureKind::deserialize(StrDeserializer::new(&name))
}

fn machine_failure_operation<'de, D: Deserializer<'de>>(
    decoder: D,
) -> Result<Option<MachineOperation>, D::Error> {
    Option::<String>::deserialize(decoder)?
        .map(|name| MachineOperation::deserialize(StrDeserializer::new(&name)))
        .transpose()
}

impl MachineFailureStatus {
    /// Identify the existing maintenance wait condition without granting approval or control.
    pub fn maintenance_is_busy(&self) -> bool {
        matches!(self.status, MachineFailureKind::Busy)
            && self.lock.as_ref().is_some_and(|lock| {
                lock.verified && matches!(lock.operation, Some(MachineOperation::Maintenance))
            })
    }
}
