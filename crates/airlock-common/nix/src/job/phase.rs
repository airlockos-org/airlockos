//! Controller phases and their projection into submission feedback.
use crate::{Error, Result, wire::string_enum};
use serde::{Serialize, Serializer, ser::SerializeStruct};

string_enum! {
    /// Observable controller worker phase; approval is recorded separately.
    pub enum JobStatus ("controller job status") {
        /// Accepted but not yet awaiting a human decision.
        Queued => "queued",
        /// The source review is waiting for the human reviewer.
        AwaitingApproval => "awaiting_approval",
        /// Approved work is evaluating, building or preparing its artifacts.
        Building => "building",
        /// Preparation completed and the plan is ready for review without activation.
        Prepared => "prepared",
        /// The requested artifacts were built; this does not imply activation.
        Built => "built",
        /// Work was handed to the deployment worker; follow deployment status.
        DeploymentStarted => "deployment_started",
        /// The human declined the requested change.
        Rejected => "rejected",
        /// Review ended without an approval decision.
        Cancelled => "cancelled",
        /// Computed effects exceeded the recorded approval limits.
        ScopeExceeded => "scope_exceeded",
        /// Deployed state changed after the source review began.
        StaleReview => "stale_review",
        /// The operation failed; consult the saved diagnostic context.
        Failed => "failed",
    }
}

impl JobStatus {
    /// Return whether the submission is queued, awaiting review or still building.
    ///
    /// `false` does not prove activation succeeded; deployment monitoring is separate.
    pub fn is_active(self) -> bool {
        match self {
            Self::Queued | Self::AwaitingApproval | Self::Building => true,
            Self::Prepared
            | Self::Built
            | Self::DeploymentStarted
            | Self::Rejected
            | Self::Cancelled
            | Self::ScopeExceeded
            | Self::StaleReview
            | Self::Failed => false,
        }
    }
}

string_enum! {
    /// Worker phases before a human decision is available.
    pub enum PendingStatus ("pending job status") {
        /// Accepted but not yet awaiting a human decision.
        Queued => "queued",
        /// The source review is waiting for the human reviewer.
        AwaitingApproval => "awaiting_approval",
    }
}

string_enum! {
    /// Worker phases reachable after durable human approval.
    pub enum ApprovedStatus ("approved job status") {
        /// Approved work is evaluating, building or preparing its artifacts.
        Building => "building",
        /// Preparation completed and the plan is ready for review without activation.
        Prepared => "prepared",
        /// The requested artifacts were built; this does not imply activation.
        Built => "built",
        /// Work was handed to the deployment worker; follow deployment status.
        DeploymentStarted => "deployment_started",
        /// Computed effects exceeded the recorded approval limits.
        ScopeExceeded => "scope_exceeded",
        /// Deployed state changed after the source review began.
        StaleReview => "stale_review",
        /// The operation failed; consult the saved diagnostic context.
        Failed => "failed",
    }
}

string_enum! {
    /// Terminal reason a request stopped, suitable for submission feedback.
    pub enum StopReason ("stopped job status") {
        /// The human declined the requested change.
        Rejected => "rejected",
        /// Review ended without an approval decision.
        Cancelled => "cancelled",
        /// Computed effects exceeded the recorded approval limits.
        ScopeExceeded => "scope_exceeded",
        /// Deployed state changed after the source review began.
        StaleReview => "stale_review",
        /// The operation failed; consult the saved diagnostic context.
        Failed => "failed",
    }
}

impl From<PendingStatus> for JobStatus {
    fn from(value: PendingStatus) -> Self {
        match value {
            PendingStatus::Queued => Self::Queued,
            PendingStatus::AwaitingApproval => Self::AwaitingApproval,
        }
    }
}

impl From<ApprovedStatus> for JobStatus {
    fn from(value: ApprovedStatus) -> Self {
        match value {
            ApprovedStatus::Building => Self::Building,
            ApprovedStatus::Prepared => Self::Prepared,
            ApprovedStatus::Built => Self::Built,
            ApprovedStatus::DeploymentStarted => Self::DeploymentStarted,
            ApprovedStatus::ScopeExceeded => Self::ScopeExceeded,
            ApprovedStatus::StaleReview => Self::StaleReview,
            ApprovedStatus::Failed => Self::Failed,
        }
    }
}

impl From<StopReason> for JobStatus {
    fn from(value: StopReason) -> Self {
        match value {
            StopReason::Rejected => Self::Rejected,
            StopReason::Cancelled => Self::Cancelled,
            StopReason::ScopeExceeded => Self::ScopeExceeded,
            StopReason::StaleReview => Self::StaleReview,
            StopReason::Failed => Self::Failed,
        }
    }
}

impl StopReason {
    /// Return the submission exit status for rejection, cancellation or failure.
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Rejected => 20,
            Self::Cancelled => 21,
            Self::ScopeExceeded => 22,
            Self::StaleReview => 23,
            Self::Failed => 1,
        }
    }
}

impl TryFrom<JobStatus> for StopReason {
    type Error = Error;

    fn try_from(status: JobStatus) -> Result<Self> {
        match status {
            JobStatus::Rejected => Ok(Self::Rejected),
            JobStatus::Cancelled => Ok(Self::Cancelled),
            JobStatus::ScopeExceeded => Ok(Self::ScopeExceeded),
            JobStatus::StaleReview => Ok(Self::StaleReview),
            JobStatus::Failed => Ok(Self::Failed),
            JobStatus::Queued
            | JobStatus::AwaitingApproval
            | JobStatus::Building
            | JobStatus::Prepared
            | JobStatus::Built
            | JobStatus::DeploymentStarted => Err(Error::InvalidJob {
                reason: "job status does not describe a stopped request",
            }),
        }
    }
}

string_enum! {
    /// Durable approval marker retained after subsequent work succeeds or fails.
    pub enum StoredDecision ("stored decision") {
        /// The human approved the reviewed source and impact scope.
        Approved => "approved",
    }
}

string_enum! {
    /// What the controller knows about delivery of an apply request to dom0.
    pub enum Handoff ("deployment handoff") {
        /// The worker has not entered the apply RPC.
        NotAttempted => "not_attempted",
        /// Dispatch may have occurred, but no checked receipt was recorded.
        Uncertain => "uncertain",
        /// Dom0 acknowledged the detached worker. Activation has its own journal.
        Confirmed => "confirmed",
    }
}

/// Each category accepts only its own phases. In particular a pending failure
/// and an approved queued job cannot be constructed. Continuing is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionFeedback {
    /// The human approved; the worker phase still determines subsequent progress.
    Approved(
        /// Current phase after durable approval, even if later work fails.
        ApprovedStatus,
    ),
    /// No human decision is yet available; the submission must keep waiting.
    Pending(
        /// Pre-decision phase while the submission is still waiting.
        PendingStatus,
    ),
    /// The request ended without a durable approved outcome.
    Stopped(
        /// Reason the request ended before a durable approved outcome.
        StopReason,
    ),
}

impl SubmissionFeedback {
    /// Return the worker phase represented by this feedback category.
    pub fn job_status(self) -> JobStatus {
        match self {
            Self::Approved(status) => status.into(),
            Self::Pending(status) => status.into(),
            Self::Stopped(reason) => reason.into(),
        }
    }

    /// Return `None` while waiting, zero for approval, or the terminal failure code.
    ///
    /// Zero acknowledges human approval; it does not certify a completed deployment.
    pub fn exit_code(self) -> Option<u8> {
        match self {
            Self::Approved(_) => Some(0),
            Self::Pending(_) => None,
            Self::Stopped(reason) => Some(reason.exit_code()),
        }
    }
}

impl Serialize for SubmissionFeedback {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let approved = matches!(self, Self::Approved(_));
        let mut output =
            serializer.serialize_struct("SubmissionFeedback", if approved { 3 } else { 2 })?;
        let status = match self {
            Self::Approved(_) => "approved",
            Self::Pending(_) => "pending",
            Self::Stopped(_) => "stopped",
        };
        output.serialize_field("status", status)?;
        output.serialize_field("job_status", &self.job_status())?;
        if approved {
            output.serialize_field("continuing", &self.job_status().is_active())?;
        }

        output.end()
    }
}
