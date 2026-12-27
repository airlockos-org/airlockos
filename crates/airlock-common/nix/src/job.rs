//! Controller observations. Reading a snapshot never grants authority, advances
//! a job, probes a VM, or overwrites the worker's record.

use crate::{
    Error, Result,
    identity::{JobId, ReviewId},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod encoding;

mod phase;

#[cfg(feature = "job-writer")]
mod writer;

pub mod submission;

use encoding::JobWire;
pub use phase::{
    ApprovedStatus, Handoff, JobStatus, PendingStatus, StopReason, StoredDecision,
    SubmissionFeedback,
};

/// Request a read-only observation of one controller job.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobStatusRequest {
    /// Controller job whose feedback the caller wants to read.
    pub request_id: JobId,
}

/// Saved provenance and diagnostics owned by the controller worker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct JobMetadata {
    /// Dispatch evidence for approved applies. Older workers omitted this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff: Option<Handoff>,
    /// Earlier controller request that this job was created to retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_of: Option<JobId>,
    /// Message recorded by the worker when its operation failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Exact upstream diagnostic reply, including an explicitly null reply.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    control_error: Option<Option<crate::error::RemoteDiagnostics>>,
    /// Extensions preserved with the saved record.
    #[serde(flatten)]
    details: BTreeMap<String, serde_json::Value>,
}

/// A typed successful worker result determines its own completed phase.
pub trait JobOutcome {
    /// Phase that corresponds to this result's wire shape.
    fn completed_status(&self) -> ApprovedStatus;
}

// A recorded approval always carries its authorization ID and a post-approval
// phase. Pending and stopped jobs cannot accidentally acquire that decision.
#[derive(Clone, Debug, PartialEq, Eq)]
enum JobState {
    Queued {
        /// Protected source-review identity, when one has been allocated.
        authorization_id: Option<ReviewId>,
    },
    AwaitingApproval {
        /// Protected source-review identity, when one has been allocated.
        authorization_id: ReviewId,
    },
    Approved {
        /// Protected source-review identity, when one has been allocated.
        authorization_id: ReviewId,
        /// Post-approval worker phase, distinct from the durable human decision.
        status: ApprovedStatus,
    },
    Stopped {
        /// Protected source-review identity, when one has been allocated.
        authorization_id: Option<ReviewId>,
        /// Terminal reason retained when no durable approved state was reached.
        reason: StopReason,
    },
}

/// Read-only worker record whose approval decision remains visible after work ends.
/// Equality includes request identity, validated worker state and all retained details.
///
/// Deserialize saved job JSON to inspect feedback; parsing does not grant authority
/// or resume a worker. Invalid phase/decision combinations are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(
    try_from = "JobWire<R>",
    bound(deserialize = "R: Deserialize<'de> + JobOutcome")
)]
pub struct JobSnapshot<R> {
    /// Correlation identity used to associate requests, decisions and status replies.
    request_id: JobId,
    /// Validated relationship between worker phase and recorded approval.
    state: JobState,
    /// Exact saved request; absent on older or observation-only snapshots.
    request: Option<submission::Header>,
    /// Original submission time, used as the fallback when looking for an active worker.
    created_at: Option<serde_json::Number>,
    /// Last durable update time.
    updated_at: Option<serde_json::Number>,
    /// Encoded outcome owned by the worker, present only when recorded.
    result: Option<Option<R>>,
    /// Durable worker diagnostics and retry history.
    metadata: JobMetadata,
}

/// A successful result must correspond to the submitted operation. Some
/// read-only observations omit the request, so only its phase can be checked.
fn validate_result(request: Option<&submission::Header>, status: ApprovedStatus) -> Result<()> {
    use submission::Action;
    let valid = match status {
        ApprovedStatus::Built => request.is_none_or(|r| r.action == Action::MachineBuild),
        ApprovedStatus::Prepared => request.is_none_or(|r| r.action.is_prepare()),
        ApprovedStatus::DeploymentStarted => request.is_none_or(|r| r.action.is_apply()),
        ApprovedStatus::Building
        | ApprovedStatus::StaleReview
        | ApprovedStatus::ScopeExceeded
        | ApprovedStatus::Failed => false,
    };
    if !valid {
        return Err(Error::InvalidJob {
            reason: "result does not complete the requested operation",
        });
    }
    Ok(())
}

impl<R> JobSnapshot<R> {
    /// Return the worker's dispatch evidence, if recorded by this version of the controller.
    pub fn handoff(&self) -> Option<Handoff> {
        self.metadata.handoff
    }

    /// An apply may have reached dom0 even if the worker failed before observing a reply.
    /// Missing dispatch evidence on an older failed apply cannot establish non-delivery.
    pub fn needs_reconciliation(&self) -> bool {
        self.handoff() == Some(Handoff::Uncertain)
            || (self.handoff().is_none()
                && self.submission_feedback()
                    == SubmissionFeedback::Approved(ApprovedStatus::Failed)
                && self.request().is_none_or(|header| header.action.is_apply()))
    }

    /// Borrow the saved submission, whose approval must still be checked before working.
    pub fn request(&self) -> Option<&submission::Header> {
        self.request.as_ref()
    }

    /// Time at which the controller originally received this job.
    pub fn created_at(&self) -> Option<f64> {
        self.created_at
            .as_ref()
            .and_then(serde_json::Number::as_f64)
    }

    /// Time of the job's last durable update.
    pub fn updated_at(&self) -> Option<f64> {
        self.updated_at
            .as_ref()
            .and_then(serde_json::Number::as_f64)
    }

    /// Borrow the recorded outcome, if the worker retained a receipt.
    pub fn result(&self) -> Option<&R> {
        self.result.as_ref().and_then(Option::as_ref)
    }

    /// Compare a worker observation with an earlier active snapshot.
    /// Successful results only belong to completed jobs.
    pub fn same_active_snapshot(&self, earlier: &Self) -> bool {
        self.status().is_active()
            && self.result.as_ref().map(Option::is_some)
                == earlier.result.as_ref().map(Option::is_some)
            && self.request_id == earlier.request_id
            && self.state == earlier.state
            && self.request == earlier.request
            && self.created_at == earlier.created_at
            && self.updated_at == earlier.updated_at
            && self.metadata == earlier.metadata
    }

    /// Return the earlier job referenced by this retry, when recorded.
    pub fn retry_of(&self) -> Option<&JobId> {
        self.metadata.retry_of.as_ref()
    }

    /// Return the worker's saved failure message.
    pub fn failure_message(&self) -> Option<&str> {
        self.metadata.error.as_deref()
    }

    /// Borrow the original control failure details, when a response was available.
    pub fn control_error(&self) -> Option<Option<&crate::error::RemoteDiagnostics>> {
        self.metadata.control_error.as_ref().map(Option::as_ref)
    }

    /// Return the controller job identity used by follow-up status queries.
    pub fn request_id(&self) -> &JobId {
        &self.request_id
    }

    /// Return the current worker phase independently of its approval decision.
    pub fn status(&self) -> JobStatus {
        self.submission_feedback().job_status()
    }

    /// Return durable approval if recorded, including after a later worker failure.
    pub fn decision(&self) -> Option<StoredDecision> {
        match &self.state {
            JobState::Approved { .. } => Some(StoredDecision::Approved),
            JobState::Queued { .. }
            | JobState::AwaitingApproval { .. }
            | JobState::Stopped { .. } => None,
        }
    }

    /// Return the protected source-review identity, if one has been allocated.
    pub fn authorization_id(&self) -> Option<&ReviewId> {
        match &self.state {
            JobState::Queued { authorization_id }
            | JobState::Stopped {
                authorization_id, ..
            } => authorization_id.as_ref(),
            JobState::AwaitingApproval { authorization_id }
            | JobState::Approved {
                authorization_id, ..
            } => Some(authorization_id),
        }
    }

    /// Approval stays observable after later work finishes or fails.
    pub fn submission_feedback(&self) -> SubmissionFeedback {
        match &self.state {
            JobState::Queued { .. } => SubmissionFeedback::Pending(PendingStatus::Queued),
            JobState::AwaitingApproval { .. } => {
                SubmissionFeedback::Pending(PendingStatus::AwaitingApproval)
            }
            JobState::Approved { status, .. } => SubmissionFeedback::Approved(*status),
            JobState::Stopped { reason, .. } => SubmissionFeedback::Stopped(*reason),
        }
    }
}
