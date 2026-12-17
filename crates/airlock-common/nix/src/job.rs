//! Controller observations. Reading a snapshot never grants authority, advances
//! a job, probes a VM, or overwrites the worker's record.

use crate::{
    Error, Result,
    identity::{JobId, ReviewId},
    wire::string_enum,
};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeStruct};
use std::collections::BTreeMap;

pub mod submission;

/// Request a read-only observation of one controller job.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobStatusRequest {
    /// Controller job whose feedback the caller wants to read.
    pub request_id: JobId,
}

string_enum! {
    /// Observable controller worker phase; approval is recorded separately.
    pub enum JobStatus ("controller job status") {
        /// Accepted but not yet awaiting a human decision.
        Queued => "queued",
        /// The source review is waiting for the human reviewer.
        AwaitingApproval => "awaiting_approval",
        /// Approved work is evaluating, building or preparing its artifacts.
        Building => "building",
        /// Planning completed; activation has not been requested by this outcome.
        Planned => "planned",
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
            Self::Planned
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
        /// Planning completed; activation has not been requested by this outcome.
        Planned => "planned",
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
            ApprovedStatus::Planned => Self::Planned,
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
            | JobStatus::Planned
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

#[derive(Serialize, Deserialize)]
#[serde(bound(deserialize = "R: Deserialize<'de>, Status: Deserialize<'de>"))]
struct JobWire<R, Status = JobStatus> {
    /// Correlation identity used to associate requests, decisions and status replies.
    request_id: JobId,
    /// Persisted worker phase, validated together with the approval decision.
    status: Status,
    /// Durable human approval, preserved even if later work fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision: Option<StoredDecision>,
    /// Protected source-review identity, when one has been allocated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_id: Option<ReviewId>,
    /// Request saved before handing the job to its worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request: Option<submission::Header>,
    /// Timestamp of original submission, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<serde_json::Number>,
    /// Timestamp of the worker's most recent durable update, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated_at: Option<serde_json::Number>,
    /// Outcome encoded for the durable record, including an explicitly null outcome.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    result: Option<Option<R>>,
    /// Saved diagnostic and retry metadata, independent of the validated worker phase.
    #[serde(flatten)]
    metadata: JobMetadata,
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

impl<R: JobOutcome> TryFrom<JobWire<R>> for JobSnapshot<R> {
    type Error = Error;

    fn try_from(value: JobWire<R>) -> Result<Self> {
        if let Some(handoff) = value.metadata.handoff {
            let compatible = match handoff {
                Handoff::Confirmed => {
                    value.status == JobStatus::DeploymentStarted
                        && matches!(value.result, Some(Some(_)))
                }
                Handoff::NotAttempted | Handoff::Uncertain => matches!(
                    value.status,
                    JobStatus::Building
                        | JobStatus::Failed
                        | JobStatus::StaleReview
                        | JobStatus::ScopeExceeded
                ),
            };
            if !compatible
                || value.decision.is_none()
                || !value.request.as_ref().is_some_and(|r| r.action.is_apply())
            {
                return Err(Error::InvalidJob {
                    reason: "deployment handoff conflicts with request or worker phase",
                });
            }
        }

        if let Some(Some(outcome)) = &value.result
            && value.status != JobStatus::from(outcome.completed_status())
        {
            return Err(Error::InvalidJob {
                reason: "job outcome conflicts with completed phase",
            });
        }

        let state = match value.decision {
            Some(StoredDecision::Approved) => {
                let authorization_id = value.authorization_id.ok_or(Error::InvalidJob {
                    reason: "approved decision is missing its authorization ID",
                })?;

                let status = match value.status {
                    JobStatus::Building => ApprovedStatus::Building,
                    JobStatus::Planned => ApprovedStatus::Planned,
                    JobStatus::Built => ApprovedStatus::Built,
                    JobStatus::DeploymentStarted => ApprovedStatus::DeploymentStarted,
                    JobStatus::ScopeExceeded => ApprovedStatus::ScopeExceeded,
                    JobStatus::StaleReview => ApprovedStatus::StaleReview,
                    JobStatus::Failed => ApprovedStatus::Failed,
                    JobStatus::Queued
                    | JobStatus::AwaitingApproval
                    | JobStatus::Rejected
                    | JobStatus::Cancelled => {
                        return Err(Error::InvalidJob {
                            reason: "approval decision conflicts with job status",
                        });
                    }
                };

                JobState::Approved {
                    authorization_id,
                    status,
                }
            }
            None => match value.status {
                JobStatus::Queued => JobState::Queued {
                    authorization_id: value.authorization_id,
                },
                JobStatus::AwaitingApproval => JobState::AwaitingApproval {
                    authorization_id: value.authorization_id.ok_or(Error::InvalidJob {
                        reason: "awaiting approval is missing its authorization ID",
                    })?,
                },
                JobStatus::Building
                | JobStatus::Planned
                | JobStatus::Built
                | JobStatus::DeploymentStarted => {
                    return Err(Error::InvalidJob {
                        reason: "work started without a recorded approval decision",
                    });
                }
                status @ (JobStatus::Rejected
                | JobStatus::Cancelled
                | JobStatus::ScopeExceeded
                | JobStatus::StaleReview
                | JobStatus::Failed) => {
                    let reason = StopReason::try_from(status)?;
                    JobState::Stopped {
                        authorization_id: value.authorization_id,
                        reason,
                    }
                }
            },
        };

        Ok(Self {
            request_id: value.request_id,
            state,
            request: value.request,
            created_at: value.created_at,
            updated_at: value.updated_at,
            result: value.result,
            metadata: value.metadata,
        })
    }
}

impl<R: Serialize> Serialize for JobSnapshot<R> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.wire(self.status()).serialize(serializer)
    }
}

/// Display status is either the worker phase or a distinct approval notification.
#[derive(Serialize)]
#[serde(untagged)]
enum SubmissionStatus {
    Phase(
        /// Phase reported to the submitting process.
        JobStatus,
    ),
    Approval(
        /// Stable wire marker for an approved submission.
        ApprovalNotice,
    ),
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalNotice {
    Approved,
}

#[derive(Serialize)]
struct SubmissionReply<'a, R> {
    /// Snapshot details with the status appropriate to this notification.
    #[serde(flatten)]
    job: JobWire<&'a R, SubmissionStatus>,
    /// Worker state reported separately for an approval notification.
    #[serde(flatten)]
    approval: Option<ApprovalProgress>,
}

#[derive(Serialize)]
struct ApprovalProgress {
    /// Actual phase of the approved worker.
    job_status: JobStatus,
    /// Whether the worker is still carrying out the approved operation.
    continuing: bool,
    /// Command the submitting operator can use to check its progress.
    status_command: String,
}

impl<R> JobSnapshot<R> {
    fn wire<Status>(&self, status: Status) -> JobWire<&R, Status> {
        JobWire {
            request_id: self.request_id.clone(),
            status,
            decision: self.decision(),
            authorization_id: self.authorization_id().cloned(),
            request: self.request.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            result: self.result.as_ref().map(|value| value.as_ref()),
            metadata: self.metadata.clone(),
        }
    }

    /// Render progress for the submitting process, with approval and worker phase distinct.
    pub fn submission_reply(&self) -> impl Serialize + '_
    where
        R: Serialize,
    {
        let phase = self.status();
        let (status, approval) = if self.decision().is_some() {
            let id = &self.request_id;
            (
                SubmissionStatus::Approval(ApprovalNotice::Approved),
                Some(ApprovalProgress {
                    job_status: phase,
                    continuing: phase.is_active(),
                    status_command: format!("airlock machine review-status --request-id {id}"),
                }),
            )
        } else {
            (SubmissionStatus::Phase(phase), None)
        };
        let mut job = self.wire(status);
        for field in ["job_status", "continuing", "status_command"] {
            job.metadata.details.remove(field);
        }
        SubmissionReply { job, approval }
    }

    /// Render a pre-approval interruption without modifying the durable job.
    #[cfg(feature = "job-writer")]
    pub fn interrupted_submission_reply(
        &self,
        reason: StopReason,
        message: &str,
    ) -> impl Serialize + '_
    where
        R: Serialize,
    {
        let mut job = self.wire(JobStatus::from(reason));
        job.metadata.error = Some(message.into());
        job
    }

    // Writers can construct and transition records without bypassing model
    // invariants. Protected dom0 authority must still be checked by the caller.
    /// Create a queued record without a review identity or approval decision.
    #[cfg(feature = "job-writer")]
    pub fn queued(request_id: JobId) -> Self {
        Self {
            request_id,
            state: JobState::Queued {
                authorization_id: None,
            },
            request: None,
            created_at: None,
            updated_at: None,
            result: None,
            metadata: JobMetadata::default(),
        }
    }

    /// Move a queued record into review, rejecting any already-started state.
    #[cfg(feature = "job-writer")]
    pub fn awaiting(&mut self, authorization_id: ReviewId) -> Result<()> {
        if !matches!(self.state, JobState::Queued { .. }) {
            return Err(Error::InvalidJob {
                reason: "only a queued job can start review",
            });
        }

        self.state = JobState::AwaitingApproval { authorization_id };
        Ok(())
    }

    /// Record approval only for the pending review identity and enter the building phase.
    ///
    /// The caller must independently authenticate the protected dom0 decision.
    #[cfg(feature = "job-writer")]
    pub fn approved(&mut self, authorization_id: &ReviewId) -> Result<()> {
        if !matches!(&self.state, JobState::AwaitingApproval { authorization_id: id } if id == authorization_id)
        {
            return Err(Error::InvalidJob {
                reason: "approval differs from the pending review",
            });
        }

        self.state = JobState::Approved {
            authorization_id: authorization_id.clone(),
            status: ApprovedStatus::Building,
        };
        if self.request.as_ref().is_some_and(|r| r.action.is_apply()) {
            self.metadata.handoff = Some(Handoff::NotAttempted);
        }
        Ok(())
    }

    /// Mark the point beyond which a lost reply cannot establish non-delivery.
    /// Persist the snapshot before sending the apply request.
    #[cfg(feature = "job-writer")]
    pub fn begin_handoff(&mut self) -> Result<()> {
        if self.status() != JobStatus::Building
            || self.metadata.handoff != Some(Handoff::NotAttempted)
        {
            return Err(Error::InvalidJob {
                reason: "apply requires an approved job with no previous dispatch",
            });
        }
        self.metadata.handoff = Some(Handoff::Uncertain);
        Ok(())
    }

    /// Return the worker's dispatch evidence, if recorded by this version of the controller.
    pub fn handoff(&self) -> Option<Handoff> {
        self.metadata.handoff
    }

    /// Finish approved building work, rejecting unapproved or already-finished records.
    #[cfg(feature = "job-writer")]
    fn finish(&mut self, status: ApprovedStatus) -> Result<()> {
        let JobState::Approved {
            status: current, ..
        } = &mut self.state
        else {
            return Err(Error::InvalidJob {
                reason: "work cannot finish without recorded approval",
            });
        };
        if *current != ApprovedStatus::Building {
            return Err(Error::InvalidJob {
                reason: "job has already finished",
            });
        }

        if status == ApprovedStatus::DeploymentStarted {
            if self.metadata.handoff != Some(Handoff::Uncertain) {
                return Err(Error::InvalidJob {
                    reason: "deployment receipt without an apply attempt",
                });
            }
            self.metadata.handoff = Some(Handoff::Confirmed);
        } else if self.metadata.handoff.is_some()
            && matches!(status, ApprovedStatus::Built | ApprovedStatus::Planned)
        {
            return Err(Error::InvalidJob {
                reason: "an apply cannot finish with a build or plan receipt",
            });
        }
        *current = status;
        Ok(())
    }

    /// Consume a snapshot into an interrupted observation without updating the durable job.
    #[cfg(feature = "job-writer")]
    pub fn observed_interruption(mut self, reason: StopReason, message: String) -> Result<Self> {
        self.stop(reason)?;
        self.metadata.error = Some(message);
        Ok(self)
    }

    /// Record a terminal failure or pre-approval stop while preserving any durable approval.
    #[cfg(feature = "job-writer")]
    pub fn stop(&mut self, reason: StopReason) -> Result<()> {
        if let JobState::Approved { .. } = &self.state {
            let status = match reason {
                StopReason::Failed => ApprovedStatus::Failed,
                StopReason::ScopeExceeded => ApprovedStatus::ScopeExceeded,
                StopReason::StaleReview => ApprovedStatus::StaleReview,
                StopReason::Rejected | StopReason::Cancelled => {
                    return Err(Error::InvalidJob {
                        reason: "an approved decision cannot be withdrawn by observation",
                    });
                }
            };
            return self.finish(status);
        }

        self.state = JobState::Stopped {
            authorization_id: self.authorization_id().cloned(),
            reason,
        };
        Ok(())
    }

    /// Retain the submission and its creation time before a worker starts.
    #[cfg(feature = "job-writer")]
    pub fn record_submission(&mut self, request: submission::Header, now: f64) -> Result<()> {
        if self.request.is_some() || !matches!(self.state, JobState::Queued { .. }) {
            return Err(Error::InvalidJob {
                reason: "job already received a submission",
            });
        }
        let now = serde_json::Number::from_f64(now).ok_or(Error::InvalidJob {
            reason: "invalid job creation time",
        })?;
        self.request = Some(request);
        self.created_at = Some(now);
        Ok(())
    }

    /// Record the time of a durable worker update.
    #[cfg(feature = "job-writer")]
    pub fn record_update(&mut self, now: f64) -> Result<()> {
        let now = serde_json::Number::from_f64(now).ok_or(Error::InvalidJob {
            reason: "invalid job update time",
        })?;
        self.updated_at = Some(now);
        Ok(())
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

    /// Finish a job using the phase associated with its typed outcome.
    #[cfg(feature = "job-writer")]
    pub fn finish_with_result(&mut self, result: R) -> Result<ApprovedStatus>
    where
        R: JobOutcome,
    {
        let status = result.completed_status();
        self.finish(status)?;
        self.result = Some(Some(result));
        Ok(status)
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

    /// Record the previous job on a newly created retry.
    #[cfg(feature = "job-writer")]
    pub fn record_retry(&mut self, previous: JobId) {
        self.metadata.retry_of = Some(previous);
    }

    /// Save the worker's failure text and any original remote response.
    #[cfg(feature = "job-writer")]
    pub fn record_failure(
        &mut self,
        message: String,
        control_error: Option<crate::error::RemoteDiagnostics>,
    ) {
        self.metadata.error = Some(message);
        self.metadata.control_error = control_error.map(Some);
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
