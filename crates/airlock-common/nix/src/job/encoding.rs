//! Convert saved job records and submission replies at the wire boundary.
//! Deserialize into the same phases and completion rules used by live workers.
use super::*;
use serde::Serializer;

#[derive(Serialize, Deserialize)]
#[serde(bound(deserialize = "R: Deserialize<'de>, Status: Deserialize<'de>"))]
pub(super) struct JobWire<R, Status = JobStatus> {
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

        if let Some(Some(outcome)) = &value.result {
            let status = outcome.completed_status();
            validate_result(value.request.as_ref(), status)?;
            if value.status != JobStatus::from(status) {
                return Err(Error::InvalidJob {
                    reason: "job outcome conflicts with completed phase",
                });
            }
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
}
