//! Controller-only transitions. The caller authenticates protected decisions in dom0
//! and persists each handoff before attempting dispatch.
use super::{
    ApprovedStatus, Handoff, JobMetadata, JobOutcome, JobSnapshot, JobState, JobStatus, StopReason,
    submission, validate_result,
};
use crate::{
    Error, Result,
    identity::{JobId, ReviewId},
};

impl<R> JobSnapshot<R> {
    /// Create a queued record without a review identity or approval decision.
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

    /// Finish approved building work, rejecting unapproved or already-finished records.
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
        }
        *current = status;
        Ok(())
    }

    /// Consume a snapshot into an interrupted observation without updating the durable job.
    pub fn observed_interruption(mut self, reason: StopReason, message: String) -> Result<Self> {
        self.stop(reason)?;
        self.metadata.error = Some(message);
        Ok(self)
    }

    /// Record a terminal failure or pre-approval stop while preserving any durable approval.
    pub fn stop(&mut self, reason: StopReason) -> Result<()> {
        if !self.status().is_active() {
            return Err(Error::InvalidJob {
                reason: "job has already finished",
            });
        }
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
    pub fn record_update(&mut self, now: f64) -> Result<()> {
        let now = serde_json::Number::from_f64(now).ok_or(Error::InvalidJob {
            reason: "invalid job update time",
        })?;
        self.updated_at = Some(now);
        Ok(())
    }

    /// Finish a job using the phase associated with its typed outcome.
    pub fn finish_with_result(&mut self, result: R) -> Result<ApprovedStatus>
    where
        R: JobOutcome,
    {
        let status = result.completed_status();
        validate_result(self.request.as_ref(), status)?;
        self.finish(status)?;
        self.result = Some(Some(result));
        Ok(status)
    }

    /// Record the previous job on a newly created retry.
    pub fn record_retry(&mut self, previous: JobId) {
        self.metadata.retry_of = Some(previous);
    }

    /// Save the worker's failure text and any original remote response.
    pub fn record_failure(
        &mut self,
        message: String,
        control_error: Option<crate::error::RemoteDiagnostics>,
    ) {
        self.metadata.error = Some(message);
        self.metadata.control_error = control_error.map(Some);
    }
}
