//! Bind a human decision to the submitted source and the protected dom0 record.
use crate::{
    Error, Result,
    protected::control,
    protocol::{self, Header},
    repo, require,
};
use airlock_machine_core::model::{
    ApprovalRecord, ApprovalStatus, Plan, ReviewControl, ReviewFamily, ReviewTarget,
};
use airlock_nix_core::{
    identity::{ReviewId, SourceIdentity},
    job::StopReason,
    review::{
        ApprovedChange, CandidateIdentity, Decision, DeploymentTarget, PendingReview, PreparedPlan,
        ReviewObservation, ReviewOutcome, ReviewRequest, ReviewResponse,
    },
    state::{OperationLock, StateStore},
};

mod window;

/// Require the protected approval to match the source and request being checked.
fn checked_approval(id: &ReviewId, header: &Header) -> Result<ApprovalRecord> {
    let checked: ApprovalRecord = control(&ReviewControl::Check {
        request_id: id.clone(),
        revision: header.revision.clone(),
        lock_hash: header.lock_hash.clone(),
    })?;
    require(
        checked.request_id == *id
            && checked.status == ApprovalStatus::Approved
            && checked.binding.revision == header.revision
            && checked.binding.lock_hash == header.lock_hash,
        "protected approval is no longer valid",
    )?;
    Ok(checked)
}

/// Convert the protected record to review inputs without encoding another JSON document.
fn review_observation(record: &ApprovalRecord, header: &Header) -> Result<ReviewObservation> {
    let baseline = record
        .baseline
        .clone()
        .ok_or_else(|| Error::Message("review is missing its baseline revision".into()))?;
    let target = match &record.binding.target {
        ReviewTarget::Machine { .. } => DeploymentTarget::Machine,
        ReviewTarget::Guest { target } => DeploymentTarget::Guest(target.clone()),
    };
    let candidate = CandidateIdentity {
        source: SourceIdentity {
            revision: record.binding.revision.clone(),
            lock_hash: record.binding.lock_hash.clone(),
        },
        target,
    };
    require(
        candidate == header.candidate()?,
        "protected review context differs from submitted source or target",
    )?;
    Ok(ReviewObservation {
        baseline,
        baseline_state: record.baseline_state.clone(),
        candidate,
    })
}

fn context(header: &Header) -> Result<ApprovalRecord> {
    let family = if header.action.is_machine() {
        ReviewFamily::Machine
    } else {
        ReviewFamily::Guest
    };
    control(&ReviewControl::Context {
        revision: header.revision.clone(),
        lock_hash: header.lock_hash.clone(),
        family,
        target: header.target.clone(),
    })
}

/// The controller must publish this request's identity before opening the window.
pub(crate) struct Review<'a> {
    // Original validated submission, including the requested operation.
    header: &'a Header,
    // Snapshot against which to check the human decision.
    record: ApprovalRecord,
    // Typed request displayed by the review window.
    request: ReviewRequest,
    // Candidate and deployed baseline captured before asking for approval.
    observed: ReviewObservation,
}

impl<'a> Review<'a> {
    pub(crate) fn begin(header: &'a Header) -> Result<Self> {
        require(
            protocol::identity(&repo())? == header.source(),
            "controller source changed before review",
        )?;
        Self::from_record(header, context(header)?)
    }

    fn from_record(header: &'a Header, record: ApprovalRecord) -> Result<Self> {
        let observed = review_observation(&record, header)?;
        let request = ReviewRequest::new(
            record.request_id.clone(),
            observed.baseline.clone(),
            observed.candidate.clone(),
            record.scope.clone(),
        );
        Ok(Self {
            header,
            record,
            request,
            observed,
        })
    }

    pub(crate) fn id(&self) -> &ReviewId {
        self.request.request_id()
    }

    pub(crate) fn authorize(self, store: &StateStore) -> Result<Grant> {
        let reply = match self.record.status {
            ApprovalStatus::AwaitingApproval => window::prompt(store, &self.request)?,
            ApprovalStatus::Approved => self.saved_decision()?,
            other => return Err(stopped(other)),
        };
        self.decide(reply, |request| control(&request))
    }

    fn saved_decision(&self) -> Result<ReviewResponse> {
        Ok(ReviewResponse {
            schema: airlock_nix_core::review::ResponseSchema::V1,
            request_id: self.id().clone(),
            revision: self.header.revision.clone(),
            lock_hash: self.header.lock_hash.clone(),
            review_fingerprint: self
                .record
                .review_fingerprint
                .clone()
                .ok_or_else(|| Error::Message("protected approval has no fingerprint".into()))?,
            decision: Decision::Approve,
            scope: self.record.scope.clone(),
        })
    }

    fn decide(
        self,
        reply: ReviewResponse,
        submit: impl FnOnce(ReviewControl) -> Result<ApprovalRecord>,
    ) -> Result<Grant> {
        // Validate the GUI reply before allowing it to mutate protected state.
        let pending = PendingReview::new(self.request, &self.observed)?;
        let outcome = pending.decide(reply.clone(), &self.observed)?;
        let latest = match self.record.status {
            ApprovalStatus::AwaitingApproval => submit(ReviewControl::Decide {
                request_id: self.record.request_id,
                decision: reply.decision,
                scope: reply.scope,
                review_fingerprint: reply.review_fingerprint,
            })?,
            ApprovalStatus::Approved => self.record,
            other => return Err(stopped(other)),
        };
        if latest.status != ApprovalStatus::Approved {
            return Err(stopped(latest.status));
        }
        let ReviewOutcome::Approved(approval) = outcome else {
            return Err(Error::Message("no approval was granted".into()));
        };
        let grant = Grant {
            header: self.header.clone(),
            approval,
        };
        grant.recheck(&latest)?;
        Ok(grant)
    }
}

/// Only a matching protected decision can construct this capability.
pub(crate) struct Grant {
    // The operation that the submitter requested for this source.
    header: Header,
    // Human decision including its original request, fingerprint and final scope.
    approval: Box<ApprovedChange>,
}

impl Grant {
    pub(crate) fn id(&self) -> &ReviewId {
        self.approval.request().request_id()
    }

    pub(crate) fn header(&self) -> &Header {
        &self.header
    }

    fn recheck(&self, checked: &ApprovalRecord) -> Result<()> {
        require(
            checked.status == ApprovalStatus::Approved
                && checked.request_id == *self.id()
                && checked.scope == *self.approval.scope()
                && checked.review_fingerprint.as_ref() == Some(self.approval.fingerprint()),
            "protected decision differs from the approved review",
        )?;
        self.approval
            .recheck(&review_observation(checked, &self.header)?)?;
        Ok(())
    }

    pub(crate) fn check(&self, lock: &OperationLock) -> Result<()> {
        lock.check_path()?;
        require(
            protocol::identity(&repo())? == self.header.source(),
            "controller source changed after review",
        )?;
        self.recheck(&checked_approval(self.id(), &self.header)?)
    }

    pub(crate) fn check_plan(&self, plan: &Plan) -> Result<()> {
        let prepared = PreparedPlan::new(self.header.candidate()?, plan.clone())?;
        self.approval.scope().check(prepared.plan())?;
        Ok(())
    }
}

/// A retry must still go through the worker's normal review path.
pub(crate) fn check_retry(id: &ReviewId, header: &Header) -> Result<()> {
    review_observation(&checked_approval(id, header)?, header)?;
    Ok(())
}

fn stopped(status: ApprovalStatus) -> Error {
    Error::Stopped(match status {
        ApprovalStatus::Rejected => StopReason::Rejected,
        ApprovalStatus::Cancelled => StopReason::Cancelled,
        ApprovalStatus::ScopeExceeded => StopReason::ScopeExceeded,
        _ => StopReason::Failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Result<(Header, ApprovalRecord)> {
        let header = serde_json::from_value(json!({
            "schema":"airlock.sys-ctrl-guest-request.v1","action":"machine-apply",
            "revision":"a".repeat(40),"lock_hash":"b".repeat(64),"archive_bytes":42
        }))?;
        let record = serde_json::from_value(json!({
            "request_id":"c".repeat(64),"status":"approved",
            "binding":{"revision":"a".repeat(40),"lock_hash":"b".repeat(64),"family":"machine"},
            "baseline":"d".repeat(40),"baseline_state":"e".repeat(64),
            "review_fingerprint":"f".repeat(64),
            "scope":{"allowed_vms":["usr-home"],"allow_reboot":false}
        }))?;
        Ok((header, record))
    }

    #[test]
    fn saved_approval_is_read_only_and_remains_bound_to_the_decision() -> Result<()> {
        let (header, record) = fixture()?;
        let review = Review::from_record(&header, record.clone())?;
        let reply = review.saved_decision()?;
        let grant = review.decide(reply, |_| panic!("saved decisions must not be resubmitted"))?;
        grant.recheck(&record)?;
        let mut changed = record.clone();
        changed.baseline_state = "0".repeat(64).parse()?;
        assert!(grant.recheck(&changed).is_err());
        let mut changed = record.clone();
        changed.scope = airlock_nix_core::review::Scope::new(vec!["usr-home".parse()?], true)?;
        assert!(grant.recheck(&changed).is_err());
        let mut changed = record;
        changed.review_fingerprint = None;
        assert!(grant.recheck(&changed).is_err());
        Ok(())
    }

    #[test]
    fn wrong_window_identity_never_submits_and_wrong_acknowledgement_never_grants() -> Result<()> {
        let (header, mut accepted) = fixture()?;
        let reply = Review::from_record(&header, accepted.clone())?.saved_decision()?;
        let mut pending = accepted.clone();
        pending.status = ApprovalStatus::AwaitingApproval;
        pending.review_fingerprint = None;
        let mut wrong = reply.clone();
        wrong.request_id = "1".repeat(64).parse()?;
        assert!(
            Review::from_record(&header, pending.clone())?
                .decide(wrong, |_| panic!("invalid decision reached dom0"))
                .is_err()
        );

        accepted.review_fingerprint = Some("2".repeat(64).parse()?);
        assert!(
            Review::from_record(&header, pending)?
                .decide(reply, |_| Ok(accepted))
                .is_err()
        );
        Ok(())
    }
}
