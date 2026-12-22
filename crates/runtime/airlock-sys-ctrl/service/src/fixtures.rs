//! Shared test inputs made through the actual submission and approval transitions.
use crate::{Result, protocol::Action, records::JobSnapshot};
use airlock_nix_core::identity::ReviewId;
use serde_json::json;

/// Exercise the real job transitions up to the last point before dispatch.
pub(crate) fn approved_apply() -> Result<JobSnapshot> {
    approved(Action::MachineApply)
}

/// Persisted approval for a whole-machine operation before it returns a result.
pub(crate) fn approved(action: Action) -> Result<JobSnapshot> {
    let mut job = JobSnapshot::queued("1".repeat(32).parse()?);
    let request = serde_json::from_value(json!({
        "schema": "airlock.sys-ctrl-guest-request.v1",
        "action": action, "revision": "a".repeat(40),
        "lock_hash": "b".repeat(64), "archive_bytes": 42,
    }))?;
    job.record_submission(request, 1.0)?;
    let review: ReviewId = "c".repeat(64).parse()?;
    job.awaiting(review.clone())?;
    job.approved(&review)?;
    Ok(job)
}
