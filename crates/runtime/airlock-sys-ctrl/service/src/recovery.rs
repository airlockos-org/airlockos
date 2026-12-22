//! Read-only interruption detection and the checks required before restarting work.
//! An observed failure never replaces the worker's durable record.
use crate::{
    Error, Result, now,
    process::{self, user_command},
    protected::deployment_status,
    protocol::{self, Header},
    records::{self, JobSnapshot},
    repo, require, review,
};
use airlock_machine_core::{
    controller_job::{JobObservation, JobStatusReply},
    model::{ApprovalStatus, ReviewStatus},
};
use airlock_nix_core::{
    identity::JobId,
    job::{JobStatus, StopReason},
    state::StateStore,
};
use std::time::Duration;

fn worker_alive(id: &JobId) -> Result<bool> {
    let result = process::run(
        user_command("systemctl").args([
            "--user",
            "is-active",
            "--quiet",
            &format!("airlock-review-{id}.service"),
        ]),
        None,
        Some(Duration::from_secs(5)),
    )?;
    match result.status.code() {
        Some(0) => Ok(true),
        Some(3 | 4) => Ok(false),
        _ => Err(Error::Message(
            "could not determine controller worker liveness".into(),
        )),
    }
}

/// Allow the transient unit time to start. After a negative probe, reread the
/// worker's snapshot so that a racing approval or completion wins.
fn observe_worker(
    job: &JobSnapshot,
    time: f64,
    alive: impl FnOnce() -> Result<bool>,
    reload: impl FnOnce() -> Result<JobSnapshot>,
) -> Result<Option<JobSnapshot>> {
    let updated = job
        .updated_at()
        .or_else(|| job.created_at())
        .unwrap_or(time);
    if !job.status().is_active() || time - updated <= 10.0 || alive()? {
        return Ok(None);
    }
    let latest = reload()?;
    if !latest.same_active_snapshot(job) {
        return Ok(Some(latest));
    }
    let reason = if latest.status() == JobStatus::AwaitingApproval {
        StopReason::Cancelled
    } else {
        StopReason::Failed
    };
    Ok(Some(latest.observed_interruption(
        reason,
        "Controller worker was interrupted; observation grants no approval".into(),
    )?))
}

fn interruption(job: &JobSnapshot) -> Result<Option<JobSnapshot>> {
    let id = job.request_id();
    observe_worker(job, now(), || worker_alive(id), || records::job(id))
}

pub(crate) fn submission(id: &JobId) -> Result<JobSnapshot> {
    let job = records::job(id)?;
    if job.decision().is_none()
        && let Some(current) = interruption(&job)?
    {
        return Ok(current);
    }
    Ok(job)
}

pub(crate) fn ensure_idle() -> Result<()> {
    for name in records::names("job-")? {
        let id: JobId = name.trim_start_matches("job-").parse()?;
        let job = records::job(&id)?;
        let current = interruption(&job)?.unwrap_or(job);
        require(
            !current.status().is_active(),
            &format!(
                "controller request {id} is {phase}; finish it before submitting another",
                phase = current.status().as_str()
            ),
        )?;
    }
    Ok(())
}

pub(crate) fn retry_request(previous_id: &JobId) -> Result<Header> {
    let previous = records::job(previous_id)?;
    require(
        previous.status() == JobStatus::Failed && previous.decision().is_some(),
        "only a failed approved request can be retried",
    )?;
    require(
        !worker_alive(previous_id)?,
        "previous worker is still active",
    )?;

    let header = previous
        .request()
        .ok_or_else(|| Error::Message("job request missing".into()))?;
    header.candidate()?;
    require(
        protocol::identity(&repo())? == header.source(),
        "controller source changed since the failed request",
    )?;

    let authorization = previous
        .authorization_id()
        .ok_or_else(|| Error::Message("approved job has no authorization".into()))?;
    check_retry_handoff(&previous, || deployment_status(authorization))?;

    review::check_retry(authorization, header)?;

    Ok(header.clone())
}

/// The detached worker can start before it publishes intent. An unused approval
/// and an empty current journal therefore cannot disprove an earlier dispatch.
fn check_retry_handoff(
    job: &JobSnapshot,
    observe: impl FnOnce() -> Result<ReviewStatus>,
) -> Result<()> {
    if !job.needs_reconciliation() {
        return Ok(());
    }

    let latest = observe()?;
    if let Some(phase) = latest.deployment_phase {
        return Err(Error::Message(format!(
            "dom0 recorded deployment phase {phase:?} for this review. Check machine status before recovery"
        )));
    }
    if latest.approval.status == ApprovalStatus::DeploymentStarted
        || latest.approval.deployment_operation.is_some()
    {
        return Err(Error::Message(
            "dom0 already started deployment for this review. Check machine status".into(),
        ));
    }

    Err(Error::Message(
        "apply handoff remains uncertain. Check dom0 before resubmitting".into(),
    ))
}

pub(crate) fn status(id: &JobId) -> Result<JobStatusReply> {
    let mut job = records::job(id)?;
    let mut observation = JobObservation::default();
    let store = StateStore::open(&records::root()?)?;
    let directory = records::root()?.join("progress").join(id.as_str());
    match airlock_nix_core::runtime::progress::status(&directory) {
        Ok(Some(progress)) => observation.progress = Some(progress),
        Ok(None) => (),
        Err(error) => observation.progress_error = Some(error.to_string()),
    }
    observation.controller_lock = Some(store.operation_status(&records::operation_key()?)?);

    let was_building = job.status() == JobStatus::Building;
    match interruption(&job) {
        Ok(Some(current)) => job = current,
        Err(error) => observation.observation_error = Some(error.to_string()),
        Ok(None) => (),
    }

    if (was_building
        || matches!(
            job.status(),
            JobStatus::Building | JobStatus::DeploymentStarted
        )
        || job.needs_reconciliation())
        && let Some(auth) = job.authorization_id()
    {
        match deployment_status(auth) {
            Ok(latest) => {
                observation.lock = Some(latest.lock.clone());
                if let Some(progress) = [
                    latest.progress.as_ref(),
                    latest.preparation_progress.as_ref(),
                    latest.build_progress.as_ref(),
                ]
                .into_iter()
                .flatten()
                .max_by(|left, right| left.last_progress_at.total_cmp(&right.last_progress_at))
                {
                    observation.deployment_progress = Some(progress.clone());
                }
                if let Some(phase) = latest.deployment_phase {
                    observation.deployment_phase = Some(phase);
                }
                observation.deployment_observation = Some(latest);
            }
            Err(error) => {
                observation.observation_error = Some(error.to_string());
            }
        }
    }

    Ok(JobStatusReply { job, observation })
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_nix_core::identity::ReviewId;
    use serde_json::json;

    /// Exercise the real job transitions up to the last point before dispatch.
    fn approved_apply() -> Result<JobSnapshot> {
        let mut job = JobSnapshot::queued("1".repeat(32).parse()?);
        let request = serde_json::from_value(json!({
            "schema": "airlock.sys-ctrl-guest-request.v1",
            "action": "machine-apply", "revision": "a".repeat(40),
            "lock_hash": "b".repeat(64), "archive_bytes": 42,
        }))?;
        job.record_submission(request, 1.0)?;
        let review: ReviewId = "c".repeat(64).parse()?;
        job.awaiting(review.clone())?;
        job.approved(&review)?;
        Ok(job)
    }

    #[test]
    fn liveness_probe_cannot_cancel_a_racing_approval() -> Result<()> {
        let approved = approved_apply()?;
        let mut pending = JobSnapshot::queued(approved.request_id().clone());
        pending.record_submission(approved.request().unwrap().clone(), 1.0)?;
        pending.awaiting(approved.authorization_id().unwrap().clone())?;

        assert!(observe_worker(&pending, 11.0, || panic!("startup grace"), || panic!())?.is_none());
        assert!(
            observe_worker(
                &pending,
                12.0,
                || Err(Error::Message("systemd unavailable".into())),
                || panic!()
            )
            .is_err()
        );
        let observed = observe_worker(&pending, 12.0, || Ok(false), || Ok(approved))?.unwrap();
        assert_eq!(observed.status(), JobStatus::Building);
        let interrupted = observe_worker(
            &pending,
            12.0,
            || Ok(false),
            || Ok(serde_json::from_value(serde_json::to_value(&pending)?)?),
        )?
        .unwrap();
        assert_eq!(interrupted.status(), JobStatus::Cancelled);
        assert_eq!(pending.status(), JobStatus::AwaitingApproval);
        Ok(())
    }

    /// An approved review can still look idle before the detached unit writes its journal.
    #[test]
    fn lost_reply_blocks_retry_even_before_intent_is_visible() -> Result<()> {
        let mut early = approved_apply()?;
        early.stop(StopReason::Failed)?;
        check_retry_handoff(&early, || panic!("no RPC was attempted"))?;

        let mut job = approved_apply()?;
        job.begin_handoff()?;
        assert!(job.begin_handoff().is_err());
        job.stop(StopReason::Failed)?;
        let saved: JobSnapshot = serde_json::from_slice(&serde_json::to_vec(&job)?)?;
        let mut legacy = serde_json::to_value(&saved)?;
        legacy.as_object_mut().unwrap().remove("handoff");
        assert!(serde_json::from_value::<JobSnapshot>(legacy)?.needs_reconciliation());

        let observation = json!({
            "request_id": "c".repeat(64), "status": "approved", "lock": null,
            "binding": {"revision": "a".repeat(40), "lock_hash": "b".repeat(64), "family": "machine"},
            "baseline_state": "d".repeat(64),
            "scope": {"allowed_vms": ["usr-home"], "allow_reboot": false},
        });
        let error =
            check_retry_handoff(&saved, || Ok(serde_json::from_value(observation.clone())?))
                .unwrap_err();
        assert!(error.to_string().contains("uncertain"));
        let mut status: ReviewStatus = serde_json::from_value(observation)?;
        assert!(check_retry_handoff(&saved, || Err(Error::Message("offline".into()))).is_err());
        status.deployment_phase = Some(airlock_machine_core::model::Phase::Starting);
        let error = check_retry_handoff(&saved, || Ok(status)).unwrap_err();
        assert!(error.to_string().contains("Starting"));
        Ok(())
    }
}
