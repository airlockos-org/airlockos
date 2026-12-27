//! Own one detached job from the queued record to a durable result.
//! Only the deployment dispatcher may confirm an apply before lease release.
use crate::{
    Error, Result,
    deployment::{self, Completion},
    protected::Preparation,
    records::{self, JobSnapshot},
    require,
    review::Review,
};
use airlock_machine_core::controller_job::Outcome;
use airlock_nix_core::{
    identity::JobId,
    job::{JobStatus, StopReason},
    runtime::progress,
    state::{OperationKind, OperationLock, StateStore},
};
use std::{
    thread,
    time::{Duration, Instant},
};

pub(crate) fn run(id: JobId) -> Result<u8> {
    let store = records::initialize()?;
    let mut lock = acquire(&store, &id)?;
    let mut job = records::job(&id)?;
    require(
        job.status() == JobStatus::Queued,
        "controller job has already been started",
    )?;

    let progress_directory = records::root()?.join("progress").join(id.as_str());
    let _recording = match progress::record_to(&progress_directory) {
        Ok(recording) => Some(recording),
        Err(error) => {
            eprintln!("progress recording unavailable: {error}");
            None
        }
    };

    if let Err(error) = progress::phase("request", || execute(&store, &mut job, &mut lock)) {
        record_worker_error(&store, &mut job, &error)?;
        return Err(error);
    }
    lock.update_phase(job.status().as_str().into())?;
    Ok(0)
}

/// The submitter can still hold exclusion while systemd starts this worker.
fn acquire(store: &StateStore, id: &JobId) -> Result<OperationLock> {
    let owner = records::owner(
        "Controller review",
        "Review and build a submitted configuration",
        OperationKind::Review,
    )?
    .with_job(id.clone());
    let key = records::operation_key()?;
    let start = Instant::now();
    loop {
        match store.try_operation(&key, owner.clone()) {
            Ok(lock) => return Ok(lock),
            Err(airlock_nix_core::Error::Busy { .. })
                if start.elapsed() < Duration::from_secs(30) =>
            {
                thread::sleep(Duration::from_millis(100))
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn execute(store: &StateStore, job: &mut JobSnapshot, lock: &mut OperationLock) -> Result<()> {
    let header = job
        .request()
        .cloned()
        .ok_or_else(|| Error::Message("job request missing".into()))?;
    header.candidate()?;

    let grant = progress::phase("awaiting_source_approval", || {
        let review = Review::begin(&header)?;
        job.awaiting(review.id().clone())?;
        records::save_job(store, job)?;
        lock.update_phase("awaiting_approval".into())?;
        review.authorize(store)
    })?;
    job.approved(grant.id())?;
    records::save_job(store, job)?;
    lock.update_phase("building".into())?;

    let preparation = progress::phase("acquiring_preparation", || Preparation::start(&grant))?;
    let outcome = deployment::execute(store, &grant, lock, job);

    finish_preparation(store, job, outcome, || preparation.finish())
}

/// Always release the lease. Preserve a primary operation failure when both
/// fail, and only commit local plan/build results after acknowledged release.
fn finish_preparation(
    store: &StateStore,
    job: &mut JobSnapshot,
    outcome: Result<Completion>,
    release: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let released = release();
    let completion = outcome?;
    released.map_err(|error| Error::Message(format!("preparation release failed: {error}")))?;
    let result = match completion {
        Completion::Built(value) => Outcome::Built(*value),
        Completion::Prepared(value) => Outcome::Prepared(*value),
        Completion::HandedOff => {
            return require(
                job.status() == JobStatus::DeploymentStarted && job.result().is_some(),
                "deployment handoff missing its checked receipt",
            );
        }
    };
    job.finish_with_result(result)?;
    records::save_job(store, job)
}

fn stop_reason(error: &Error) -> StopReason {
    use airlock_nix_core::Error as Core;
    match error {
        Error::Stopped(reason) => *reason,
        Error::Core(Core::StaleReview) => StopReason::StaleReview,
        Error::Core(Core::ScopeExceeded { .. } | Core::RebootNotApproved) => {
            StopReason::ScopeExceeded
        }
        // Dom0 prefixes its protected review errors with stable denial codes.
        Error::Remote { message, .. } if message.contains("scope_exceeded") => {
            StopReason::ScopeExceeded
        }
        Error::Remote { message, .. } if message.contains("stale_review") => {
            StopReason::StaleReview
        }
        _ => StopReason::Failed,
    }
}

/// Controller diagnostics cannot retract an acknowledged deployment.
fn record_worker_error(store: &StateStore, job: &mut JobSnapshot, error: &Error) -> Result<()> {
    if job.status().is_active() {
        job.stop(stop_reason(error))?;
    }
    let control_error = match error {
        Error::Remote { details, .. } => Some((**details).clone()),
        _ => None,
    };
    job.record_failure(error.to_string(), control_error);
    records::save_job(store, job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::approved_apply;
    use airlock_nix_core::job::Handoff;
    use serde_json::json;

    #[test]
    fn preparation_finishes_only_after_lease_acknowledgement() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = crate::fixtures::approved(crate::protocol::Action::MachinePrepare)?;
        let planned = || -> Result<Completion> {
            let plan = serde_json::from_value(
                json!({"plan":airlock_machine_core::model::Plan::default()}),
            )?;
            Ok(Completion::Prepared(Box::new(plan)))
        };
        let result = finish_preparation(&store, &mut job, planned(), || {
            Err(Error::Message("no acknowledgement".into()))
        });
        assert!(result.is_err());
        assert_eq!(job.status(), JobStatus::Building);
        assert!(job.result().is_none());

        finish_preparation(&store, &mut job, planned(), || Ok(()))?;
        let record = store.record::<JobSnapshot>(
            records::key(&records::job_key(job.request_id()))?,
            records::LIMIT,
        )?;
        let snapshot = record.read()?;
        let saved = snapshot.value().unwrap();
        assert_eq!(saved.status(), JobStatus::Prepared);
        let wire = serde_json::to_value(saved)?;
        assert_eq!(wire["status"], "prepared");
        assert!(wire["result"]["plan"].is_object());
        assert!(saved.handoff().is_none());
        assert!(matches!(saved.result(), Some(Outcome::Prepared(_))));
        Ok(())
    }

    #[test]
    fn cleanup_is_required_even_after_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        let mut released = false;
        let error = finish_preparation(
            &store,
            &mut job,
            Err(Error::Core(airlock_nix_core::Error::RebootNotApproved)),
            || {
                released = true;
                Err(Error::Message("secondary failure".into()))
            },
        )
        .unwrap_err();
        assert!(released);
        record_worker_error(&store, &mut job, &error)?;
        assert_eq!(job.status(), JobStatus::ScopeExceeded);
        Ok(())
    }

    #[test]
    fn missing_receipt_cannot_finish_an_apply() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        job.begin_handoff()?;
        assert!(
            finish_preparation(&store, &mut job, Ok(Completion::HandedOff), || Ok(())).is_err()
        );
        assert!(job.needs_reconciliation());
        Ok(())
    }

    /// The durable receipt precedes cleanup and survives its failure diagnostic.
    #[test]
    fn release_failure_preserves_started_job() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        job.begin_handoff()?;
        let record = store.record::<JobSnapshot>(
            records::key(&records::job_key(job.request_id()))?,
            records::LIMIT,
        )?;
        let unit = "airlock-machine-deploy-123-456";
        let started = Outcome::Started(serde_json::from_value(json!({
            "unit": unit, "plan": airlock_machine_core::model::Plan::default(),
        }))?);
        job.finish_with_result(started)?;
        records::save_job(&store, &mut job)?;
        let error = finish_preparation(&store, &mut job, Ok(Completion::HandedOff), || {
            assert_eq!(
                record.read()?.value().unwrap().status(),
                JobStatus::DeploymentStarted
            );
            Err(Error::Message("lost acknowledgement".into()))
        })
        .expect_err("release failed");
        record_worker_error(&store, &mut job, &error)?;

        let snapshot = record.read()?;
        let saved = snapshot.value().unwrap();
        assert_eq!(saved.status(), JobStatus::DeploymentStarted);
        assert_eq!(saved.handoff(), Some(Handoff::Confirmed));
        assert_eq!(serde_json::to_value(saved)?["result"]["unit"], unit);
        let mut missing_receipt = serde_json::to_value(saved)?;
        missing_receipt["result"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<JobSnapshot>(missing_receipt).is_err());
        assert!(
            saved
                .failure_message()
                .unwrap()
                .contains("lost acknowledgement")
        );
        Ok(())
    }
}
