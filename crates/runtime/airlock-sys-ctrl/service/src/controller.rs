use super::records::JobSnapshot;
use super::{
    Error, Result, build, emit, now, process,
    protocol::{self, Header},
    records, report, require,
};
use crate::{
    process::user_command,
    protected::{Preparation, deployment_status},
    repo,
    review::{self, Review},
};
use airlock_machine_core::controller_job::{JobObservation, JobStatusReply};
use airlock_machine_core::model::{ApprovalStatus, ReviewStatus};
use airlock_nix_core::{
    identity::*,
    job::{JobStatus, JobStatusRequest, StopReason},
    state::{OperationKind, OperationLock, StateStore},
};
use clap::{Parser, Subcommand};

use std::{
    fs::File,
    io::Seek,
    process::{Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(
    name = "airlock-sys-ctrl-service",
    version,
    about = "Airlock system services for sys-ctrl"
)]
struct Args {
    // Requested subcommand and its validated command-line arguments.
    #[command(subcommand)]
    command: ControllerCommand,
}

#[derive(Subcommand)]
enum ControllerCommand {
    Serve,
    Work {
        // Correlation identity used to associate requests, decisions and status replies.
        request_id: JobId,
    },
    /// Retry a failed approved request, preserving the original record.
    Retry {
        // Correlation identity used to associate requests, decisions and status replies.
        request_id: JobId,
    },
    Observe,
    ReviewStatusServe,
}

/// Run the sys-ctrl command selected by process arguments and report JSON feedback.
///
/// Serving, working and observing retain their existing Qubes admission boundaries;
/// this entry point adds no dom0 authority. Clap handles help and invalid arguments.
pub(crate) fn main() -> ExitCode {
    report(run(Args::parse().command))
}

fn run(command: ControllerCommand) -> Result<u8> {
    match command {
        ControllerCommand::Serve => serve(),
        ControllerCommand::Work { request_id } => work(request_id),
        ControllerCommand::Retry { request_id } => retry(request_id),
        ControllerCommand::Observe => observe(),
        ControllerCommand::ReviewStatusServe => {
            require(
                std::env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("usr-assistant"),
                "only usr-assistant may query review feedback",
            )?;
            let request: JobStatusRequest = crate::upload::Upload::new().header()?;
            emit(&status(&request.request_id, true)?)?;
            Ok(0)
        }
    }
}

fn operation_key() -> Result<airlock_nix_core::state::ResourceKey> {
    records::key("controller")
}

fn acquire(store: &StateStore, id: Option<&JobId>) -> Result<OperationLock> {
    let owner = records::owner(
        if id.is_some() {
            "Controller review"
        } else {
            "Source submission"
        },
        if id.is_some() {
            "Review and build a submitted configuration"
        } else {
            "Validate and import proposed machine configuration"
        },
        if id.is_some() {
            OperationKind::Review
        } else {
            OperationKind::SourceImport
        },
    )?;
    Ok(store.try_operation(
        &operation_key()?,
        if let Some(id) = id {
            owner.with_job(id.clone())
        } else {
            owner
        },
    )?)
}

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

fn ensure_idle() -> Result<()> {
    for name in records::names("job-")? {
        let id: JobId = name.trim_start_matches("job-").parse()?;
        let job = records::job(&id)?;
        if job.status().is_active() {
            let age = now()
                - job
                    .updated_at()
                    .or_else(|| job.created_at())
                    .unwrap_or(now());
            require(
                age > 10.0 && !worker_alive(&id)?,
                &format!(
                    "controller request {id} is {}; finish it before submitting another",
                    job.status().as_str()
                ),
            )?;
        }
    }

    Ok(())
}

fn serve() -> Result<u8> {
    let caller = std::env::var("QREXEC_REMOTE_DOMAIN").unwrap_or_default();
    require(
        caller == "usr-assistant",
        "only usr-assistant may submit candidates",
    )?;

    let store = records::initialize()?;
    let lock = acquire(&store, None)?;
    ensure_idle()?;

    let mut upload = crate::upload::Upload::new();
    let header: Header = upload.header()?;
    header.candidate()?;

    let mut archive = upload.archive(header.archive_bytes)?;
    lock.check_path()?;

    let candidate = format!("source-{}", header.revision);
    let archive_path = records::root()?.join(format!("{candidate}.tar.gz"));
    let mut saved = tempfile::NamedTempFile::new_in(records::root()?)?;
    std::io::copy(&mut archive, &mut saved)?;
    saved.as_file().sync_all()?;
    saved.persist(&archive_path).map_err(|e| e.error)?;
    File::open(records::root()?)?.sync_all()?;
    records::save(&store, &candidate, &header)?;

    archive.rewind()?;
    let mut child = process::OwnedChild(
        Command::new("airlock-usr-assistant-machine-source")
            .args([
                "import",
                "--revision",
                header.revision.as_str(),
                "--lock-hash",
                header.lock_hash.as_str(),
            ])
            .stdin(Stdio::from(archive))
            .stdout(Stdio::null())
            .spawn()?,
    );
    require(
        child.0.wait()?.success(),
        "source importer failed; no build was started",
    )?;
    require(
        protocol::identity(&repo())? == header.source(),
        "controller checkout differs from submitted source",
    )?;

    lock.check_path()?;
    let id = start_job(&store, &header, None)?;
    drop(lock);
    wait(&id)
}

fn start_job(store: &StateStore, header: &Header, retry_of: Option<&JobId>) -> Result<JobId> {
    let mut random = [0; 16];
    use std::io::Read;
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let id: JobId = random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .parse()?;

    let mut job = JobSnapshot::queued(id.clone());
    if let Some(previous) = retry_of {
        job.record_retry(previous.clone());
    }
    job.record_submission(header.clone(), now())?;
    records::save_job(store, &mut job)?;

    let exe = std::env::current_exe()?;
    let result = process::run(
        user_command("systemd-run")
            .args([
                "--user",
                "--collect",
                &format!("--unit=airlock-review-{id}"),
                "--property=Type=exec",
            ])
            .arg(format!(
                "--setenv=PATH={}",
                std::env::var("PATH").unwrap_or_default()
            ))
            // systemd starts the raw executable outside its installed wrapper.
            // Copy only the wrapper's artifact-store settings into that worker.
            .args([
                "--setenv=AIRLOCK_ARTIFACT_PHYSICAL_STORE",
                "--setenv=AIRLOCK_ARTIFACT_NIX",
            ])
            .arg(exe)
            .args(["work", id.as_str()]),
        None,
        Some(Duration::from_secs(10)),
    );
    if let Err(error) = result.and_then(|r| r.checked("start controller worker")) {
        job.stop(StopReason::Failed)?;
        job.record_failure(error.to_string(), None);
        records::save_job(store, &mut job)?;
    }

    Ok(id)
}

fn retry(previous_id: JobId) -> Result<u8> {
    let store = records::initialize()?;
    let owner = records::owner(
        "Controller retry",
        "Retry failed work after checking source and protected approval",
        OperationKind::Review,
    )?
    .with_job(previous_id.clone());
    let lock = store.try_operation(&operation_key()?, owner)?;
    ensure_idle()?;

    let previous = records::job(&previous_id)?;
    require(
        previous.status() == JobStatus::Failed && previous.decision().is_some(),
        "only a failed approved request can be retried",
    )?;
    require(
        !worker_alive(&previous_id)?,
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

    lock.check_path()?;
    let id = start_job(&store, header, Some(&previous_id))?;
    drop(lock);
    wait(&id)
}

fn wait(id: &JobId) -> Result<u8> {
    let mut previous = None;
    loop {
        let job = records::job(id)?;
        let feedback = job.submission_feedback();
        if job.decision().is_none()
            && job.status().is_active()
            && now() - job.updated_at().unwrap_or(now()) > 10.0
            && !worker_alive(id)?
        {
            // Do not rewrite the interrupted worker's durable record.
            let latest = records::job(id)?;
            if !latest.same_active_snapshot(&job) {
                continue;
            }
            let reason = if job.status() == JobStatus::AwaitingApproval {
                StopReason::Cancelled
            } else {
                StopReason::Failed
            };
            emit(&job.interrupted_submission_reply(
                reason,
                "Controller job was interrupted; reconnecting grants no approval",
            ))?;
            return Ok(reason.exit_code());
        }

        if previous != Some(feedback) {
            emit(&job.submission_reply())?;
            previous = Some(feedback);
        }
        if let Some(code) = feedback.exit_code() {
            return Ok(code);
        }

        thread::sleep(Duration::from_millis(400));
    }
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

/// Persist a confirmed handoff before closing the independent preparation lease.
/// Always attempt release, retaining the primary error if both operations fail.
fn finish_preparation(
    store: &StateStore,
    job: &mut JobSnapshot,
    outcome: Result<build::Outcome>,
    release: impl FnOnce() -> Result<()>,
) -> Result<Option<build::Outcome>> {
    let pending = outcome.and_then(|payload| {
        if matches!(payload, build::Outcome::Started(_)) {
            job.finish_with_result(payload)?;
            records::save_job(store, job)?;
            Ok(None)
        } else {
            Ok(Some(payload))
        }
    });
    let released = release();
    let payload = pending?;
    released.map_err(|error| Error::Message(format!("preparation release failed: {error}")))?;
    Ok(payload)
}

/// Controller diagnostics cannot retract an acknowledged deployment.
fn record_worker_error(store: &StateStore, job: &mut JobSnapshot, error: &Error) -> Result<()> {
    if job.status() != JobStatus::DeploymentStarted {
        let reason = match error {
            Error::Stopped(reason) => *reason,
            Error::Core(airlock_nix_core::Error::StaleReview) => StopReason::StaleReview,
            _ => {
                let detail = error.to_string();
                if detail.contains("scope_exceeded") {
                    StopReason::ScopeExceeded
                } else if detail.contains("stale_review") {
                    StopReason::StaleReview
                } else {
                    StopReason::Failed
                }
            }
        };

        job.stop(reason)?;
    }
    let control_error = match error {
        Error::Remote { details, .. } => Some((**details).clone()),
        _ => None,
    };
    job.record_failure(error.to_string(), control_error);
    records::save_job(store, job)
}

fn work(id: JobId) -> Result<u8> {
    let store = records::initialize()?;
    let start = Instant::now();
    let mut lock = loop {
        match acquire(&store, Some(&id)) {
            Ok(lock) => break lock,
            Err(Error::Core(airlock_nix_core::Error::Busy { .. }))
                if start.elapsed() < Duration::from_secs(30) =>
            {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e),
        }
    };

    let mut job = records::job(&id)?;
    require(
        job.status() == JobStatus::Queued,
        "controller job has already been started",
    )?;

    let header = job
        .request()
        .cloned()
        .ok_or_else(|| Error::Message("job request missing".into()))?;
    header.candidate()?;

    let progress_directory = records::root()?.join("progress").join(id.as_str());
    let _recording = match airlock_nix_core::runtime::progress::record_to(&progress_directory) {
        Ok(recording) => Some(recording),
        Err(error) => {
            eprintln!("progress recording unavailable: {error}");
            None
        }
    };
    let result = airlock_nix_core::runtime::progress::phase("request", || {
        let grant = airlock_nix_core::runtime::progress::phase("awaiting_source_approval", || {
            let review = Review::begin(&header)?;
            job.awaiting(review.id().clone())?;
            records::save_job(&store, &mut job)?;
            lock.update_phase("awaiting_approval".into())?;
            review.authorize(&store)
        })?;
        job.approved(grant.id())?;
        records::save_job(&store, &mut job)?;
        lock.update_phase("building".into())?;

        let preparation =
            airlock_nix_core::runtime::progress::phase("acquiring_preparation", || {
                Preparation::start(&grant)
            })?;
        let outcome = build::execute(&store, &grant, &lock, &mut job);
        finish_preparation(&store, &mut job, outcome, || preparation.finish())
    });

    match result {
        Ok(pending) => {
            if let Some(payload) = pending {
                job.finish_with_result(payload)?;
                records::save_job(&store, &mut job)?;
            }
            lock.update_phase(job.status().as_str().into())?;
            Ok(0)
        }
        Err(error) => {
            record_worker_error(&store, &mut job, &error)?;
            Err(error)
        }
    }
}

fn status(id: &JobId, refresh: bool) -> Result<JobStatusReply> {
    let mut job = records::job(id)?;
    let mut observation = JobObservation::default();
    let store = StateStore::open(&records::root()?)?;
    let directory = records::root()?.join("progress").join(id.as_str());
    match airlock_nix_core::runtime::progress::status(&directory) {
        Ok(Some(progress)) => observation.progress = Some(progress),
        Ok(None) => (),
        Err(error) => observation.progress_error = Some(error.to_string()),
    }
    observation.controller_lock = Some(store.operation_status(&operation_key()?)?);

    if refresh
        && (matches!(
            job.status(),
            JobStatus::Building | JobStatus::DeploymentStarted
        ) || job.needs_reconciliation())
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

    if job.status().is_active() && now() - job.updated_at().unwrap_or(now()) > 10.0 {
        match worker_alive(id) {
            Ok(false) => {
                let current = records::job(id)?;
                if !current.same_active_snapshot(&job) {
                    return status(id, false);
                }
                let reason =
                    if job.decision().is_none() && job.status() == JobStatus::AwaitingApproval {
                        StopReason::Cancelled
                    } else {
                        StopReason::Failed
                    };
                job = job.observed_interruption(
                    reason,
                    "Controller worker was interrupted; no approval granted by observation".into(),
                )?;
            }
            Err(error) => observation.observation_error = Some(error.to_string()),
            Ok(true) => (),
        }
    }

    Ok(JobStatusReply { job, observation })
}

fn observe() -> Result<u8> {
    let status = process::machine_status()?;

    let store = records::initialize()?;
    records::save(&store, "observed", &status)?;
    if let Some(revision) = status.revision.as_ref() {
        records::save(&store, &format!("outcome-{revision}"), &status)?;
    }
    if status.selection_is_current() {
        records::save(&store, "current", &status)?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_nix_core::job::Handoff;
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
        let started = build::Outcome::Started(serde_json::from_value(json!({
            "unit": unit, "plan": airlock_machine_core::model::Plan::default(),
        }))?);
        let error = finish_preparation(&store, &mut job, Ok(started), || {
            assert_eq!(
                record.read()?.value().unwrap().status(),
                JobStatus::DeploymentStarted
            );
            Err(Error::Message("lost acknowledgement".into()))
        })
        .err()
        .expect("release failed");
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
