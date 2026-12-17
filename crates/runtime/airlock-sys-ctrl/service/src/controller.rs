use super::records::JobSnapshot;
use super::{
    Error, Result, build, decode, emit, now, process,
    protocol::{self, Header},
    records, report, require,
};
use airlock_machine_core::controller_job::{JobObservation, JobStatusReply};
use airlock_machine_core::model::{
    ApprovalRecord, ApprovalStatus, MachineFailureStatus, PreparationReply, ReviewControl,
    ReviewFamily, ReviewStatus, ReviewTarget,
};
use airlock_nix_core::{
    identity::*,
    job::{Handoff, JobStatus, JobStatusRequest, StopReason},
    review::{
        ApprovedChange, CandidateIdentity, Decision, DeploymentTarget, PendingReview,
        ReviewObservation, ReviewOutcome, ReviewRequest, ReviewResponse,
    },
    state::{OperationKind, OperationLock, StateStore},
};
use clap::{Parser, Subcommand};
use serde::de::DeserializeOwned;
use std::{
    fs::File,
    io::Seek,
    path::PathBuf,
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

fn repo() -> PathBuf {
    PathBuf::from("/home/user/dev/airlockos-machine")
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

fn user_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    let uid = rustix::process::getuid().as_raw();
    let runtime = format!("/run/user/{uid}");
    cmd.env("XDG_RUNTIME_DIR", &runtime).env(
        "DBUS_SESSION_BUS_ADDRESS",
        format!("unix:path={runtime}/bus"),
    );
    cmd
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

    let checked = checked_approval(authorization, header)?;
    review_observation(&checked, header)?;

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

fn control<T: DeserializeOwned>(request: &ReviewControl) -> Result<T> {
    let started = std::time::Instant::now();
    let mut waiting = None;
    loop {
        match airlock_nix_core::runtime::process::rpc_decoded(
            "airlock.Ctrl.ReviewControl",
            request,
            Some(Duration::from_secs(10)),
        ) {
            Err(Error::Remote { details, .. })
                if details
                    .process_reply::<MachineFailureStatus>()
                    .is_some_and(|status| status.maintenance_is_busy())
                    && started.elapsed() < Duration::from_secs(900) =>
            {
                waiting.get_or_insert_with(|| {
                    airlock_nix_core::runtime::progress::Span::start("waiting_for_maintenance")
                });
                thread::sleep(Duration::from_secs(1));
            }
            result => {
                if let Some(waiting) = waiting {
                    waiting.complete();
                }
                return result;
            }
        }
    }
}

/// Own the existing authenticated control channel while a reviewed build is active.
/// Closing it releases dom0's shared preparation lock even after controller death.
struct Preparation {
    // The guarded qrexec child owns both pipe ends until release is acknowledged.
    child: process::OwnedChild,
    // Review that must match both ends of the lease.
    review: ReviewId,
    // Retain the response pipe so normal release cannot cause SIGPIPE in dom0.
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl Preparation {
    /// Wait for earlier maintenance, then require protected source authentication.
    fn start(grant: &Grant) -> Result<Self> {
        use std::process::{Command, Stdio};
        let mut child = process::OwnedChild(
            Command::new("qrexec-client-vm")
                .args(["dom0", "airlock.Ctrl.ReviewControl"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        airlock_nix_core::artifact::write_message(
            child
                .0
                .stdin
                .as_mut()
                .ok_or_else(|| Error::Message("preparation stdin unavailable".into()))?,
            &ReviewControl::Preparation {
                request_id: grant.id.clone(),
                revision: grant.header.revision.clone(),
                lock_hash: grant.header.lock_hash.clone(),
            },
        )
        .map_err(|error| Error::Message(error.to_string()))?;
        let mut output = std::io::BufReader::new(
            child
                .0
                .stdout
                .take()
                .ok_or_else(|| Error::Message("preparation stdout unavailable".into()))?,
        );
        let ready: PreparationReply = airlock_nix_core::artifact::read_message(&mut output)
            .map_err(|error| Error::Message(error.to_string()))?;
        require(
            matches!(ready, PreparationReply::Preparing { request_id } if request_id == grant.id),
            "preparation lifetime was not authenticated",
        )?;
        Ok(Self {
            child,
            review: grant.id.clone(),
            output,
        })
    }

    /// Close the lease explicitly and check acknowledgement on the normal path.
    fn finish(mut self) -> Result<()> {
        drop(self.child.0.stdin.take());
        use std::io::Read;
        let mut bytes = Vec::new();
        self.output.by_ref().take(65537).read_to_end(&mut bytes)?;
        require(
            bytes.len() <= 65536,
            "preparation release exceeds response limit",
        )?;
        let released: PreparationReply = decode(&bytes)?;
        require(
            matches!(released, PreparationReply::Released { request_id } if request_id == self.review)
                && self.child.0.wait()?.success(),
            "preparation lifetime release failed",
        )
    }
}

/// Reuse the protected reply type for each successful review operation.
fn approval_record(request: &ReviewControl) -> Result<ApprovalRecord> {
    control(request)
}

/// Require the protected approval to match the source and request being checked.
fn checked_approval(id: &ReviewId, header: &Header) -> Result<ApprovalRecord> {
    let checked = approval_record(&ReviewControl::Check {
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
fn review_request(record: &ApprovalRecord) -> Result<ReviewRequest> {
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
    Ok(ReviewRequest::new(
        record.request_id.clone(),
        baseline,
        candidate,
        record.scope.clone(),
    ))
}

/// Bind the reply to the exact source and target the controller submitted.
fn review_observation(record: &ApprovalRecord, header: &Header) -> Result<ReviewObservation> {
    let request = review_request(record)?;
    let candidate = header.candidate()?;
    require(
        request.candidate() == &candidate,
        "protected review context differs from submitted source or target",
    )?;
    Ok(ReviewObservation {
        baseline: request.baseline().clone(),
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
    approval_record(&ReviewControl::Context {
        revision: header.revision.clone(),
        lock_hash: header.lock_hash.clone(),
        family,
        target: header.target.clone(),
    })
}

/// Source approval authenticated through dom0's protected ReviewControl service.
/// Builders require this private capability before evaluating submitted source.
pub(super) struct Grant {
    /// Protected review identity checked before each build or activation step.
    pub id: ReviewId,
    /// Original submitted source identity and requested operation.
    pub header: Header,
    /// Source approval checked against the protected ReviewControl reply.
    pub approval: Box<ApprovedChange>,
}

impl Grant {
    pub fn check(&self, lock: &OperationLock) -> Result<()> {
        lock.check_path()?;
        require(
            protocol::identity(&repo())? == self.header.source(),
            "controller source changed after review",
        )?;

        let checked = checked_approval(&self.id, &self.header)?;
        require(
            checked.scope == *self.approval.scope(),
            "protected approval is no longer valid",
        )?;

        self.approval
            .recheck(&review_observation(&checked, &self.header)?)?;
        Ok(())
    }
}

fn authorize(
    store: &StateStore,
    job: &mut JobSnapshot,
    header: &Header,
    lock: &mut OperationLock,
) -> Result<Grant> {
    let ctx = context(header)?;
    let observed = review_observation(&ctx, header)?;
    let request = review_request(&ctx)?;
    let pending = PendingReview::new(request.clone(), &observed)?;

    job.awaiting(ctx.request_id.clone())?;
    records::save_job(store, job)?;
    lock.update_phase("awaiting_approval".into())?;

    let (reply, latest) = if ctx.status == ApprovalStatus::AwaitingApproval {
        let name = format!("review-{}", ctx.request_id);
        records::save(store, &name, &request)?;

        let app = std::env::var("AIRLOCK_CTRL_BIN")
            .unwrap_or_else(|_| "/run/current-system/sw/bin/airlock-sys-ctrl-gui".into());
        let mut command = user_command(&app);
        let exported = process::run(
            user_command("systemctl").args(["--user", "show-environment"]),
            None,
            Some(Duration::from_secs(5)),
        )?
        .checked("read graphical environment")?;
        let mut display = false;
        for line in String::from_utf8_lossy(&exported).lines() {
            if let Some((key, value)) = line.split_once('=')
                && [
                    "DISPLAY",
                    "WAYLAND_DISPLAY",
                    "XAUTHORITY",
                    "XCURSOR_SIZE",
                    "GDK_SCALE",
                    "GDK_DPI_SCALE",
                ]
                .contains(&key)
            {
                command.env(key, value);
                if ["DISPLAY", "WAYLAND_DISPLAY"].contains(&key) && !value.is_empty() {
                    display = true;
                }
            }
        }
        require(
            display,
            "controller graphical session is unavailable; no build was started",
        )?;

        command
            .arg("--repo")
            .arg(repo())
            .args([
                "--base",
                request.baseline().as_str(),
                "--candidate",
                header.revision.as_str(),
                "--approval-request",
            ])
            .arg(records::record_path(&name)?);
        let reply: ReviewResponse =
            decode(&process::run(&mut command, None, None)?.checked("source review window")?)?;

        // Validate before sending anything to the protected decision service.
        let _ = pending.decide(reply.clone(), &observed)?;

        let latest = approval_record(&ReviewControl::Decide {
            request_id: ctx.request_id.clone(),
            decision: reply.decision,
            scope: reply.scope.clone(),
            review_fingerprint: reply.review_fingerprint.clone(),
        })?;
        (reply, latest)
    } else {
        if ctx.status != ApprovalStatus::Approved {
            return Err(stopped(ctx.status));
        }

        let reply = ReviewResponse {
            schema: airlock_nix_core::review::ResponseSchema::V1,
            request_id: ctx.request_id.clone(),
            revision: header.revision.clone(),
            lock_hash: header.lock_hash.clone(),
            review_fingerprint: ctx
                .review_fingerprint
                .clone()
                .ok_or_else(|| Error::Message("protected approval has no fingerprint".into()))?,
            decision: Decision::Approve,
            scope: ctx.scope.clone(),
        };
        (reply, ctx.clone())
    };

    if latest.status != ApprovalStatus::Approved {
        return Err(stopped(latest.status));
    }
    require(
        latest.request_id == ctx.request_id,
        "protected decision identity changed",
    )?;

    let current = review_observation(&latest, header)?;
    let pending = PendingReview::new(request, &observed)?;
    let ReviewOutcome::Approved(approved) = pending.decide(reply, &current)? else {
        return Err(Error::Message("no approval was granted".into()));
    };

    let grant = Grant {
        id: ctx.request_id,
        header: header.clone(),
        approval: approved,
    };
    Ok(grant)
}

fn stopped(status: ApprovalStatus) -> Error {
    Error::Stopped(match status {
        ApprovalStatus::Rejected => StopReason::Rejected,
        ApprovalStatus::Cancelled => StopReason::Cancelled,
        ApprovalStatus::ScopeExceeded => StopReason::ScopeExceeded,
        _ => StopReason::Failed,
    })
}

/// A failed controller job can outlive the apply RPC. Older approved applies lack
/// a dispatch marker, so their failures cannot establish non-delivery either.
fn needs_reconciliation(job: &JobSnapshot) -> bool {
    job.handoff() == Some(Handoff::Uncertain)
        || (job.handoff().is_none()
            && job.status() == JobStatus::Failed
            && job.decision().is_some()
            && job.request().is_none_or(|header| header.action.is_apply()))
}

fn deployment_status(auth: &ReviewId) -> Result<ReviewStatus> {
    let latest: ReviewStatus = control(&ReviewControl::Status {
        request_id: auth.clone(),
    })?;
    require(
        latest.approval.request_id == *auth,
        "review status belongs to a different job",
    )?;
    Ok(latest)
}

/// The detached worker can start before it publishes intent. An unused approval
/// and an empty current journal therefore cannot disprove an earlier dispatch.
fn check_retry_handoff(
    job: &JobSnapshot,
    observe: impl FnOnce() -> Result<ReviewStatus>,
) -> Result<()> {
    if !needs_reconciliation(job) {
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
        require(
            protocol::identity(&repo())? == header.source(),
            "controller source changed before review",
        )?;
        let grant = airlock_nix_core::runtime::progress::phase("awaiting_source_approval", || {
            authorize(&store, &mut job, &header, &mut lock)
        })?;
        job.approved(&grant.id)?;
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
        ) || needs_reconciliation(&job))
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
        assert!(needs_reconciliation(&serde_json::from_value(legacy)?));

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
