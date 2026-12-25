//! A qrexec channel carries a request, not authority to run an arbitrary command.
//! These receivers validate bounded messages, consult protected source approval,
//! and detach activation into systemd so restarting the caller cannot cancel it.

mod control;
mod worker;

/// Synchronous coordinator operations have no activation or arbitrary argv variant.
enum EngineAction<'a> {
    GuestPlan,
    ReviewControl,
    ReviewBind(&'a ReviewId, &'a ReleasePath),
    PrepareBuild,
    PrepareAdmission(&'a crate::model::StorePath),
    Bind(&'a crate::model::StorePath),
    PreparedCheck(&'a ReleasePath),
    Observe(control::Observed),
}

impl EngineAction<'_> {
    fn arguments(self) -> Vec<String> {
        match self {
            Self::GuestPlan => vec!["guest-plan".into(), "-".into()],
            Self::ReviewControl => vec!["review-control".into()],
            Self::ReviewBind(id, candidate) => {
                vec!["review-bind".into(), id.to_string(), candidate.to_string()]
            }
            Self::PrepareBuild => vec!["build-prepare".into()],
            Self::PrepareAdmission(release) => vec![
                "admission-prepare".into(),
                release.to_string(),
                "--caller".into(),
                "sys-ctrl".into(),
            ],
            Self::Bind(release) => vec!["machine-bind".into(), release.to_string(), "-".into()],
            Self::PreparedCheck(candidate) => vec!["prepared-check".into(), candidate.to_string()],
            Self::Observe(observation) => observation.arguments(),
        }
    }
}

/// The receiver chooses the coordinator after checking the route and release.
pub(crate) struct Engine<'a> {
    // Installed engine or admitted controller.
    program: &'a Path,
    // Protected machine state.
    state: &'a Path,
    // Only a synchronous request can use this channel.
    action: EngineAction<'a>,
}

impl<'a> Engine<'a> {
    pub(crate) fn command(self) -> (&'a Path, &'a Path, Vec<String>, bool) {
        let binding = matches!(self.action, EngineAction::Bind(_));
        (self.program, self.state, self.action.arguments(), binding)
    }
}

/// The detached worker can only apply the selected candidate.
pub(crate) struct Activation<'a> {
    // Controller selected by the receiver.
    program: &'a Path,
    // Machine state shared with the planning request.
    state: &'a Path,
    // Candidate from the acknowledged plan.
    candidate: &'a ReleasePath,
    // Required starting state and exact plan for every detached apply.
    expected: &'a BaselineFingerprint,
}

impl Activation<'_> {
    pub(crate) fn command(&self) -> (&Path, &Path, Vec<&str>) {
        let args = vec![
            "apply",
            self.candidate.as_str(),
            "--expected-state",
            self.expected.as_str(),
        ];
        (self.program, self.state, args)
    }
}

mod machine;

mod transfer;

mod build_cache;

use crate::{
    coordinator::approval::review_required,
    model::{
        ApprovalRecord, ApprovalStatus, MachineFailureKind, ReleasePath, ReviewControl,
        ReviewTarget,
    },
    process::ProtocolFailed,
};
use airlock_machine_core::model::{PlannedDeployment, StartedDeployment};
use airlock_nix_core::identity::BaselineFingerprint;
use airlock_nix_core::{
    identity::{GitRevision, LockHash, ReviewId},
    runtime::{process, protocol::deployment::DeploymentUnit},
    state::{LockHolder, OperationKind, OperationLock, OperationOwner, StateStore},
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};

/// Local selection of one policy-restricted request protocol and installed engine.
#[derive(Args)]
pub(crate) struct Request {
    // Installed coordinator fixed by the local wrapper, never by a wire request.
    #[arg(long)]
    engine: Option<PathBuf>,
    // Policy-specific protocol; qrexec wrappers fix this before reading input.
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Open one review-bound offline disposable.
    Worker,
    /// Import recipe metadata and prepare a source-bound build publication.
    BuildPrepare,
    /// Receive a transport release and prepare, plan or start machine activation.
    MachineReceive {
        // Whether to admit guest artifacts, compute effects or start activation.
        #[arg(value_enum)]
        action: MachineAction,
    },
    /// Bind an inactive guest admission and optionally start its activation.
    GuestReceive {
        // Planning stays synchronous; activation runs in a detached systemd unit.
        #[arg(value_enum)]
        action: GuestAction,
    },
    /// Observe machine state on an authenticated qrexec route.
    MachineControl {
        /// Source VM reported by qrexec to the installed handler.
        caller: String,
        /// Service argument supplied by qrexec independently of the JSON request.
        argument: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum MachineAction {
    Prepare,
    Plan,
    Apply,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum GuestAction {
    Plan,
    Apply,
}

#[derive(Debug, Default, serde::Deserialize)]
struct FailureFields {
    // Coordinator's failure category, when it emitted a structured response.
    status: Option<MachineFailureKind>,
    // Lock diagnostics supplied by the coordinator.
    lock: Option<airlock_machine_core::lock_status::HeldLockStatus>,
    // Operator-facing detail emitted by the coordinator.
    error: Option<String>,
}

/// Failed coordinator reply retained so callers receive busy/lock diagnostics.
#[derive(Debug)]
struct RemoteFailure {
    // Human-readable reason, bounded when emitted over the qrexec channel.
    detail: String,
    // Structured reply from the helper, including optional status and lock owner.
    response: FailureFields,
    // Process exit code, absent when the helper was terminated by a signal.
    code: Option<i32>,
}

impl std::fmt::Display for RemoteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for RemoteFailure {}

struct Receiver {
    // Protected state namespace; prepared tokens are always resolved beneath it.
    state: PathBuf,
    // Installed coordinator whose path is selected locally rather than over RPC.
    engine: PathBuf,
    // Capture admission policy at entry so a long request cannot downgrade it.
    review_required: bool,
}

#[derive(Serialize)]
struct FailureMetadata<'a> {
    // Failure schema for the selected qrexec endpoint.
    schema: &'static str,
    // Outcome interpreted by the controller's failure reader.
    status: MachineFailureKind,
    // Diagnostic lock observation in its original helper format.
    #[serde(skip_serializing_if = "Option::is_none")]
    lock: Option<FailureLock<'a>>,
    // Additional fields required by the guest error wire format.
    #[serde(flatten)]
    guest: Option<GuestFailure>,
}

/// Lock metadata is either produced here or forwarded verbatim from the coordinator.
#[derive(Serialize)]
#[serde(untagged)]
enum FailureLock<'a> {
    Local(LockObservation<'a>),
    Relayed(airlock_machine_core::lock_status::HeldLockStatus),
    Missing,
}

#[derive(Serialize)]
struct LockObservation<'a> {
    /// The command encountered a contended kernel lock.
    held: bool,
    /// Whether the observed process metadata matched the live lock holder.
    verified: bool,
    /// Filesystem path of the lock the command attempted to acquire.
    path: &'a Path,
    /// Structured owner evidence, available only for verified holders.
    #[serde(skip_serializing_if = "Option::is_none")]
    holder: Option<&'a LockHolder>,
    /// Owner display name or the unknown-owner placeholder.
    owner: &'a str,
    /// Reason string shown to the operator.
    reason: &'a str,
    /// Process identifier established by verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
}

#[derive(Serialize)]
struct GuestFailure {
    // Guest request that produced the failure.
    operation: &'static str,
    // Coordinator's exit status, or null when unavailable.
    exit_code: Option<i32>,
}

/// Successful deployment responses, shaped by the request's stage.
#[derive(Serialize)]
#[serde(untagged)]
enum DeploymentReply {
    /// Inactive guest artifact admission was prepared.
    Prepared(Box<crate::model::TransferredMachineAdmission>),
    /// Candidate plan was generated for review or inspection.
    Planned(Box<PlannedDeployment>),
    /// Activation was handed to a detached systemd unit.
    Started(Box<StartedDeployment>),
}

/// Responses from the policy-specific handlers sharing this transport.
#[derive(Serialize)]
#[serde(untagged)]
enum Response {
    /// Reviewed compilation inputs were prepared.
    Build(Box<airlock_nix_core::build_cache::TransferredBuildPreparation>),
    /// Guest or machine deployment completed the requested stage.
    Deployment(DeploymentReply),
    /// Maintenance operation or forwarded coordinator output.
    Control(Value),
}

/// Own the response stream, preserving structured failures without a second reply.
pub(crate) fn execute(state: &Path, request: Request) -> Result<()> {
    let schema = match request.operation {
        Operation::Worker => "airlock.worker-lease-error.v1",
        Operation::BuildPrepare => airlock_nix_core::build_cache::SCHEMA,
        Operation::MachineReceive { .. } => machine::SCHEMA,
        Operation::GuestReceive { .. } => "airlock.guest-deploy-error.v1",
        Operation::MachineControl { .. } => control::SCHEMA,
    };
    let action = match request.operation {
        Operation::GuestReceive {
            action: GuestAction::Plan,
        } => Some("guest-plan"),
        Operation::GuestReceive {
            action: GuestAction::Apply,
        } => Some("guest-apply"),
        _ => None,
    };
    let result = (|| -> Result<Response> {
        let engine = request
            .engine
            .or_else(|| std::env::var_os("AIRLOCK_DOM0_SERVICE").map(PathBuf::from))
            .map(Ok)
            .unwrap_or_else(std::env::current_exe)?;
        ensure!(
            engine.is_absolute(),
            "installed coordinator must be an absolute path"
        );
        let receiver = Receiver {
            state: state.to_owned(),
            engine,
            review_required: review_required()?,
        };
        let mut input = transfer::input()?;
        match request.operation {
            Operation::Worker => {
                worker::serve(&receiver, &mut input)?;
                Ok(Response::Control(Value::String("retired".into())))
            }
            Operation::BuildPrepare => {
                Ok(Response::Build(Box::new(receiver.build_cache(&mut input)?)))
            }
            Operation::MachineReceive { action } => {
                Ok(Response::Deployment(receiver.machine(action, &mut input)?))
            }
            Operation::GuestReceive { action } => {
                Ok(Response::Deployment(receiver.guest(action, &mut input)?))
            }
            Operation::MachineControl { caller, argument } => Ok(Response::Control(
                receiver.control(&caller, &argument, &mut input)?,
            )),
        }
    })();

    match result {
        Ok(value) => emit(&value).map_err(|_| ProtocolFailed.into()),
        Err(error) => {
            let remote = error.downcast_ref::<RemoteFailure>();
            let detail: String = format!("{error:#}").chars().take(4096).collect();
            let mut response = FailureMetadata {
                schema,
                status: remote
                    .and_then(|remote| remote.response.status)
                    .unwrap_or(MachineFailureKind::Failed),
                lock: remote
                    .and_then(|remote| remote.response.lock.clone())
                    .map(FailureLock::Relayed),
                guest: action.map(|operation| GuestFailure {
                    operation,
                    exit_code: remote.and_then(|remote| remote.code),
                }),
            };
            if let Some(airlock_nix_core::Error::Busy { path, holder }) =
                error.downcast_ref::<airlock_nix_core::Error>()
            {
                response.status = MachineFailureKind::Busy;
                response.lock = Some(FailureLock::Local(match holder {
                    LockHolder::Verified(details) => LockObservation {
                        held: true,
                        verified: true,
                        path,
                        holder: Some(holder),
                        owner: details.owner().name(),
                        reason: details.owner().reason(),
                        pid: Some(details.pid()),
                    },
                    LockHolder::Unknown => LockObservation {
                        held: true,
                        verified: false,
                        path,
                        holder: None,
                        owner: "Unknown operation",
                        reason: "Current owner details could not be verified",
                        pid: None,
                    },
                }));
            }
            if response.guest.is_some() {
                response.lock.get_or_insert(FailureLock::Missing);
            }
            eprintln!("airlock-dom0-service RPC: {detail}");
            let _ = emit(&airlock_nix_core::runtime::process::RpcFailure {
                error: &detail,
                metadata: response,
            });
            Err(ProtocolFailed.into())
        }
    }
}

fn emit(value: &impl serde::Serialize) -> Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn message<T: DeserializeOwned>(input: &mut impl BufRead, limit: u64) -> Result<T> {
    use std::io::Read;
    let mut bytes = Vec::new();
    input.take(limit + 1).read_until(b'\n', &mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit && bytes.last() == Some(&b'\n'),
        "invalid or oversized RPC request"
    );
    Ok(airlock_nix_core::state::parse_json(
        &bytes,
        Path::new("<qrexec>"),
    )?)
}

impl Receiver {
    /// A request may span an import or policy switch. Never carry an exemption
    /// across a change or downgrade a request that entered under review.
    fn check_policy(&self) -> Result<()> {
        ensure!(
            review_required()? == self.review_required,
            "deployment review policy changed"
        );
        Ok(())
    }

    fn transfer_lock(&self, approval: Option<&ReviewId>) -> Result<OperationLock> {
        let root = self.state.join("rpc");
        crate::state::directory(&root)?;
        let store = StateStore::initialize(&root)?;
        let mut owner = OperationOwner::new(
            "Machine transfer from sys-ctrl".into(),
            "Serialize Nix imports and free-space budgeting before candidate preparation".into(),
            OperationKind::Deployment,
        )?;
        if let Some(id) = approval {
            owner = owner.with_review(id.clone());
        }
        Ok(store.try_operation(&"machine-transfer".parse()?, owner)?)
    }

    fn candidate_path(&self, candidate: &ReleasePath) -> Result<()> {
        let path = candidate.as_path();
        ensure!(
            path.parent() == Some(self.state.join("candidates").as_path())
                && fs::canonicalize(path)?.as_os_str() == path.as_os_str(),
            "coordinator returned a noncanonical candidate outside the protected namespace"
        );
        crate::state::trusted(path)
    }

    /// Require protected approval through the installed coordinator when review is enabled.
    fn approval(
        &self,
        id: Option<&ReviewId>,
        revision: &GitRevision,
        lock_hash: &LockHash,
    ) -> Result<Option<ApprovalRecord>> {
        self.check_policy()?;
        if !self.review_required {
            return Ok(None);
        }
        let id = id.context("source approval is required")?;
        self.check_approval(id, revision, lock_hash).map(Some)
    }

    /// Check protected review even on an installation where deployment can be review-exempt.
    fn check_approval(
        &self,
        id: &ReviewId,
        revision: &GitRevision,
        lock_hash: &LockHash,
    ) -> Result<ApprovalRecord> {
        let request = ReviewControl::Check {
            request_id: id.clone(),
            revision: revision.clone(),
            lock_hash: lock_hash.clone(),
        };
        let checked: ApprovalRecord =
            self.engine_json(&self.engine, EngineAction::ReviewControl, Some(&request))?;
        ensure!(
            checked.request_id == *id
                && checked.status == ApprovalStatus::Approved
                && checked.binding.revision == *revision
                && checked.binding.lock_hash == *lock_hash,
            "coordinator returned a different or unapproved review"
        );
        Ok(checked)
    }

    /// Decode the installed coordinator's success response directly into its wire type.
    fn engine_json<T: DeserializeOwned>(
        &self,
        program: &Path,
        action: EngineAction<'_>,
        input: Option<&impl Serialize>,
    ) -> Result<T> {
        let bytes = input
            .map(|value| -> Result<Vec<u8>> {
                let mut bytes = serde_json::to_vec(value)?;
                bytes.push(b'\n');
                Ok(bytes)
            })
            .transpose()?;

        let output = Engine {
            program,
            state: &self.state,
            action,
        }
        .launch(bytes)?;
        if !output.status.success() {
            let response: FailureFields =
                airlock_nix_core::state::parse_json(&output.stdout, Path::new("<coordinator>"))
                    .unwrap_or_default();
            let detail = response
                .error
                .clone()
                .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().to_owned());
            return Err(RemoteFailure {
                detail: if detail.is_empty() {
                    format!("coordinator failed ({})", output.status)
                } else {
                    detail
                },
                response,
                code: output.status.code(),
            }
            .into());
        }
        Ok(airlock_nix_core::state::parse_json(
            &output.stdout,
            Path::new("<coordinator>"),
        )?)
    }

    fn bind(&self, approval: Option<&ReviewId>, candidate: &ReleasePath) -> Result<()> {
        self.check_policy()?;
        if self.review_required {
            let id = approval.context("source approval is required")?;
            let _: serde::de::IgnoredAny = self.engine_json(
                &self.engine,
                EngineAction::ReviewBind(id, candidate),
                None::<&()>,
            )?;
        }
        Ok(())
    }

    fn detach(
        &self,
        engine: &Path,
        candidate: &ReleasePath,
        expected: &BaselineFingerprint,
    ) -> Result<DeploymentUnit> {
        self.check_policy()?;
        Activation {
            program: engine,
            state: &self.state,
            candidate,
            expected,
        }
        .launch()
    }

    fn guest(&self, action: GuestAction, input: &mut impl BufRead) -> Result<DeploymentReply> {
        let request: airlock_nix_core::admission::GuestDeploymentRequest = message(input, 65536)?;
        let (receipt, review) = request.into_parts();
        let approval = review.as_ref();
        if let Some(checked) =
            self.approval(approval, &receipt.source_revision, &receipt.lock_hash)?
        {
            let covers_guest = match checked.binding.target {
                ReviewTarget::Machine { .. } => true,
                ReviewTarget::Guest { target } => target == receipt.domain,
            };
            ensure!(covers_guest, "source approval targets a different guest");
        }
        let planned: PlannedDeployment =
            self.engine_json(&self.engine, EngineAction::GuestPlan, Some(&receipt))?;
        let candidate =
            ReleasePath::from_path(planned.candidate().context("guest plan has no candidate")?)?;
        self.candidate_path(&candidate)?;

        self.bind(approval, &candidate)?;
        if action == GuestAction::Apply {
            let checked = self.checked(&self.engine, &candidate)?;
            ensure!(
                planned.plan() == &checked.plan,
                "guest plan changed before dispatch"
            );
            let unit = self.detach(&self.engine, &candidate, &checked.state)?;
            return Ok(DeploymentReply::Started(Box::new(StartedDeployment {
                planned,
                unit,
            })));
        }
        Ok(DeploymentReply::Planned(Box::new(planned)))
    }
}

/// Imported Nix objects and separate transport measurements, with no publication authority.
struct ImportedPaths {
    // Exact missing paths requested from the sender, retained for transfer accounting.
    missing: Vec<crate::model::StorePath>,
    // Validated compressed/uncompressed transfer measurements.
    imported: transfer::Imported,
    // Elapsed inventory validation and space budgeting.
    inventory_seconds: f64,
    // Elapsed transfer/decompression/import time.
    import_seconds: f64,
}

impl Receiver {
    /// Reuse the bounded Nix transport for machine releases and approved compilation inputs.
    fn import_paths(
        &self,
        paths: &std::collections::BTreeMap<crate::model::StorePath, u64>,
        schema: &str,
        input: &mut transfer::Input,
        lock: Option<&mut OperationLock>,
        ceiling: u64,
    ) -> Result<ImportedPaths> {
        use crate::model::StorePath;
        use std::{collections::BTreeSet, time::Instant};
        let started = Instant::now();
        let inventory = crate::process::Runner::nix_inventory()?;
        let valid = std::str::from_utf8(&inventory)?
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::parse)
            .collect::<std::result::Result<BTreeSet<StorePath>, _>>()?;
        let missing: Vec<_> = paths
            .keys()
            .filter(|path| !valid.contains(*path))
            .cloned()
            .collect();
        let required = missing.iter().try_fold(0u64, |size, path| {
            size.checked_add(paths[path])
                .context("release inventory size overflow")
        })?;
        let space = rustix::fs::statvfs("/nix/store")?;
        let available = space
            .f_bavail
            .checked_mul(space.f_frsize)
            .context("store space overflow")?;
        let budget = available
            .checked_sub(2 * 1024 * 1024 * 1024)
            .context("insufficient dom0 store space for release import")?;
        let budget = budget.min(ceiling);
        ensure!(
            required <= budget,
            "insufficient dom0 store space for release import"
        );
        let request = airlock_nix_core::runtime::protocol::deployment::MissingTransferPaths {
            schema: schema.into(),
            missing,
        };
        emit(&request)?;
        let missing = request.missing;
        let inventory_seconds = started.elapsed().as_secs_f64();

        let started = Instant::now();
        if let Some(lock) = lock {
            lock.update_phase("Importing transport release".into())?;
        }
        let imported = transfer::import(input, budget, &missing)?;
        let import_seconds = started.elapsed().as_secs_f64();

        Ok(ImportedPaths {
            missing,
            imported,
            inventory_seconds,
            import_seconds,
        })
    }
}

/// Apply the existing wire deadline to build artifacts received after protected preparation.
pub(crate) fn publication_input() -> Result<impl BufRead> {
    transfer::artifact_input()
}
