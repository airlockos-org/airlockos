//! Stage the existing configuration apply protocol without evaluating source or dispatching effects in shell.

mod evidence;
mod members;

pub(super) use evidence::{ApplyReport, DeploymentReport};

use super::io::Tool;
use super::{
    Generation, archive, build,
    candidate::{self, Candidate},
    host,
    io::{self, Operation},
};
use crate::{process::Files, setup_config::report::SetupReport};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ApplyInputs, ArchivedConfiguration, DomainMaterializations, ResolutionRecord,
        ResolvedConfiguration,
        references::ReferenceReport,
        setup::{SetupSchema, SetupSummary},
        system::{ApplyReceipt, ApplyStatus, ServiceActions},
        vault::{ApplyAttempt, AttemptSchema, DeploymentArchiveReceipt, DeploymentAttempt},
    },
    identity::{GitRevision, GuestName},
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Existing configuration apply options; this remains an explicit administrative compatibility path.
#[derive(Args)]
pub(crate) struct Request {
    /// Explicitly request activation rather than an implicit default action.
    #[arg(long)]
    apply: bool,
    /// Staging role used by the fixed candidate archival helper.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_STAGING_VM",
        default_value = "sys-config-staging"
    )]
    staging: GuestName,
    /// Offline validation role used by the fixed candidate archival helper.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_VALIDATOR_VM",
        default_value = "sys-config-validator"
    )]
    validator: GuestName,
    /// Offline vault receiving both candidate and deployment evidence.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_VAULT_VM",
        default_value = "sys-config-vault"
    )]
    vault: GuestName,
    /// Optional staged source archive received through the existing controller.
    #[arg(long)]
    candidate_tar: Option<PathBuf>,
}

/// State of one existing apply invocation, separate from the reviewed deployment transaction protocol.
struct Apply {
    /// Command evidence and payload directory.
    operation: Operation,
    /// Explicit CLI role and candidate selections.
    request: Request,
    /// One of the existing full/archive/resolve/setup/system/deploy entry stages.
    stage: String,
    /// Candidate revision accepted from the archival result.
    commit: Option<GitRevision>,
    /// Timestamp, revision and random attempt identity for the deployment evidence bundle.
    deployment: String,
}

/// Domain backends the resolver could not prepare.
#[derive(Deserialize, Serialize)]
struct BackendReport {
    /// Wire version of the unsupported backend inventory.
    schema: String,
    /// Unsupported domains found after resolving the accepted configuration.
    domains: Vec<GuestName>,
}

impl Apply {
    /// Bind a successful stage to the exact resolved candidate and its output receipt.
    fn stage_evidence(&self, stage: Generation) -> Result<Vec<u8>> {
        use airlock_nix_core::configuration::file_hash;

        let hashes = [
            "config-archive.json",
            "config-apply-resolution.json",
            "config-apply-topology.json",
            "config-apply-system.json",
            stage.receipt(),
        ]
        .map(|name| file_hash(&self.operation.file(name)))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        if matches!(stage, Generation::Setup) {
            ensure!(
                hashes.last() == Some(&file_hash(&state.join(super::current::REPORT))?),
                "setup receipt differs from the published completion"
            );
        }
        let generation = stage.hash(&state)?;
        Ok(serde_json::to_vec(&(hashes, generation))?)
    }

    fn proof(&self, stage: Generation) -> PathBuf {
        self.operation
            .file(&format!("{receipt}.completed", receipt = stage.receipt()))
    }

    /// Compare both the captured inputs and the current shared generation.
    fn require_current(&self, stage: Generation) -> Result<()> {
        let proof = self.proof(stage);
        ensure!(
            candidate::bytes(&proof)? == self.stage_evidence(stage)?,
            "missing or stale stage evidence for {receipt}",
            receipt = stage.receipt()
        );
        Ok(())
    }

    /// Invalidate previous evidence durably before a new attempt can change anything.
    fn invalidate(&self, stage: Generation) -> Result<()> {
        crate::store::replace_record(&self.proof(stage), b"", 0o600)
    }

    /// Record only successful helper returns. A crash before publication requires a fresh stage.
    fn completed(&self, stage: Generation) -> Result<()> {
        crate::store::replace_record(&self.proof(stage), &self.stage_evidence(stage)?, 0o600)
    }

    /// Retain the archived candidate identity before any later stage is allowed to proceed.
    fn candidate(&mut self, stage: Stage) -> Result<ArchivedConfiguration> {
        if matches!(stage, Stage::Activate(Activation::Full) | Stage::Archive) {
            let mut args = vec![
                "--staging".into(),
                self.request.staging.as_str().into(),
                "--validator".into(),
                self.request.validator.as_str().into(),
                "--vault".into(),
                self.request.vault.as_str().into(),
            ];
            if let Some(candidate) = &self.request.candidate_tar {
                args.extend(["--candidate-tar".into(), candidate.as_os_str().to_owned()]);
            }
            let result = self.operation.transfer(
                Tool::Archive,
                &args,
                Files {
                    input: None,
                    output: &self.operation.file("config-apply-archive.stdout.log"),
                    errors: &self.operation.file("config-apply-archive.stderr.log"),
                    limit: 16 * 1024 * 1024,
                },
                &[],
            );
            if let Err(error) = result {
                return Err(
                    archive::failure_reason(&self.operation.file("config-archive.json"))
                        .map_or(error, anyhow::Error::msg),
                );
            }
        }
        let archived: ArchivedConfiguration =
            crate::state::read(&self.operation.file("config-archive.json"))?;
        archived.check()?;
        self.commit = Some(archived.submitted.commit.clone());
        Ok(archived)
    }

    /// Reauthenticate actual candidate bytes, then resolve in memory or restore an exactly bound staged result.
    fn resolve(
        &mut self,
        stage: Stage,
        archived: &ArchivedConfiguration,
    ) -> Result<ResolvedConfiguration> {
        let archive = self.operation.file("config-candidate-validated.tar");
        let candidate = Candidate::load(
            &mut self.operation,
            &archive,
            &archived.submitted,
            Some(&archived.validated_candidate_sha256),
        )?;
        ensure!(
            candidate.validated().record() == &archived.validation,
            "archive validation evidence differs from received candidate"
        );
        candidate.copy_source_evidence(&self.operation)?;
        if !matches!(stage, Stage::Activate(Activation::Full) | Stage::Resolve) {
            let record: ResolutionRecord =
                crate::state::read(&self.operation.file("config-apply-resolution.json"))?;
            let topology = candidate::bytes(&self.operation.file("config-apply-topology.json"))?;
            let system = candidate::bytes(&self.operation.file("config-apply-system.json"))?;
            let (_directory, validated) = candidate.into_parts();
            return Ok(ResolvedConfiguration::restore(
                validated, record, topology, system,
            )?);
        }
        let worktree = candidate.worktree(&mut self.operation)?;
        io::save(
            &self
                .operation
                .file("config-apply-unsupported-domain-backends.json"),
            &BackendReport {
                schema: "airlock.unsupported-domain-backends.v1".into(),
                domains: Vec::new(),
            },
        )?;
        let (_directory, validated) = candidate.into_parts();
        build::validated(validated, &worktree)
    }

    /// Apply the resolved VM topology through the fixed setup command and retain its exact receipt.
    fn setup(&mut self, inputs: &ApplyInputs) -> Result<()> {
        let topology = inputs.topology();
        host::pending(&inputs.system(), false)?;
        io::save(
            &self.operation.file(Generation::Setup.receipt()),
            &SetupSummary {
                schema: SetupSchema::V1,
                status: ApplyStatus::Unknown,
                reason: Some("setup has not reported an outcome".into()),
            },
        )?;
        let setup = super::current::ApplySetup::capture(&topology)?;
        self.operation
            .transfer(
                Tool::Setup,
                &[
                    "--apply".into(),
                    "--topology".into(),
                    topology.as_os_str().to_owned(),
                ],
                Files {
                    input: None,
                    output: &self.operation.file("config-apply-setup.stdout.log"),
                    errors: &self.operation.file("config-apply-setup.stderr.log"),
                    limit: 16 * 1024 * 1024,
                },
                // This caller publishes the checked topology after setup completes.
                &[
                    ("AIRLOCK_SETUP_CONFIG_PERSIST_STATE".into(), "0".into()),
                    ("AIRLOCK_SETUP_RUN_ID".into(), setup.run().into()),
                ],
            )
            .context("setup-config failed")?;
        setup.publish(
            &io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system"),
            &self.operation.file("config-apply-topology-validated.json"),
            &self.operation.file(Generation::Setup.receipt()),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Archive,
    Resolve,
    Activate(Activation),
}

/// Only these stages can enter the shared state writer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Activation {
    Full,
    Setup,
    System,
    Deploy,
}

impl Stage {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "full" => Self::Activate(Activation::Full),
            "archive" => Self::Archive,
            "resolve" => Self::Resolve,
            "setup" => Self::Activate(Activation::Setup),
            "system" => Self::Activate(Activation::System),
            "deploy" => Self::Activate(Activation::Deploy),
            other => anyhow::bail!("unsupported AIRLOCK_CONFIG_APPLY_STAGE: {other}"),
        })
    }

    /// Invalidate dependent proofs before any candidate or generation changes.
    fn invalidates(self) -> &'static [Generation] {
        match self {
            Self::Activate(Activation::Deploy) => &[],
            Self::Activate(Activation::System) => &[Generation::System],
            Self::Archive
            | Self::Resolve
            | Self::Activate(Activation::Full | Activation::Setup) => {
                &[Generation::Setup, Generation::System]
            }
        }
    }
}

impl Apply {
    fn run(&mut self) -> Result<Stage> {
        let stage = Stage::parse(&self.stage)?;
        self.operation.control_domain()?;
        for &generation in stage.invalidates() {
            self.invalidate(generation)?;
        }
        let archived = self.candidate(stage)?;
        if stage == Stage::Archive {
            return Ok(stage);
        }
        let resolved = self.resolve(stage, &archived)?;
        let Stage::Activate(activation) = stage else {
            return Ok(stage);
        };
        let inputs = resolved.inputs()?;
        ensure!(
            self.commit
                .as_ref()
                .is_some_and(|commit| inputs.commit() == commit.as_str()),
            "checked apply inputs belong to another candidate"
        );
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        let guard = super::writer(&state)?;
        match activation {
            Activation::Full => {
                self.apply_guests(&inputs, &state)?;
                self.apply_host(&inputs, &guard)?;
                self.deploy()?;
            }
            Activation::Setup => self.apply_guests(&inputs, &state)?,
            Activation::System => {
                // A standalone host stage may lack a setup proof. Check any completed one.
                let proof = self.proof(Generation::Setup);
                if proof.try_exists()? && proof.metadata()?.len() > 0 {
                    self.require_current(Generation::Setup)?;
                }
                self.apply_host(&inputs, &guard)?;
            }
            Activation::Deploy => self.deploy()?,
        }
        Ok(stage)
    }

    fn apply_guests(&mut self, inputs: &ApplyInputs, state: &Path) -> Result<()> {
        Generation::Setup.advance(state)?;
        if let Err(error) = self.setup(inputs) {
            self.archive(CheckStatus::Failed, "setup-config failed")?;
            return Err(error);
        }
        self.completed(Generation::Setup)
    }

    fn apply_host(&mut self, inputs: &ApplyInputs, guard: &fs::File) -> Result<()> {
        if let Err(error) = host::execute_locked(&inputs.system(), guard) {
            self.archive(CheckStatus::Failed, "system apply failed")?;
            return Err(error.context("system apply failed"));
        }
        self.completed(Generation::System)
    }

    fn deploy(&mut self) -> Result<()> {
        self.require_current(Generation::Setup)?;
        self.require_current(Generation::System)?;
        let setup: SetupSummary =
            crate::state::read(&self.operation.file(Generation::Setup.receipt()))?;
        ensure!(
            setup.status == ApplyStatus::Passed,
            "setup-config.json status is not passed"
        );
        let host: ApplyReceipt =
            crate::state::read(&self.operation.file(Generation::System.receipt()))?;
        ensure!(
            host.status == ApplyStatus::Passed,
            "config-system-apply.json status is not passed"
        );
        self.archive(CheckStatus::Passed, "validated config candidate applied")
    }
}

/// Run the existing stage pipeline and preserve a failed result without inventing successful effects.
pub(super) fn execute(request: Request) -> Result<()> {
    ensure!(request.apply, "configuration apply requires --apply");
    let operation = Operation::new("config-apply")?;
    let lock = fs::File::open(operation.file("."))?;
    lock.try_lock()
        .context("configuration apply already running in this log directory")?;
    let mut apply = Apply {
        operation,
        request,
        stage: io::setting("AIRLOCK_CONFIG_APPLY_STAGE", "full"),
        commit: None,
        deployment: String::new(),
    };
    let result = apply.run();
    let reason = match &result {
        Ok(Stage::Activate(Activation::Full | Activation::Deploy)) => {
            "validated config candidate applied".into()
        }
        Ok(_) => format!("configuration {stage} stage completed", stage = apply.stage),
        Err(error) => error.to_string(),
    };
    let status = if result.is_ok() {
        CheckStatus::Passed
    } else {
        CheckStatus::Failed
    };
    let receipt = apply.receipt(status, &reason)?;
    if result.is_ok() {
        println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
    }
    result.map(|_| ())
}
