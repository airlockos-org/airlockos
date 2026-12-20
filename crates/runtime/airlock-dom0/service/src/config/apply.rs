//! Stage the existing configuration apply protocol without evaluating source or dispatching effects in shell.

use super::{
    archive, build,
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
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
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

/// Fixed compatibility artifact mapping, shared by receipts and deployment archives.
const ARTIFACTS: &[(&str, &str, &str)] = &[
    ("topology", "config-apply-topology.json", "topology.json"),
    (
        "validated_topology",
        "config-apply-topology-validated.json",
        "validated-topology.json",
    ),
    ("system", "config-apply-system.json", "resolved-system.json"),
    (
        "validated_system",
        "config-apply-system-validated.json",
        "system.json",
    ),
    (
        "system_plan",
        "config-apply-system-plan.json",
        "system-plan.json",
    ),
    (
        "system_builds",
        "config-apply-system-builds.json",
        "system-builds.json",
    ),
    (
        "system_apply",
        "config-system-apply.json",
        "system-apply.json",
    ),
    (
        "systemd_actions",
        "config-system-systemd-actions.json",
        "systemd-actions.json",
    ),
    (
        "template_builds",
        "config-apply-template-builds.json",
        "template-builds.json",
    ),
    (
        "nix_domain_builds",
        "config-apply-nix-domain-builds.json",
        "nix-domain-builds.json",
    ),
    (
        "nix_domain_materializations",
        "config-apply-nix-domain-materializations.json",
        "nix-domain-materializations.json",
    ),
    (
        "unsupported_domain_backends",
        "config-apply-unsupported-domain-backends.json",
        "unsupported-domain-backends.json",
    ),
    (
        "domain_references",
        "config-apply-domain-references.json",
        "domain-references.json",
    ),
    (
        "validation",
        "config-apply-validation.json",
        "validation.json",
    ),
    ("manifest", "config-apply-manifest.json", "manifest.json"),
    (
        "resolution",
        "config-apply-resolution.json",
        "resolution.json",
    ),
    ("archive", "config-archive.json", "archive.json"),
    ("setup", "setup-config.json", "setup.json"),
];

/// Fixed diagnostic filenames retained with every deployment archive.
const LOGS: &[(&str, &str, &str)] = &[
    (
        "command_log",
        "config-apply.commands.log",
        "apply.commands.log",
    ),
    (
        "archive_stdout",
        "config-apply-archive.stdout.log",
        "archive.stdout.log",
    ),
    (
        "archive_stderr",
        "config-apply-archive.stderr.log",
        "archive.stderr.log",
    ),
    (
        "setup_stdout",
        "config-apply-setup.stdout.log",
        "setup.stdout.log",
    ),
    (
        "setup_stderr",
        "config-apply-setup.stderr.log",
        "setup.stderr.log",
    ),
    (
        "template_build_log",
        "config-apply-template-builds.log",
        "template-builds.log",
    ),
    (
        "nix_domain_build_log",
        "config-apply-nix-domain-builds.log",
        "nix-domain-builds.log",
    ),
    (
        "system_build_log",
        "config-apply-system-builds.log",
        "system-builds.log",
    ),
    (
        "system_apply_log",
        "config-system-apply.log",
        "system-apply.log",
    ),
    (
        "profile_activation_log",
        "config-system-profile-activation.log",
        "profile-activation.log",
    ),
    (
        "host_system_activation_log",
        "config-system-host-activation.log",
        "host-system-activation.log",
    ),
    (
        "systemd_actions_log",
        "config-system-systemd-actions.log",
        "systemd-actions.log",
    ),
    ("clone_log", "config-apply-git-clone.log", "clone.log"),
    (
        "checkout_log",
        "config-apply-git-checkout.log",
        "checkout.log",
    ),
];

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

#[derive(Deserialize, Serialize)]
pub(super) struct DeploymentReport {
    /// Shared identity and outcome of the attempt being archived.
    #[serde(flatten)]
    pub(super) attempt: DeploymentAttempt,
    /// Explanation for the outcome.
    reason: String,
    /// UTC timestamp used for the attempt.
    deployed_at: String,
    /// Control domain that produced the archive.
    deployed_by: String,
    /// VM that provided the candidate.
    staging: GuestName,
    /// VM that validated the candidate.
    validator: GuestName,
    /// VM recording the deployment.
    vault: GuestName,
    /// Evidence names mapped to their members in the tar file.
    artifacts: BTreeMap<String, String>,
    /// Optional copies of diagnostic evidence.
    #[serde(flatten)]
    details: DeploymentDetails,
}

/// Diagnostic receipts embedded in the deployment archive under their artifact names.
#[derive(Deserialize, Serialize)]
struct DeploymentDetails {
    /// Result of validating and archiving the candidate.
    archive: Option<ArchiveEvidence>,
    /// Result of setting up the evaluated machine topology.
    setup: Option<SetupEvidence>,
    /// Result of applying the resolved host configuration.
    system_apply: Option<ApplyReceipt>,
    /// Systemd operations attempted during host configuration.
    systemd_actions: Option<ServiceActions>,
    /// Builds attempted for Linux guests.
    nix_domain_builds: Option<build::BuildReport>,
    /// Resolved guest artifact references.
    nix_domain_materializations: Option<DomainMaterializations>,
    /// Unsupported backends seen by the resolver.
    unsupported_domain_backends: Option<BackendReport>,
    /// Result of checking references in the evaluated topology.
    domain_references: Option<ReferenceReport>,
}

impl DeploymentDetails {
    /// Read each local receipt using the same type as the apply result.
    fn read(operation: &Operation) -> Self {
        let file = |name| operation.file(name);
        Self {
            archive: crate::state::read(&file("config-archive.json")).ok(),
            setup: crate::state::read(&file("setup-config.json")).ok(),
            system_apply: crate::state::read(&file("config-system-apply.json")).ok(),
            systemd_actions: crate::state::read(&file("config-system-systemd-actions.json")).ok(),
            nix_domain_builds: crate::state::read(&file("config-apply-nix-domain-builds.json"))
                .ok(),
            nix_domain_materializations: crate::state::read(&file(
                "config-apply-nix-domain-materializations.json",
            ))
            .ok(),
            unsupported_domain_backends: crate::state::read(&file(
                "config-apply-unsupported-domain-backends.json",
            ))
            .ok(),
            domain_references: crate::state::read(&file("config-apply-domain-references.json"))
                .ok(),
        }
    }
}

/// Candidate archival evidence can describe an authenticated archive or a failed attempt.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum ArchiveEvidence {
    /// Candidate bundle and successful validation evidence.
    Archived(Box<ArchivedConfiguration>),
    /// Failure reported by the archival command.
    Failed(Box<archive::ArchiveFailure>),
}

/// Setup can fail before publishing the complete runtime report.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum SetupEvidence {
    /// Setup published its complete result.
    Report(Box<SetupReport>),
    /// Setup supplied only an outcome or was interrupted before publishing its result.
    Summary(SetupSummaryEvidence),
}

/// The outcome and counts a setup helper can report without a full setup session.
#[derive(Deserialize, Serialize)]
struct SetupSummaryEvidence {
    /// Outcome consumed by apply before continuing.
    #[serde(flatten)]
    summary: SetupSummary,
    /// Domains changed, when the helper reported a count.
    #[serde(skip_serializing_if = "Option::is_none")]
    domains_changed: Option<u64>,
    /// Templates changed, when the helper reported a count.
    #[serde(skip_serializing_if = "Option::is_none")]
    templates_changed: Option<u64>,
}

/// Domain backends the resolver could not prepare.
#[derive(Deserialize, Serialize)]
struct BackendReport {
    /// Wire version of the unsupported backend inventory.
    schema: String,
    /// Unsupported domains found after resolving the accepted configuration.
    domains: Vec<GuestName>,
}

/// Reports embedded by apply, keyed by their established wire field names.
#[derive(Deserialize, Serialize)]
struct ApplyReports {
    /// Candidate archive or the failure that stopped archival.
    archive: Option<ArchiveEvidence>,
    /// Result of applying the evaluated topology.
    setup: Option<SetupEvidence>,
    /// Result of applying the resolved host configuration.
    system_apply_result: Option<ApplyReceipt>,
    /// Systemd operations attempted while configuring the host.
    systemd_actions_result: Option<ServiceActions>,
    /// Nix build observations for Linux guest artifacts.
    nix_domain_builds_result: Option<build::BuildReport>,
    /// Resolved guest artifact references.
    nix_domain_materializations_result: Option<DomainMaterializations>,
    /// Unsupported backends seen by the resolver.
    unsupported_domain_backends_result: Option<BackendReport>,
    /// Results of checking domain references.
    domain_references_result: Option<ReferenceReport>,
    /// Deployment record the vault archives.
    deployment: Option<DeploymentReport>,
    /// Vault acknowledgement for the same deployment attempt.
    deployment_archive: Option<DeploymentArchiveReceipt>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct ApplyReport {
    /// Identity and outcome that the vault checks against the deployment attempt.
    #[serde(flatten)]
    pub(super) attempt: ApplyAttempt,
    /// Explanation presented to the operator.
    reason: String,
    /// Final or partial operation selected by the caller.
    pub(super) stage: String,
    /// VM supplying the candidate.
    staging: GuestName,
    /// VM that validated the candidate.
    validator: GuestName,
    /// VM that archives the deployment evidence.
    vault: GuestName,
    /// Configured qrexec service name for the deployment archive operation.
    deployment_archive_service: String,
    /// Typed helper results embedded in the apply receipt.
    #[serde(flatten)]
    reports: ApplyReports,
    /// Artifact paths exposed to diagnostic consumers.
    #[serde(flatten)]
    paths: BTreeMap<String, PathBuf>,
}

impl Apply {
    /// Bind a successful stage to the exact resolved candidate and its output receipt.
    fn stage_evidence(&self, receipt: &str) -> Result<Vec<u8>> {
        use airlock_nix_core::configuration::file_hash;

        let hashes = [
            "config-archive.json",
            "config-apply-resolution.json",
            "config-apply-topology.json",
            "config-apply-system.json",
            receipt,
        ]
        .map(|name| file_hash(&self.operation.file(name)))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        let generation = file_hash(&state.join(format!("{receipt}.generation")))?;
        Ok(serde_json::to_vec(&(hashes, generation))?)
    }

    /// Compare both the captured inputs and the current shared generation.
    fn require_current(&self, receipt: &str) -> Result<()> {
        let proof = self.operation.file(&format!("{receipt}.completed"));
        ensure!(
            candidate::bytes(&proof)? == self.stage_evidence(receipt)?,
            "missing or stale stage evidence for {receipt}"
        );
        Ok(())
    }

    /// Invalidate previous evidence durably before a new attempt can change anything.
    fn invalidate(&self, receipt: &str) -> Result<()> {
        crate::store::replace_record(
            &self.operation.file(&format!("{receipt}.completed")),
            b"",
            0o600,
        )
    }

    /// Record only successful helper returns. A crash before publication requires a fresh stage.
    fn completed(&self, receipt: &str) -> Result<()> {
        crate::store::replace_record(
            &self.operation.file(&format!("{receipt}.completed")),
            &self.stage_evidence(receipt)?,
            0o600,
        )
    }

    /// Publish the compatibility apply receipt with both paths and embedded observations.
    fn receipt(&self, status: CheckStatus, reason: &str) -> Result<ApplyReport> {
        let file = |name| self.operation.file(name);
        let details = DeploymentDetails::read(&self.operation);
        let reports = ApplyReports {
            archive: details.archive,
            setup: details.setup,
            system_apply_result: details.system_apply,
            systemd_actions_result: details.systemd_actions,
            nix_domain_builds_result: details.nix_domain_builds,
            nix_domain_materializations_result: details.nix_domain_materializations,
            unsupported_domain_backends_result: details.unsupported_domain_backends,
            domain_references_result: details.domain_references,
            deployment: crate::state::read(&file("config-deployment.json")).ok(),
            deployment_archive: crate::state::read(&file("config-vault-deployment-archive.json"))
                .ok(),
        };
        let mut paths = BTreeMap::new();
        for (key, name, _) in ARTIFACTS.iter().chain(LOGS) {
            if !matches!(*key, "archive" | "setup") {
                paths.insert((*key).to_owned(), file(name));
            }
        }
        for (key, file) in [
            ("deployment_record", "config-deployment.json"),
            ("deployment_tar", "config-deployment.tar"),
            (
                "deployment_archive_stdout",
                "config-apply-deployment-archive.stdout.log",
            ),
            (
                "deployment_archive_stderr",
                "config-apply-deployment-archive.stderr.log",
            ),
            ("validated_candidate_tar", "config-candidate-validated.tar"),
        ] {
            paths.insert(key.to_owned(), self.operation.file(file));
        }
        let receipt = ApplyReport {
            attempt: ApplyAttempt {
                schema: AttemptSchema::Apply,
                status,
                deployment_id: self.deployment.clone(),
                candidate_commit: self.commit.clone(),
            },
            reason: reason.to_owned(),
            stage: self.stage.clone(),
            staging: self.request.staging.clone(),
            validator: self.request.validator.clone(),
            vault: self.request.vault.clone(),
            deployment_archive_service: io::setting(
                "AIRLOCK_CONFIG_DEPLOYMENT_ARCHIVE_SERVICE",
                "airlock.Config.ArchiveDeployment",
            ),
            reports,
            paths,
        };
        io::save(&self.operation.file("config-apply.json"), &receipt)?;
        Ok(receipt)
    }

    /// Retain the archived candidate identity before any later stage is allowed to proceed.
    fn candidate(&mut self) -> Result<ArchivedConfiguration> {
        if matches!(self.stage.as_str(), "full" | "archive") {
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
                "airlock-config-archive-candidate",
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
    fn resolve(&mut self, archived: &ArchivedConfiguration) -> Result<ResolvedConfiguration> {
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
        if !matches!(self.stage.as_str(), "full" | "resolve") {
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
        let program = io::setting("AIRLOCK_SETUP_CONFIG_COMMAND", "airlock-setup-config");
        host::pending(&inputs.system(), false)?;
        io::save(
            &self.operation.file("setup-config.json"),
            &SetupSummary {
                schema: SetupSchema::V1,
                status: ApplyStatus::Unknown,
                reason: Some("setup has not reported an outcome".into()),
            },
        )?;
        let result = self.operation.transfer(
            &program,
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
            &[("AIRLOCK_SETUP_CONFIG_PERSIST_STATE".into(), "0".into())],
        );
        let receipt: SetupSummary = crate::state::read(&self.operation.file("setup-config.json"))?;
        ensure!(
            result.is_ok() && receipt.status == ApplyStatus::Passed,
            "setup-config failed"
        );
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        super::publish_group(&state, "setup", || {
            crate::store::replace_record(
                &state.join("current-topology.json"),
                &candidate::bytes(&topology)?,
                fs::metadata(&topology)?.permissions().mode() & 0o777,
            )?;
            crate::store::copy_record(
                &self.operation.file("config-apply-topology-validated.json"),
                &state.join("current-validated-topology.json"),
            )?;
            crate::store::copy_record(
                &self.operation.file("setup-config.json"),
                &state.join("current-setup.json"),
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Retry only the existing transient qrexec connection failures, retaining the original payload.
    fn archive_rpc(&mut self, archive: &Path) -> Result<()> {
        let vm = self.request.vault.as_str();
        let service = io::setting(
            "AIRLOCK_CONFIG_DEPLOYMENT_ARCHIVE_SERVICE",
            "airlock.Config.ArchiveDeployment",
        );
        let runtime = io::path("AIRLOCK_QREXEC_RUN_DIR", "/var/run/qubes");
        let wait: u64 = io::setting("AIRLOCK_CONFIG_QREXEC_READY_WAIT_SECONDS", "60").parse()?;
        let output = self
            .operation
            .file("config-apply-deployment-archive.stdout.log");
        let errors = self
            .operation
            .file("config-apply-deployment-archive.stderr.log");
        for attempt in 0..3 {
            if runtime.is_dir() {
                let socket = runtime.join(format!("qrexec.{vm}"));
                let ready = || {
                    socket
                        .metadata()
                        .is_ok_and(|metadata| metadata.file_type().is_socket())
                };
                if !ready() {
                    let _ = self.operation.text("qvm-start", &[vm]);
                }
                let deadline = Instant::now()
                    .checked_add(Duration::from_secs(wait))
                    .context("qrexec wait is too large")?;
                while !ready() && Instant::now() < deadline {
                    thread::sleep(Duration::from_secs(1));
                }
                ensure!(ready(), "qrexec endpoint did not become ready for {vm}");
            }
            let result = self
                .operation
                .rpc(vm, &service, Some(archive), &output, &errors);
            match result {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let diagnostic = fs::read_to_string(&errors).unwrap_or_default();
                    let transient = diagnostic.contains("connect ")
                        && diagnostic.contains("/qrexec.")
                        && (diagnostic.contains(": No such file or directory")
                            || diagnostic.contains(": Connection refused"));
                    if !transient || attempt == 2 {
                        return Err(error);
                    }
                    thread::sleep(Duration::from_secs(2));
                }
            }
        }
        unreachable!()
    }

    /// Archive success or failure before updating the current/last deployment evidence pointers.
    fn archive(&mut self, status: CheckStatus, reason: &str) -> Result<()> {
        let commit = self
            .commit
            .clone()
            .context("missing deployment candidate")?;
        let at =
            time::OffsetDateTime::now_utc().format(&time::format_description::parse_borrowed::<
                2,
            >(
                "[year][month][day]T[hour][minute][second]Z",
            )?)?;
        let mut entropy = [0u8; 16];
        fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let attempt = entropy
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        self.deployment = format!("{at}-{short}-{attempt}", short = &commit.as_str()[..12]);
        let mut record = DeploymentReport {
            attempt: DeploymentAttempt {
                schema: AttemptSchema::Deployment,
                status,
                deployment_id: self.deployment.clone(),
                candidate_commit: commit.clone(),
            },
            reason: reason.to_owned(),
            deployed_at: at,
            deployed_by: "dom0".into(),
            staging: self.request.staging.clone(),
            validator: self.request.validator.clone(),
            vault: self.request.vault.clone(),
            artifacts: BTreeMap::new(),
            details: DeploymentDetails::read(&self.operation),
        };
        for (key, _, member) in ARTIFACTS {
            let key = match *key {
                "system" => "resolved_system",
                "validated_system" => "system",
                other => other,
            };
            record
                .artifacts
                .insert(key.to_owned(), (*member).to_owned());
        }
        record.artifacts.insert("apply".into(), "apply.json".into());
        io::save(&self.operation.file("config-deployment.json"), &record)?;
        self.receipt(status, reason)?;
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path();
        fs::create_dir(directory.join("logs"))?;
        for (_, file, member) in ARTIFACTS {
            let content = match fs::read(self.operation.file(file)) {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(error) => return Err(error.into()),
            };
            fs::write(directory.join(member), content)?;
        }
        for (_, file, member) in LOGS {
            let content = match fs::read(self.operation.file(file)) {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(error) => return Err(error.into()),
            };
            fs::write(directory.join("logs").join(member), content)?;
        }
        fs::copy(
            self.operation.file("config-deployment.json"),
            directory.join("deployment.json"),
        )?;
        fs::copy(
            self.operation.file("config-apply.json"),
            directory.join("apply.json"),
        )?;
        let archive = self.operation.file("config-deployment.tar");
        let mut tar = tar::Builder::new(fs::File::create(&archive)?);
        for member in ["deployment.json", "apply.json"]
            .into_iter()
            .chain(ARTIFACTS.iter().map(|(_, _, member)| *member))
        {
            tar.append_path_with_name(directory.join(member), member)?;
        }
        for (_, _, member) in LOGS {
            let name = format!("logs/{member}");
            tar.append_path_with_name(directory.join(&name), &name)?;
        }
        tar.finish()?;
        drop(tar);
        self.archive_rpc(&archive)?;
        let receipt: DeploymentArchiveReceipt = io::result(
            &self
                .operation
                .file("config-apply-deployment-archive.stdout.log"),
            "airlock.config-vault-deployment.v1",
        )?;
        io::save(
            &self.operation.file("config-vault-deployment-archive.json"),
            &receipt,
        )?;
        ensure!(
            receipt.status == CheckStatus::Passed
                && receipt.deployment_status == status
                && receipt.deployment_id == self.deployment
                && receipt.candidate_commit == commit,
            "vault deployment attempt did not match or archival failed"
        );
        self.receipt(status, reason)?;
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        for prefix in ["last", "current"] {
            if prefix == "current" && status != CheckStatus::Passed {
                continue;
            }
            super::publish_group(&state, prefix, || {
                crate::store::copy_record(
                    &self.operation.file("config-deployment.json"),
                    &state.join(format!("{prefix}-deployment.json")),
                )?;
                crate::store::copy_record(
                    &self.operation.file("config-apply.json"),
                    &state.join(format!("{prefix}-config-apply.json")),
                )?;
                crate::store::replace_record(
                    &state.join(format!("{prefix}-deployment-id")),
                    format!("{identity}\n", identity = self.deployment).as_bytes(),
                    0o644,
                )?;
                crate::store::replace_record(
                    &state.join(format!("{prefix}-candidate-commit")),
                    format!("{commit}\n").as_bytes(),
                    0o644,
                )?;
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// Run the existing stage pipeline and preserve a failed result without inventing successful effects.
pub(super) fn execute(request: Request) -> Result<()> {
    ensure!(request.apply, "configuration apply requires --apply");
    const SETUP: &str = "setup-config.json";
    const SYSTEM: &str = "config-system-apply.json";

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
    let result: Result<()> = (|| {
        ensure!(
            ["full", "archive", "resolve", "setup", "system", "deploy"]
                .contains(&apply.stage.as_str()),
            "unsupported AIRLOCK_CONFIG_APPLY_STAGE: {stage}",
            stage = apply.stage
        );
        apply.operation.control_domain()?;
        if apply.stage != "deploy" {
            if apply.stage != "system" {
                apply.invalidate(SETUP)?;
            }
            apply.invalidate(SYSTEM)?;
        }
        let archived = apply.candidate()?;
        if apply.stage == "archive" {
            return Ok(());
        }
        let resolved = apply.resolve(&archived)?;
        if apply.stage == "resolve" {
            return Ok(());
        }
        let inputs = resolved.inputs()?;
        ensure!(
            apply
                .commit
                .as_ref()
                .is_some_and(|commit| inputs.commit() == commit.as_str()),
            "checked apply inputs belong to another candidate"
        );
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        let guard = super::writer(&state)?;
        if matches!(apply.stage.as_str(), "full" | "setup") {
            super::advance(&state, SETUP)?;
        }
        if matches!(apply.stage.as_str(), "full" | "setup")
            && let Err(error) = apply.setup(&inputs)
        {
            apply.archive(CheckStatus::Failed, "setup-config failed")?;
            return Err(error);
        }
        if matches!(apply.stage.as_str(), "full" | "setup") {
            apply.completed(SETUP)?;
        }
        if apply.stage == "setup" {
            return Ok(());
        }
        // A standalone host stage can run without setup. If this attempt has
        // a completed setup, check it before allowing any host side effects.
        let setup_proof = apply.operation.file(&format!("{SETUP}.completed"));
        if apply.stage == "system" && setup_proof.try_exists()? && setup_proof.metadata()?.len() > 0
        {
            apply.require_current(SETUP)?;
        }
        if matches!(apply.stage.as_str(), "full" | "system")
            && let Err(error) = host::execute_locked(&inputs.system(), &guard)
        {
            apply.archive(CheckStatus::Failed, "system apply failed")?;
            return Err(error.context("system apply failed"));
        }
        if matches!(apply.stage.as_str(), "full" | "system") {
            apply.completed(SYSTEM)?;
        }
        if apply.stage == "system" {
            return Ok(());
        }
        apply.require_current(SETUP)?;
        apply.require_current(SYSTEM)?;
        let setup: SetupSummary = crate::state::read(&apply.operation.file("setup-config.json"))?;
        ensure!(
            setup.status == ApplyStatus::Passed,
            "setup-config.json status is not passed"
        );
        let host: ApplyReceipt =
            crate::state::read(&apply.operation.file("config-system-apply.json"))?;
        ensure!(
            host.status == ApplyStatus::Passed,
            "config-system-apply.json status is not passed"
        );
        apply.archive(CheckStatus::Passed, "validated config candidate applied")
    })();
    let reason = match &result {
        Ok(()) if matches!(apply.stage.as_str(), "full" | "deploy") => {
            "validated config candidate applied".into()
        }
        Ok(()) => format!("configuration {stage} stage completed", stage = apply.stage),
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
    result
}
