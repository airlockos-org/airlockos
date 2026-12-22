//! Build configuration evidence and publish pointers only after a matching vault reply.

use super::members::{ARTIFACTS, LOGS};
use super::*;

#[derive(Deserialize, Serialize)]
pub(in crate::config) struct DeploymentReport {
    /// Shared identity and outcome of the attempt being archived.
    #[serde(flatten)]
    pub(in crate::config) attempt: DeploymentAttempt,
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
            setup: crate::state::read(&file(Generation::Setup.receipt())).ok(),
            system_apply: crate::state::read(&file(Generation::System.receipt())).ok(),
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
pub(in crate::config) struct ApplyReport {
    /// Identity and outcome that the vault checks against the deployment attempt.
    #[serde(flatten)]
    pub(in crate::config) attempt: ApplyAttempt,
    /// Explanation presented to the operator.
    reason: String,
    /// Final or partial operation selected by the caller.
    pub(in crate::config) stage: String,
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
    /// Publish the compatibility apply receipt with both paths and embedded observations.
    pub(super) fn receipt(&self, status: CheckStatus, reason: &str) -> Result<ApplyReport> {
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

    /// Retry only the existing transient qrexec connection failures, retaining the original payload.
    fn archive_rpc(&mut self, archive: &Path) -> Result<()> {
        let vm = self.request.vault.as_str();
        let service = io::setting(
            "AIRLOCK_CONFIG_DEPLOYMENT_ARCHIVE_SERVICE",
            "airlock.Config.ArchiveDeployment",
        );
        let output = self
            .operation
            .file("config-apply-deployment-archive.stdout.log");
        let errors = self
            .operation
            .file("config-apply-deployment-archive.stderr.log");
        self.operation.retry_rpc(
            io::Readiness::StartIfMissing,
            vm,
            &service,
            Some(archive),
            &output,
            &errors,
        )
    }

    /// Archive success or failure before updating the current/last deployment evidence pointers.
    pub(super) fn archive(&mut self, status: CheckStatus, reason: &str) -> Result<()> {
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
        let archive = self.bundle()?;
        self.acknowledge(&archive, status, &commit)?;
        self.receipt(status, reason)?;
        self.publish(status, &commit)
    }

    fn bundle(&self) -> Result<PathBuf> {
        let deployment = fs::read(self.operation.file("config-deployment.json"))?;
        let apply = fs::read(self.operation.file("config-apply.json"))?;
        let archive = self.operation.file("config-deployment.tar");
        let mut tar = tar::Builder::new(fs::File::create(&archive)?);
        let mtime = time::OffsetDateTime::now_utc()
            .unix_timestamp()
            .try_into()?;
        let mut append = |name: &str, bytes: &[u8]| -> Result<()> {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o600);
            header.set_mtime(mtime);
            header.set_size(bytes.len().try_into()?);
            tar.append_data(&mut header, name, bytes)?;
            Ok(())
        };
        append("deployment.json", &deployment)?;
        append("apply.json", &apply)?;
        for (prefix, files) in [("", ARTIFACTS), ("logs/", LOGS)] {
            for (_, file, member) in files {
                let content = match fs::read(self.operation.file(file)) {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                    Err(error) => return Err(error.into()),
                };
                append(&format!("{prefix}{member}"), &content)?;
            }
        }
        tar.finish()?;
        Ok(archive)
    }

    fn acknowledge(
        &mut self,
        archive: &Path,
        status: CheckStatus,
        commit: &GitRevision,
    ) -> Result<()> {
        self.archive_rpc(archive)?;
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
                && &receipt.candidate_commit == commit,
            "vault deployment attempt did not match or archival failed"
        );
        Ok(())
    }

    fn publish(&self, status: CheckStatus, commit: &GitRevision) -> Result<()> {
        let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
        for prefix in ["last", "current"] {
            if prefix == "current" && status != CheckStatus::Passed {
                continue;
            }
            crate::config::publish_group(&state, prefix, || {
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
