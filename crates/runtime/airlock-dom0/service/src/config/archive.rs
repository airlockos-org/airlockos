//! Validate candidate artifacts in the existing offline validator and archive them in the vault.

use super::{
    candidate::{self, Candidate},
    io::{self, Operation},
    references,
};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArchiveSchema, ArchiveSummary, ArchivedConfiguration, SubmittedConfiguration,
        vault::CandidateArchiveReceipt,
    },
    identity::ConfigurationHash,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Existing archive command options, retaining role-specific environment defaults.
#[derive(Args)]
pub(crate) struct Request {
    /// Offline staging VM used only when no candidate archive was supplied.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_STAGING_VM",
        default_value = "sys-config-staging"
    )]
    staging: airlock_nix_core::identity::GuestName,
    /// Offline validator VM that returns evaluated and validated artifacts.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_VALIDATOR_VM",
        default_value = "sys-config-validator"
    )]
    validator: airlock_nix_core::identity::GuestName,
    /// Offline vault receiving the validated candidate.
    #[arg(
        long,
        env = "AIRLOCK_CONFIG_VAULT_VM",
        default_value = "sys-config-vault"
    )]
    vault: airlock_nix_core::identity::GuestName,
    /// Caller-supplied staged bundle and manifest; otherwise export them from staging.
    #[arg(long)]
    candidate_tar: Option<PathBuf>,
    /// Validate without requesting archival in the vault.
    #[arg(long)]
    validate_only: bool,
}

/// Informational failure receipt, which may be written before any candidate is available.
#[derive(Deserialize, Serialize)]
pub(super) struct ArchiveFailure<Details = BTreeMap<String, Value>> {
    // Version of the archive command's existing receipt.
    schema: ArchiveSchema,
    // Terminal outcome of this command.
    status: CheckStatus,
    // Error displayed to the caller, where supplied by the archive command.
    reason: Option<String>,
    // Known candidate identity, or an empty string if preflight failed first.
    #[serde(default)]
    candidate_commit: String,
    // Original submission if the staging step completed.
    submitted: Option<SubmittedConfiguration>,
    // Candidate digest if there were evaluated files to authenticate.
    validated_candidate_sha256: Option<ConfigurationHash>,
    // Partial validator feedback is for display only after a failed archive.
    #[serde(default)]
    validation: Value,
    // Other diagnostic paths and observations.
    #[serde(flatten)]
    details: Details,
}

#[derive(Serialize)]
struct ArchiveRunEvidence<'a> {
    /// Staging VM supplying the submitted bundle.
    staging: &'a str,
    /// VM validating the evaluated candidate.
    validator: &'a str,
    /// VM retaining the candidate archive.
    vault: &'a str,
    /// Service used to export the candidate.
    candidate_export_service: String,
    /// Service used to validate candidate evaluation.
    candidate_validate_service: String,
    /// Service used to archive validated data.
    archive_service: String,
    /// Candidate commit reported by validation, or an empty string.
    validation_commit: &'a str,
    /// Vault commit reported by archival, or an empty string.
    vault_commit: String,
    /// Bundle exported from staging.
    staged_candidate_tar: PathBuf,
    /// Bundle returned by validation.
    validated_candidate_tar: PathBuf,
    /// Evaluated topology in the validated archive.
    topology: PathBuf,
    /// Evaluated system declaration in the archive.
    system: PathBuf,
    /// Report of domain references retained by validation.
    domain_references: PathBuf,
    /// Log of commands issued during archive processing.
    command_log: PathBuf,
    /// Diagnostics produced during export.
    export_stderr: PathBuf,
    /// Diagnostics produced by validation.
    validate_stderr: PathBuf,
    /// Log of bundle verification.
    bundle_verify_log: PathBuf,
    /// Vault response log.
    vault_archive_log: PathBuf,
    /// Diagnostics from vault archival.
    vault_archive_stderr: PathBuf,
    /// Original domain-reference evidence, if available.
    domain_references_result: Value,
    /// Original vault response, if available.
    vault_archive: Value,
}

#[derive(Serialize)]
struct ArchiveSuccessEvidence<'a> {
    /// Paths and source observations shared across archive outcomes.
    #[serde(flatten)]
    run: ArchiveRunEvidence<'a>,
    /// Explanation supplied by successful validation.
    reason: &'static str,
}

/// Recover the command's failure explanation without treating it as candidate evidence.
pub(super) fn failure_reason(path: &Path) -> Option<String> {
    let failure: ArchiveFailure = crate::state::read(path).ok()?;
    match failure.status {
        CheckStatus::Failed => failure.reason,
        CheckStatus::Passed => None,
    }
}

/// Require exact original source, complete successful evidence and bound evaluated artifacts.
fn verify(operation: &mut Operation, submitted: &SubmittedConfiguration) -> Result<Candidate> {
    let archive = operation.file("config-candidate-validated.tar");
    let candidate = Candidate::load(operation, &archive, submitted, None)?;
    candidate.copy_evidence(operation, "config-candidate")?;
    references::validate(
        &operation.file("config-candidate-topology.json"),
        &operation.file("config-candidate-domain-references.json"),
    )?;
    Ok(candidate)
}

/// Preserve archive results on every handled failure without confusing them with deployment authority.
pub(super) fn execute(request: Request) -> Result<()> {
    let mut operation = Operation::new("config-archive")?;
    let staging = request.staging.as_str();
    let validator = request.validator.as_str();
    let vault = request.vault.as_str();
    let export = io::setting(
        "AIRLOCK_CONFIG_CANDIDATE_EXPORT_SERVICE",
        "airlock.Config.CandidateExport",
    );
    let validate = io::setting(
        "AIRLOCK_CONFIG_CANDIDATE_VALIDATE_SERVICE",
        "airlock.Config.ValidateCandidate",
    );
    let archive = io::setting(
        "AIRLOCK_CONFIG_ARCHIVE_SERVICE",
        "airlock.Config.ArchiveCandidate",
    );
    let mut commit = String::new();
    let mut vault_commit = String::new();
    let mut submitted = None;
    let mut validated_candidate_sha256 = None;
    let result: Result<Candidate> = (|| {
        operation.control_domain()?;
        if request.candidate_tar.is_none() {
            operation.offline(staging)?;
            operation.start(staging)?;
        }
        operation.offline(validator)?;
        operation.start(validator)?;
        if !request.validate_only {
            operation.offline(vault)?;
            operation.start(vault)?;
        }
        let staged = operation.file("config-candidate-staged.tar");
        let validated = operation.file("config-candidate-validated.tar");
        if let Some(candidate) = &request.candidate_tar {
            fs::copy(candidate, &staged)?;
        } else {
            operation.rpc(
                staging,
                &export,
                None,
                &staged,
                &operation.file("config-candidate-export.stderr.log"),
            )?;
        }
        let source = candidate::submitted(&staged)?;
        commit = source.commit.to_string();
        submitted = Some(source);
        operation.rpc(
            validator,
            &validate,
            Some(&staged),
            &validated,
            &operation.file("config-candidate-validate.stderr.log"),
        )?;
        let candidate = verify(
            &mut operation,
            submitted.as_ref().context("missing original submission")?,
        )?;
        validated_candidate_sha256 = Some(candidate.archive_hash().clone());
        if !request.validate_only {
            let output = operation.file("config-vault-archive.log");
            operation.rpc(
                vault,
                &archive,
                Some(&validated),
                &output,
                &operation.file("config-vault-archive.stderr.log"),
            )?;
            let archived: CandidateArchiveReceipt =
                io::result(&output, "airlock.config-vault-archive.v1")?;
            io::save(&operation.file("config-vault-archive.json"), &archived)?;
            ensure!(
                archived.status == CheckStatus::Passed
                    && archived.candidate_commit.as_str() == commit,
                "vault archived a different candidate or reported failure"
            );
            vault_commit = archived.vault_commit.to_string();
        }
        Ok(candidate)
    })();
    let details = ArchiveRunEvidence {
        staging,
        validator,
        vault,
        candidate_export_service: export,
        candidate_validate_service: validate,
        archive_service: archive,
        validation_commit: &commit,
        vault_commit,
        staged_candidate_tar: operation.file("config-candidate-staged.tar"),
        validated_candidate_tar: operation.file("config-candidate-validated.tar"),
        topology: operation.file("config-candidate-topology.json"),
        system: operation.file("config-candidate-system.json"),
        domain_references: operation.file("config-candidate-domain-references.json"),
        command_log: operation.file("config-archive.commands.log"),
        export_stderr: operation.file("config-candidate-export.stderr.log"),
        validate_stderr: operation.file("config-candidate-validate.stderr.log"),
        bundle_verify_log: operation.file("config-candidate-bundle-verify.log"),
        vault_archive_log: operation.file("config-vault-archive.log"),
        vault_archive_stderr: operation.file("config-vault-archive.stderr.log"),
        domain_references_result: io::optional(
            &operation.file("config-candidate-domain-references.json"),
        ),
        vault_archive: io::optional(&operation.file("config-vault-archive.json")),
    };
    let path = operation.file("config-archive.json");
    match result {
        Ok(candidate) => {
            let submitted = submitted.context("missing original submission")?;
            let receipt = ArchivedConfiguration {
                summary: ArchiveSummary {
                    schema: ArchiveSchema::V1,
                    status: CheckStatus::Passed,
                    candidate_commit: submitted.commit.clone(),
                },
                submitted,
                validated_candidate_sha256: candidate.archive_hash().clone(),
                validation: candidate.validated().record().clone(),
                details: ArchiveSuccessEvidence {
                    run: details,
                    reason: "config candidate validated in sys-config-validator",
                },
            };
            io::save(&path, &receipt)?;
            println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
            Ok(())
        }
        Err(error) => {
            let receipt = ArchiveFailure {
                schema: ArchiveSchema::V1,
                status: CheckStatus::Failed,
                reason: Some(format!("{error:#}")),
                candidate_commit: commit.clone(),
                submitted,
                validated_candidate_sha256,
                validation: io::optional(&operation.file("config-candidate-validation.json")),
                details,
            };
            io::save(&path, &receipt)?;
            Err(error)
        }
    }
}
