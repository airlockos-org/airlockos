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
use serde_json::{Value, json};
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
struct ArchiveFailure {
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
    details: BTreeMap<String, Value>,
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
    let mut details = BTreeMap::from([
        ("staging".into(), json!(staging)),
        ("validator".into(), json!(validator)),
        ("vault".into(), json!(vault)),
        ("candidate_export_service".into(), json!(export)),
        ("candidate_validate_service".into(), json!(validate)),
        ("archive_service".into(), json!(archive)),
        ("validation_commit".into(), json!(commit)),
        ("vault_commit".into(), json!(vault_commit)),
    ]);
    for (key, file) in [
        ("staged_candidate_tar", "config-candidate-staged.tar"),
        ("validated_candidate_tar", "config-candidate-validated.tar"),
        ("topology", "config-candidate-topology.json"),
        ("system", "config-candidate-system.json"),
        (
            "domain_references",
            "config-candidate-domain-references.json",
        ),
        ("command_log", "config-archive.commands.log"),
        ("export_stderr", "config-candidate-export.stderr.log"),
        ("validate_stderr", "config-candidate-validate.stderr.log"),
        ("bundle_verify_log", "config-candidate-bundle-verify.log"),
        ("vault_archive_log", "config-vault-archive.log"),
        ("vault_archive_stderr", "config-vault-archive.stderr.log"),
    ] {
        details.insert(key.into(), json!(operation.file(file)));
    }
    for (key, file) in [
        (
            "domain_references_result",
            "config-candidate-domain-references.json",
        ),
        ("vault_archive", "config-vault-archive.json"),
    ] {
        details.insert(key.into(), io::optional(&operation.file(file)));
    }
    let path = operation.file("config-archive.json");
    match result {
        Ok(candidate) => {
            let submitted = submitted.context("missing original submission")?;
            details.insert(
                "reason".into(),
                json!("config candidate validated in sys-config-validator"),
            );
            let receipt = ArchivedConfiguration {
                summary: ArchiveSummary {
                    schema: ArchiveSchema::V1,
                    status: CheckStatus::Passed,
                    candidate_commit: submitted.commit.clone(),
                },
                submitted,
                validated_candidate_sha256: candidate.archive_hash().clone(),
                validation: candidate.validated().record().clone(),
                details,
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
                candidate_commit: commit,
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
