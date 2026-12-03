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
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde_json::json;
use std::{collections::BTreeMap, fs, path::PathBuf};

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
    let reason = match &result {
        Ok(_) => "config candidate validated in sys-config-validator".into(),
        Err(error) => format!("{error:#}"),
    };
    let mut details = BTreeMap::from([
        ("reason".into(), json!(reason)),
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
            // Failures may occur before a candidate or a validation record exists.
            details.extend([
                ("schema".into(), json!(ArchiveSchema::V1)),
                ("status".into(), json!(CheckStatus::Failed)),
                ("candidate_commit".into(), json!(commit)),
                ("submitted".into(), json!(submitted)),
                (
                    "validated_candidate_sha256".into(),
                    json!(validated_candidate_sha256),
                ),
                (
                    "validation".into(),
                    io::optional(&operation.file("config-candidate-validation.json")),
                ),
            ]);
            io::save(&path, &details)?;
            Err(error)
        }
    }
}
