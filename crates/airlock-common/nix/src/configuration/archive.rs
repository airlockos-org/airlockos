//! Candidate manifests, staging outcomes and vault archive evidence.

use super::{
    SubmittedConfiguration, ValidationRecord, invalid, optional_revision, references, vault,
};
use crate::{
    Result,
    admission::CheckStatus,
    identity::{ConfigurationHash, GitRevision},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Candidate manifest shared by staging, the vault, the validator, and dom0.
#[derive(Debug, Deserialize, Serialize)]
pub struct CandidateManifest {
    /// Closed staged-candidate schema.
    pub schema: CandidateSchema,
    /// Selected source commit.
    pub commit: GitRevision,
    /// Branch used when staging imports this candidate. Old manifests may omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Origin that produced the inert candidate archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_role: Option<crate::identity::GuestName>,
    /// Provenance label supplied by the source that created the archive.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<Option<String>>,
}

/// Closed staged source protocol.
#[derive(Debug, Deserialize, Serialize)]
pub enum CandidateSchema {
    /// Existing inert source bundle and manifest.
    #[serde(rename = "airlock.config-candidate.v1")]
    V1,
}

/// Wire version of the staging reply after receiving the vault's current candidate.
#[derive(Debug, Deserialize, Serialize)]
pub enum StagingImportSchema {
    /// Existing vault-to-staging initialization protocol.
    #[serde(rename = "airlock.config-staging-import-current.v1")]
    V1,
}

/// Work performed by staging in response to a candidate import.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StagingImportStatus {
    /// The repository was initialized from the candidate.
    Imported,
    /// The existing repository already selected this candidate.
    Current,
    /// Existing staged work was preserved.
    Skipped,
}

/// Completed response for import of a particular vault candidate.
#[derive(Debug, Deserialize, Serialize)]
pub struct StagingImportReceipt {
    /// Exact supported import protocol.
    pub schema: StagingImportSchema,
    /// Whether staging completed its import decision.
    pub status: CheckStatus,
    /// Outcome of the decision to initialize or preserve the staged worktree.
    pub import_status: StagingImportStatus,
    /// Explanation intended for the operator.
    pub reason: String,
    /// Repository selected by staging.
    pub repo: std::path::PathBuf,
    /// Commit present after import. The legacy wire format uses an empty string if there is none.
    #[serde(with = "optional_revision")]
    pub current_commit: Option<GitRevision>,
    /// Candidate that staging received and checked.
    pub candidate_commit: GitRevision,
    /// Porcelain status output of the existing worktree.
    pub dirty: String,
}

/// Existing archival response protocol, extended with mandatory content binding for apply.
#[derive(Debug, Serialize, Deserialize)]
pub enum ArchiveSchema {
    /// Archival and validation evidence, separate from deployment authority.
    #[serde(rename = "airlock.config-archive.v1")]
    V1,
}

/// Common archive result coordinates, also present in historical records without content binding.
#[derive(Debug, Serialize, Deserialize)]
pub struct ArchiveSummary {
    /// Supported archive response format.
    pub schema: ArchiveSchema,
    /// Archival outcome; failed archival cannot enter apply.
    pub status: CheckStatus,
    /// Candidate commit also checked against the original submission.
    pub candidate_commit: GitRevision,
}

/// Paths and observations recorded during candidate archival.
#[derive(Debug, Serialize, Deserialize)]
pub struct ArchiveRunEvidence {
    /// Staging VM supplying the submitted bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<String>,
    /// VM validating the evaluated candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator: Option<String>,
    /// VM retaining the candidate archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Service used to export the candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_export_service: Option<String>,
    /// Service used to validate candidate evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_validate_service: Option<String>,
    /// Service used to archive validated data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_service: Option<String>,
    /// Candidate commit reported by validation, or an empty string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_commit: Option<String>,
    /// Vault commit reported by archival, or an empty string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_commit: Option<String>,
    /// Bundle exported from staging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_candidate_tar: Option<PathBuf>,
    /// Bundle returned by validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated_candidate_tar: Option<PathBuf>,
    /// Evaluated topology in the validated archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<PathBuf>,
    /// Evaluated system declaration in the archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<PathBuf>,
    /// Report of domain references retained by validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_references: Option<PathBuf>,
    /// Log of commands issued during archive processing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_log: Option<PathBuf>,
    /// Diagnostics produced during export.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_stderr: Option<PathBuf>,
    /// Diagnostics produced by validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validate_stderr: Option<PathBuf>,
    /// Log of bundle verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_verify_log: Option<PathBuf>,
    /// Vault response log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_archive_log: Option<PathBuf>,
    /// Diagnostics from vault archival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_archive_stderr: Option<PathBuf>,
    /// Original domain-reference evidence, if available.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub domain_references_result: Option<Option<references::ReferenceReport>>,
    /// Original vault response, if available.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub vault_archive: Option<Option<vault::CandidateArchiveReceipt>>,
}

/// Successful validation and archival diagnostics from the archive command.
#[derive(Debug, Serialize, Deserialize)]
pub struct ArchiveSuccessEvidence {
    /// Paths and source observations shared across archive outcomes.
    #[serde(flatten)]
    pub run: ArchiveRunEvidence,
    /// Explanation supplied by successful validation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Protected archive result consumed by staged apply; older records lacking bindings fail closed.
#[derive(Debug, Serialize, Deserialize)]
pub struct ArchivedConfiguration {
    /// Archive outcome and its candidate identity.
    #[serde(flatten)]
    pub summary: ArchiveSummary,
    /// Original source captured before validation.
    pub submitted: SubmittedConfiguration,
    /// Exact validated archive snapshot retained by dom0.
    pub validated_candidate_sha256: ConfigurationHash,
    /// Full original validation evidence, not a reduced success flag.
    pub validation: ValidationRecord,
    /// Informational filenames, timings and vault results.
    #[serde(flatten)]
    pub details: ArchiveSuccessEvidence,
}

impl ArchivedConfiguration {
    /// Refuse failed or contradictory archive summaries; actual artifacts still require independent validation.
    pub fn check(&self) -> Result<()> {
        if self.summary.status != CheckStatus::Passed
            || self.validation.status != CheckStatus::Passed
            || self.summary.candidate_commit != self.submitted.commit
            || self.validation.commit != self.submitted.commit
        {
            return Err(invalid("consistent successful archive identity"));
        }
        Ok(())
    }
}
