//! Receipts returned by the configuration vault after recording authenticated archive requests.

use crate::{admission::CheckStatus, identity::GitRevision};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Documents that repeat a deployment's identity and outcome.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
pub enum AttemptSchema {
    /// Deployment envelope sent to the vault.
    #[serde(rename = "airlock.config-deployment.v1")]
    Deployment,
    /// Configuration apply report included as deployment evidence.
    #[serde(rename = "airlock.config-apply.v1")]
    Apply,
}

/// Attempt coordinates repeated in the deployment and apply archive documents.
#[derive(Deserialize, Serialize)]
pub struct DeploymentAttempt {
    /// Protocol role of this document within the deployment archive.
    pub schema: AttemptSchema,
    /// Reported outcome of applying the candidate.
    pub status: CheckStatus,
    /// Identity linking all records of the same attempt.
    pub deployment_id: String,
    /// Candidate applied during the attempt.
    pub candidate_commit: GitRevision,
}

/// Apply report coordinates shared by the dom0 writer and the configuration vault.
/// An early failure can lack a selected commit. Archival still requires a matching commit.
#[derive(Deserialize, Serialize)]
pub struct ApplyAttempt {
    /// Apply report protocol within the deployment archive.
    pub schema: AttemptSchema,
    /// Observed outcome of applying the candidate.
    pub status: CheckStatus,
    /// Identifier shared with the other documents for this deployment.
    pub deployment_id: String,
    /// Selected candidate, encoded as an empty string when apply failed before selection.
    #[serde(default, with = "super::optional_revision")]
    pub candidate_commit: Option<GitRevision>,
}

/// Version of the vault's candidate archive response.
#[derive(Debug, Deserialize, Serialize)]
pub enum CandidateArchiveSchema {
    /// Receipt from the existing offline configuration vault.
    #[serde(rename = "airlock.config-vault-archive.v1")]
    V1,
}

/// Whether archiving a candidate changed the vault repository.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateArchiveStatus {
    /// This request created a new vault revision.
    Archived,
    /// The same state was already recorded.
    Current,
}

/// Candidate archive receipt associated with the exact requested source revision.
#[derive(Debug, Deserialize, Serialize)]
pub struct CandidateArchiveReceipt {
    /// Supported candidate archive reply.
    pub schema: CandidateArchiveSchema,
    /// Result of recording the candidate in the vault.
    pub status: CheckStatus,
    /// Whether recording the candidate changed the vault repository.
    pub archive_status: CandidateArchiveStatus,
    /// Candidate the vault archived.
    pub candidate_commit: GitRevision,
    /// Vault repository head after the operation.
    pub vault_commit: GitRevision,
    /// Vault-local repository location for diagnostics.
    pub archive_repo: PathBuf,
}

/// Version of the vault's deployment archive response.
#[derive(Deserialize, Serialize)]
pub enum DeploymentArchiveSchema {
    /// Receipt from recording a configuration deployment attempt.
    #[serde(rename = "airlock.config-vault-deployment.v1")]
    V1,
}

/// Deployment archive receipt, binding the recorded outcome and attempt to its candidate.
#[derive(Deserialize, Serialize)]
pub struct DeploymentArchiveReceipt {
    /// Supported deployment archive reply.
    pub schema: DeploymentArchiveSchema,
    /// Result of recording the attempt in the vault.
    pub status: CheckStatus,
    /// Outcome of the submitted attempt, independent of archival success.
    pub deployment_status: CheckStatus,
    /// Identifier of the attempt actually archived.
    pub deployment_id: String,
    /// Source revision associated with that attempt.
    pub candidate_commit: GitRevision,
    /// Vault repository head after the operation.
    pub vault_commit: GitRevision,
    /// Vault-local repository location for diagnostics.
    pub archive_repo: PathBuf,
}
