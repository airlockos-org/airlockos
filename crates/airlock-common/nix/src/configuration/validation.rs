//! Validator wire evidence and its binding to independently measured artifacts.

use super::{CandidateManifest, file_hash, invalid};
use crate::{
    Result,
    admission::CheckStatus,
    identity::{ConfigurationHash, GitRevision},
};
use airlock_machine_planning::validation as verified;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Mandatory successful checks, in the order used by the independent completeness specification.
pub const REQUIRED_CHECKS: [CheckKind; 11] = [
    CheckKind::Manifest,
    CheckKind::Bundle,
    CheckKind::Clone,
    CheckKind::Clean,
    CheckKind::Flake,
    CheckKind::TopologyEval,
    CheckKind::TopologySchema,
    CheckKind::TopologyReferences,
    CheckKind::SystemEval,
    CheckKind::SystemSchema,
    CheckKind::SystemReferences,
];

/// Closed validation protocol; older unbound receipts require fresh validation before apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationSchema {
    /// Complete content-bound validation evidence.
    #[serde(rename = "airlock.config-validation.v2")]
    V2,
}

/// Role expected on the authenticated offline validation channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidatorRole {
    /// The existing offline configuration validator; this marker alone authenticates no sender.
    #[serde(rename = "sys-config-validator")]
    Validator,
}

/// Named validation checks; unknown names cannot silently become optional checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckKind {
    /// Staged manifest source identity.
    #[serde(rename = "candidate-manifest")]
    Manifest,
    /// Source bundle integrity and declared head.
    #[serde(rename = "git-bundle-verify")]
    Bundle,
    /// Exact source checkout.
    #[serde(rename = "git-clone")]
    Clone,
    /// Absence of uncommitted source changes.
    #[serde(rename = "git-clean")]
    Clean,
    /// Offline flake evaluation checks.
    #[serde(rename = "nix-flake-check-no-build")]
    Flake,
    /// Evaluated topology output.
    #[serde(rename = "nix-eval-airlock-topology")]
    TopologyEval,
    /// Supported topology shape.
    #[serde(rename = "airlock-topology-json")]
    TopologySchema,
    /// Declared VM source references.
    #[serde(rename = "nix-template-source-refs-dry-run")]
    TopologyReferences,
    /// Evaluated host output.
    #[serde(rename = "nix-eval-airlock-system")]
    SystemEval,
    /// Supported host configuration shape.
    #[serde(rename = "airlock-system-json")]
    SystemSchema,
    /// Declared host source references.
    #[serde(rename = "nix-system-source-refs-dry-run")]
    SystemReferences,
    /// Optional full build, whose explicit skip does not stand in for a mandatory check.
    #[serde(rename = "nix-flake-check")]
    FullBuild,
}

impl CheckKind {
    /// Exhaustively project known wire names into the production completeness checker.
    fn code(self) -> u8 {
        match self {
            Self::Manifest => 0,
            Self::Bundle => 1,
            Self::Clone => 2,
            Self::Clean => 3,
            Self::Flake => 4,
            Self::TopologyEval => 5,
            Self::TopologySchema => 6,
            Self::TopologyReferences => 7,
            Self::SystemEval => 8,
            Self::SystemSchema => 9,
            Self::SystemReferences => 10,
            Self::FullBuild => 11,
        }
    }
}

/// Recorded outcome; skipped mandatory work never counts as success.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// The check completed successfully.
    Passed,
    /// The check failed.
    Failed,
    /// An optional check was deliberately not run.
    Skipped,
}

impl CheckOutcome {
    /// Preserve all three outcome meanings at the verified boundary.
    fn evidence(self) -> verified::Status {
        match self {
            Self::Passed => verified::Status::Passed,
            Self::Failed => verified::Status::Failed,
            Self::Skipped => verified::Status::Skipped,
        }
    }
}

/// One check and its non-authoritative diagnostic details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationCheck {
    /// Supported check identity.
    pub name: CheckKind,
    /// Actual check outcome.
    pub status: CheckOutcome,
    /// Paths and observations supplied by the validator.
    #[serde(flatten)]
    pub evidence: ValidationCheckEvidence,
    /// Logs and diagnostic fields, excluded from permission decisions.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

impl ValidationCheck {
    /// Require all mandatory outcomes exactly once before the validator reports
    /// success. Receivers still authenticate the submission and artifacts independently.
    pub fn complete(checks: &[Self]) -> bool {
        verified::check_complete(&Self::project(checks))
    }

    fn project(checks: &[Self]) -> Vec<verified::Check> {
        checks
            .iter()
            .map(|check| verified::Check {
                kind: check.name.code(),
                status: check.status.evidence(),
            })
            .collect()
    }
}

/// Diagnostic observations shared by the individual configuration validation checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationCheckEvidence {
    /// Log path from the validator operation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub log: Option<Option<PathBuf>>,
    /// Submitted manifest checked by the validator.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub manifest: Option<Option<PathBuf>>,
    /// Failure explanation containing the original error context.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub error: Option<Option<String>>,
    /// Worktree changes observed by the clean check.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub details: Option<Option<String>>,
    /// Nix attribute selected for evaluation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub attr: Option<Option<String>>,
    /// Evaluated document produced by the check.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub output: Option<Option<PathBuf>>,
    /// Evaluated document checked by schema validation.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub path: Option<Option<PathBuf>>,
}

/// Digests of the exact files exported by the validator, without reserializing their JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactHashes {
    /// Original submitted Git bundle bytes.
    pub bundle: ConfigurationHash,
    /// Original submitted manifest bytes.
    pub manifest: ConfigurationHash,
    /// Evaluated topology bytes.
    pub topology: ConfigurationHash,
    /// Evaluated host contract bytes.
    pub system: ConfigurationHash,
}

impl ArtifactHashes {
    /// Hash the exact candidate files without executing or reserializing their contents.
    pub fn read(directory: &Path) -> Result<Self> {
        Ok(Self {
            bundle: file_hash(&directory.join("config.bundle"))?,
            manifest: file_hash(&directory.join("manifest.json"))?,
            topology: file_hash(&directory.join("topology.json"))?,
            system: file_hash(&directory.join("system.json"))?,
        })
    }
}

/// Only this fixed optional archive may carry generated Rust/Rusix build inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreparedArchive {
    /// Generated source archive, interpreted as data in dom0.
    #[serde(rename = "prepared-source.tar")]
    Source,
}

/// Generated-source identity recorded by the validator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedSource {
    /// Fixed generated-source archive member.
    pub archive: PreparedArchive,
    /// Digest of its complete archive bytes.
    pub sha256: ConfigurationHash,
}

/// Content-bound validation response. Decoding does not establish that checks succeeded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationRecord {
    /// Closed content-bound protocol version.
    pub schema: ValidationSchema,
    /// Summary outcome, checked together with every required individual result.
    pub status: CheckStatus,
    /// Human diagnostic retained on both success and failure.
    pub reason: String,
    /// Expected offline role; authenticated transport remains a separate requirement.
    pub validator_role: ValidatorRole,
    /// Source commit claimed by validation.
    pub commit: GitRevision,
    /// Complete exported artifact identity; failed validation may lack outputs.
    pub artifacts: Option<ArtifactHashes>,
    /// Generated-source identity, absent only for candidates not requiring it.
    pub prepared_source: Option<PreparedSource>,
    /// Named evidence, including deliberate skips.
    pub checks: Vec<ValidationCheck>,
}

/// Original submitted source identity, captured before contacting the validator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmittedConfiguration {
    /// Exact requested Git source.
    pub commit: GitRevision,
    /// Digest of its submitted bundle.
    pub bundle: ConfigurationHash,
    /// Digest of its submitted manifest.
    pub manifest: ConfigurationHash,
}

impl SubmittedConfiguration {
    /// Preserve every source coordinate at the verified boundary.
    fn evidence(&self) -> verified::Source {
        verified::Source {
            commit: self.commit.to_string(),
            bundle: self.bundle.to_string(),
            manifest: self.manifest.to_string(),
        }
    }
}

/// Complete validated-candidate identity retained by resolution records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationIdentity {
    /// Original submitted source.
    pub source: SubmittedConfiguration,
    /// Evaluated topology content.
    pub topology: ConfigurationHash,
    /// Evaluated host content.
    pub system: ConfigurationHash,
    /// Optional generated-source content, including its presence.
    pub prepared: Option<ConfigurationHash>,
}

impl ConfigurationIdentity {
    /// Project the complete identity without dropping optional-source presence.
    pub(super) fn evidence(&self) -> verified::Binding {
        verified::Binding {
            source: self.source.evidence(),
            topology: self.topology.to_string(),
            system: self.system.to_string(),
            prepared: self.prepared.as_ref().map(ToString::to_string),
        }
    }
}

impl ValidationRecord {
    /// Read the claimed content identity; only [`super::ValidatedConfiguration::check`] authenticates it.
    pub fn identity(&self) -> Result<ConfigurationIdentity> {
        let artifacts = self
            .artifacts
            .as_ref()
            .ok_or_else(|| invalid("missing evaluated artifact hashes"))?;
        Ok(ConfigurationIdentity {
            source: SubmittedConfiguration {
                commit: self.commit.clone(),
                bundle: artifacts.bundle.clone(),
                manifest: artifacts.manifest.clone(),
            },
            topology: artifacts.topology.clone(),
            system: artifacts.system.clone(),
            prepared: self.prepared_source.as_ref().map(|p| p.sha256.clone()),
        })
    }

    /// Bind the declared results to the independent measurements of this submission.
    pub(super) fn authenticate(
        &self,
        submitted: &SubmittedConfiguration,
        actual: &ConfigurationIdentity,
        manifest: &CandidateManifest,
    ) -> Result<(ConfigurationIdentity, verified::Validated)> {
        let identity = self.identity()?;
        let checks = ValidationCheck::project(&self.checks);
        let status = match self.status {
            CheckStatus::Passed => verified::Status::Passed,
            CheckStatus::Failed => verified::Status::Failed,
        };
        let evidence = verified::Validated::check(
            submitted.evidence(),
            identity.evidence(),
            &actual.evidence(),
            manifest.commit.as_str(),
            status,
            checks,
        )
        .ok_or_else(|| {
            invalid("complete successful validation of the exact submitted artifacts")
        })?;
        Ok((identity, evidence))
    }
}
