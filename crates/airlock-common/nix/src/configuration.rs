//! Content-bound configuration validation shared by the offline validator, dom0 and vault.
//! Checked values describe source and content; existing Qubes policy and explicit administration supply permission.

use crate::{
    Error, Result,
    admission::CheckStatus,
    identity::{ConfigurationHash, GitRevision, GuestName, LockHash},
    store_path::StoreArtifact,
};
use airlock_machine_planning::validation as verified;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};

/// Validated candidate archive in wire order. Only the final prepared source is optional.
pub const CANDIDATE_MEMBERS: &[&str] = &[
    "config.bundle",
    "validation.json",
    "manifest.json",
    "topology.json",
    "system.json",
    "prepared-source.tar",
];

/// Required files exported even when the validator omits the prepared source.
pub const REQUIRED_CANDIDATE_MEMBERS: &[&str] = CANDIDATE_MEMBERS.split_last().unwrap().1;

pub mod system;

pub mod vault;

pub mod setup;

pub mod references;

pub mod topology;

crate::wire::string_enum! {
    /// Format of the pinned flake input manifest placed in the builder image.
    pub enum OfflineInputsSchema("offline flake input schema") {
        /// Machine lock identity paired with immutable input paths.
        V1 => "airlock.sys-agent-offline-inputs.v1",
    }
}

/// Pinned inputs shared by image preparation, admission, and the offline worker.
#[derive(Deserialize, Serialize)]
pub struct OfflineInputs {
    /// Exact input manifest protocol.
    pub schema: OfflineInputsSchema,
    /// Originating machine revision. Older inputs identify only the lock file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<GitRevision>,
    /// Lock bytes against which the worker checks its actual checkout.
    pub lock_hash: LockHash,
    /// Flake input or nested input name and its pinned source location.
    pub inputs: BTreeMap<String, StoreArtifact>,
}

crate::wire::string_enum! {
    /// Schema identifiers of the resolver's retained build evidence.
    pub enum SourceBuildSchema ("configuration source build schema") {
        /// Build evidence for Qubes templates.
        Template => "airlock.template-builds.v1",
        /// Build evidence for sources belonging to native Linux domains.
        LinuxDomain => "airlock.nix-domain-builds.v1",
        /// Build evidence for host profile and boot sources.
        System => "airlock.system-builds.v1",
    }
}

impl SourceBuildSchema {
    /// Artifact name used in the compatibility build report and combined log.
    pub const fn family(self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::LinuxDomain => "nix-domain",
            Self::System => "system",
        }
    }
}

/// Admitted local source trees used to compile an editable configuration candidate.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    /// Pinned nixpkgs source used for target package and module evaluation.
    pub nixpkgs: String,
    /// Pinned compatibility package source used for Qubes libvirt.
    pub libvirt: String,
    /// Upstream Qubes modules and overlays.
    pub qubes: String,
    /// Machine integration patches, assets and generated seed artifacts.
    pub machine: String,
    /// Native application and authoring workspace.
    pub applications: String,
}

impl Sources {
    /// Use the known source names within an admitted configuration input directory.
    pub fn under(root: &str) -> Self {
        let separator = if root.is_empty() || root.ends_with('/') {
            ""
        } else {
            "/"
        };
        let path = |input| format!("{root}{separator}{input}");
        Self {
            nixpkgs: path("nixpkgs"),
            libvirt: path("nixpkgs-libvirt_10_5"),
            qubes: path("nixos-qubes"),
            machine: path("airlock-support"),
            applications: path("airlock-apps"),
        }
    }
}

impl Default for Sources {
    /// Use the read-only input mount supplied to configuration VMs.
    fn default() -> Self {
        Self::under("/etc/airlock/config-inputs")
    }
}

/// Recorded outcome of an attempted operation or one of its phases.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    /// The operation completed successfully.
    Passed,
    /// The operation returned an error.
    Failed,
    /// No operation was requested or attempted.
    Skipped,
    /// An attempt started and has yet to publish its result.
    Unknown,
}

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
    fn evidence(&self) -> verified::Binding {
        verified::Binding {
            source: self.source.evidence(),
            topology: self.topology.to_string(),
            system: self.system.to_string(),
            prepared: self.prepared.as_ref().map(ToString::to_string),
        }
    }
}

impl ValidationRecord {
    /// Read the claimed content identity; only [`ValidatedConfiguration::check`] authenticates it.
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
}

/// Canonical input directory names used when exporting to staging and verification VMs.
pub const INPUT_NAMES: [&str; 5] = [
    "airlock-apps",
    "airlock-support",
    "nixos-qubes",
    "nixpkgs",
    "nixpkgs-libvirt_10_5",
];

/// Version of the input archive shared by dom0 and the receiving VM.
#[derive(Debug, Deserialize, Serialize)]
pub enum ConfigurationInputsSchema {
    /// Checked Nix store artifacts indexed by their canonical names.
    #[serde(rename = "airlock.config-inputs.v1")]
    V1,
}

/// Store artifacts exported as configuration source inputs.
#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigurationInputs {
    /// Supported input archive format.
    pub schema: ConfigurationInputsSchema,
    /// Exact locations of the transmitted input roots or their child directories.
    pub inputs: BTreeMap<String, crate::store_path::StoreArtifact>,
}

/// Named outputs from the legacy Nix expression that produces input sources.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatedInputs {
    /// Nixpkgs source selected for the configuration.
    nixpkgs: crate::store_path::StoreArtifact,
    /// Legacy Nixpkgs source carrying the supported libvirt version.
    nixpkgs_libvirt105: crate::store_path::StoreArtifact,
    /// Upstream NixOS Qubes source.
    nixos_qubes: crate::store_path::StoreArtifact,
    /// Shared Airlock support library source.
    airlock_support: crate::store_path::StoreArtifact,
    /// Optional Airlock application authoring source in older inputs.
    airlock_apps: Option<crate::store_path::StoreArtifact>,
}

impl From<EvaluatedInputs> for ConfigurationInputs {
    fn from(value: EvaluatedInputs) -> Self {
        let mut inputs: BTreeMap<_, _> = [
            ("nixpkgs".into(), value.nixpkgs),
            ("nixpkgs-libvirt_10_5".into(), value.nixpkgs_libvirt105),
            ("nixos-qubes".into(), value.nixos_qubes),
            ("airlock-support".into(), value.airlock_support),
        ]
        .into();
        if let Some(apps) = value.airlock_apps {
            inputs.insert("airlock-apps".into(), apps);
        }

        Self {
            schema: ConfigurationInputsSchema::V1,
            inputs,
        }
    }
}

/// Installed source manifests support both the original Nix projection and the archive form.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum InstalledInputs {
    /// An explicit archive-version manifest.
    Manifest(ConfigurationInputs),
    /// Original named source outputs written by Nix.
    Evaluated(EvaluatedInputs),
}

impl From<InstalledInputs> for ConfigurationInputs {
    fn from(value: InstalledInputs) -> Self {
        match value {
            InstalledInputs::Manifest(inputs) => inputs,
            InstalledInputs::Evaluated(inputs) => inputs.into(),
        }
    }
}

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

mod optional_revision {
    use crate::identity::GitRevision;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    /// Retain the existing empty string representation when there is no commit.
    pub(super) fn serialize<S: Serializer>(
        commit: &Option<GitRevision>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(commit.as_ref().map_or("", GitRevision::as_str))
    }

    /// Check populated commit identities and accept the explicit legacy empty string.
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        decoder: D,
    ) -> Result<Option<GitRevision>, D::Error> {
        let value = String::deserialize(decoder)?;
        if value.is_empty() {
            Ok(None)
        } else {
            value.try_into().map(Some).map_err(D::Error::custom)
        }
    }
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

/// Raw received documents; none is accepted before its digest and shape are checked.
pub struct CandidateDocuments {
    /// Exact submitted manifest bytes.
    pub manifest: Vec<u8>,
    /// Exact evaluated topology bytes.
    pub topology: Vec<u8>,
    /// Exact evaluated host bytes.
    pub system: Vec<u8>,
}

impl CandidateDocuments {
    /// Read bounded documents from a private extracted snapshot, preserving the exact bytes being hashed.
    pub fn read(directory: &Path) -> Result<Self> {
        fn read(path: &Path) -> Result<Vec<u8>> {
            let input = std::fs::File::open(path)
                .map_err(|e| crate::error::io_error("open configuration document", path, e))?;
            let mut bytes = Vec::new();
            input
                .take(16 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| crate::error::io_error("read configuration document", path, e))?;
            if bytes.len() > 16 * 1024 * 1024 {
                return Err(Error::RecordTooLarge {
                    path: path.to_owned(),
                    limit: 16 * 1024 * 1024,
                });
            }
            Ok(bytes)
        }
        Ok(Self {
            manifest: read(&directory.join("manifest.json"))?,
            topology: read(&directory.join("topology.json"))?,
            system: read(&directory.join("system.json"))?,
        })
    }
}

/// Independently inspected non-JSON artifacts from the same private received snapshot.
pub struct CandidateFiles {
    /// Head independently read by Git from the received bundle.
    pub bundle_commit: GitRevision,
    /// Actual bundle content digest.
    pub bundle: ConfigurationHash,
    /// Actual optional generated archive digest.
    pub prepared: Option<ConfigurationHash>,
}

// Match Python json.dumps(sort_keys=True), including separators and ASCII escapes.
// Existing protected review fingerprints and generation history use that encoding.
fn python_json(value: &Value) -> std::result::Result<String, serde_json::Error> {
    fn string(s: &str) -> std::result::Result<String, serde_json::Error> {
        let encoded = serde_json::to_string(s)?;
        let mut out = String::new();
        for c in encoded.chars() {
            if c.is_ascii() {
                out.push(c)
            } else {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
        Ok(out)
    }
    Ok(match value {
        Value::String(s) => string(s)?,
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(python_json)
                .collect::<std::result::Result<Vec<_>, _>>()?
                .join(", ")
        ),
        Value::Object(o) => {
            let sorted: std::collections::BTreeMap<_, _> = o.iter().collect();
            format!(
                "{{{}}}",
                sorted
                    .into_iter()
                    .map(|(k, v)| Ok(format!("{}: {}", string(k)?, python_json(v)?)))
                    .collect::<std::result::Result<Vec<_>, serde_json::Error>>()?
                    .join(", ")
            )
        }
        _ => serde_json::to_string(value)?,
    })
}

/// Fingerprint an evaluated record with the established sorted, ASCII JSON encoding.
pub fn record_digest(value: &Value) -> Result<ConfigurationHash> {
    let canonical = python_json(value).map_err(|source| Error::Json {
        path: "canonical configuration".into(),
        source,
    })?;
    Ok(content_hash(canonical.as_bytes()))
}

/// Hash exactly the supplied bytes, without changing whitespace or JSON ordering.
pub fn content_hash(bytes: &[u8]) -> ConfigurationHash {
    format!("{hash:x}", hash = Sha256::digest(bytes))
        .parse()
        .expect("SHA-256 produces lowercase hexadecimal")
}

/// Stream an artifact digest; the caller must supply a stable, authenticated file snapshot.
pub fn file_hash(path: &Path) -> Result<ConfigurationHash> {
    let mut input = std::fs::File::open(path)
        .map_err(|e| crate::error::io_error("open configuration artifact", path, e))?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let count = input
            .read(&mut buffer)
            .map_err(|e| crate::error::io_error("hash configuration artifact", path, e))?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    format!("{hash:x}", hash = hash.finalize()).parse()
}

/// Keep correspondence failures distinguishable from transport errors.
fn invalid(expected: &'static str) -> Error {
    Error::InvalidField {
        field: "validated configuration",
        expected,
    }
}

/// Decode one already bounded protocol document, rejecting ambiguous duplicate fields.
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], origin: &str) -> Result<T> {
    crate::state::parse_json(bytes, Path::new(origin))
}

/// Evaluated declarations and their full JSON, kept for exact extension-preserving comparison.
struct Documents {
    /// Complete topology used for sealing and equality checks.
    topology: Value,
    /// Complete host declaration used for sealing and equality checks.
    system: Value,
    /// Source declarations that can participate in topology resolution.
    topology_shape: topology::EvaluatedTopology,
    /// Source declarations that can participate in host resolution.
    system_shape: system::SystemConfiguration,
}

/// Check supported document shapes; the content binding covers all their remaining fields.
fn documents(topology: &[u8], system: &[u8]) -> Result<Documents> {
    let topology: Value = decode(topology, "topology.json")?;
    let system: Value = decode(system, "system.json")?;
    let topology_shape =
        topology::EvaluatedTopology::deserialize(&topology).map_err(|source| Error::Json {
            path: "topology.json".into(),
            source,
        })?;
    let system_shape =
        system::SystemConfiguration::deserialize(&system).map_err(|source| Error::Json {
            path: "system.json".into(),
            source,
        })?;
    Ok(Documents {
        topology,
        system,
        topology_shape,
        system_shape,
    })
}

/// Fixed outcome describing the Linux domains whose sources were materialized.
#[derive(Deserialize, Serialize)]
pub struct DomainMaterializations {
    /// Schema of the materialization report, absent in direct setup observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Exact materialized domain identities and descriptive configuration.
    pub domains: Vec<MaterializedDomain>,
}

/// Report fields for one Linux domain, retaining upstream settings and source descriptors.
#[derive(Deserialize, Serialize)]
pub struct MaterializedDomain {
    /// Domain being materialized.
    pub domain: GuestName,
    /// Evaluated Qubes class.
    pub class: Option<String>,
    /// Requested Qubes label.
    pub label: Option<String>,
    /// Evaluated NetVM spelling, including upstream sentinel values.
    pub netvm: Option<String>,
    /// Qubes preference settings.
    #[serde(default, deserialize_with = "null_settings")]
    pub prefs: BTreeMap<String, topology::QubesScalar>,
    /// Upstream feature extensions.
    #[serde(default, deserialize_with = "null_settings")]
    pub features: BTreeMap<String, topology::QubesScalar>,
    /// VM service settings.
    #[serde(default, deserialize_with = "null_settings")]
    pub services: BTreeMap<String, bool>,
    /// Device classes and assignments.
    #[serde(default, deserialize_with = "null_settings")]
    pub devices: BTreeMap<String, Value>,
    /// Source and storage descriptors as originally evaluated.
    #[serde(flatten)]
    pub backend: MaterializedBackend,
}

fn null_settings<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<BTreeMap<String, T>, D::Error> {
    Ok(Option::deserialize(decoder)?.unwrap_or_default())
}

/// Materialized backend descriptors, including extensions inside each original descriptor.
#[derive(Deserialize, Serialize)]
pub struct MaterializedBackend {
    /// Immutable guest system source.
    pub system: Option<MaterializedArtifact>,
    /// Kernel selection and its source.
    pub kernel: Option<topology::BootComponent>,
    /// Optional initrd declaration.
    pub initrd: Option<topology::BootComponent>,
    /// Optional kernel modules declaration.
    pub modules: Option<topology::BootComponent>,
    /// Root image declaration.
    pub root: Option<MaterializedArtifact>,
    /// Immutable store declaration.
    pub store: Option<MaterializedArtifact>,
    /// Persistent and volatile state declarations.
    pub state: Option<topology::PrivateState>,
}

/// Source and layout metadata for a materialized system, root image, or store view.
#[derive(Deserialize, Serialize)]
pub struct MaterializedArtifact {
    /// Resolved artifact path included in the report.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<Option<String>>,
    /// Declared source reference before materialization.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_ref: Option<Option<topology::ArtifactReference>>,
    /// Image or store layout selected by the evaluator.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<Option<String>>,
    /// Whether the backing device is mounted read-only.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_only: Option<Option<bool>>,
    /// Guest mountpoint for the reported store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mountpoint: Option<Option<String>>,
    /// Guest-facing block device backing the store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub device: Option<Option<String>>,
    /// Guest-facing block device supplying store data.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub blob_device: Option<Option<String>>,
    /// Device name emitted under the evaluator’s alternate key.
    #[serde(
        rename = "blobDevice",
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_blob_device: Option<Option<String>>,
    /// Driver selected for the store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub view_backend: Option<Option<String>>,
    /// Driver name emitted under the evaluator’s alternate key.
    #[serde(
        rename = "viewBackend",
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_view_backend: Option<Option<String>>,
    /// Other evaluator fields retained in the descriptive report.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl MaterializedDomain {
    /// Project the report from the existing lossless topology after source resolution.
    pub fn from_domain(domain: GuestName, declaration: &Value) -> Result<Self> {
        #[derive(Deserialize)]
        struct Settings {
            /// Evaluated Qubes class.
            class: Option<String>,
            /// Requested Qubes label.
            label: Option<String>,
            /// Evaluated network provider.
            netvm: Option<String>,
            /// Upstream preferences.
            #[serde(default, deserialize_with = "null_settings")]
            prefs: BTreeMap<String, topology::QubesScalar>,
            /// Upstream features.
            #[serde(default, deserialize_with = "null_settings")]
            features: BTreeMap<String, topology::QubesScalar>,
            /// Upstream services.
            #[serde(default, deserialize_with = "null_settings")]
            services: BTreeMap<String, bool>,
            /// Upstream device assignments.
            #[serde(default, deserialize_with = "null_settings")]
            devices: BTreeMap<String, Value>,
            /// Original backend descriptors.
            backend: MaterializedBackend,
        }

        let settings = Settings::deserialize(declaration).map_err(|source| Error::Json {
            path: "<materialized domain>".into(),
            source,
        })?;
        Ok(Self {
            domain,
            class: settings.class,
            label: settings.label,
            netvm: settings.netvm,
            prefs: settings.prefs,
            features: settings.features,
            services: settings.services,
            devices: settings.devices,
            backend: settings.backend,
        })
    }
}

/// Location supplied by the typed source inventories in topology and system documents.
pub enum SourceLocation {
    /// Template key in the topology.
    Template(String),
    /// Linux domain and its declared source-bearing backend component.
    Linux {
        /// Evaluated domain identity.
        domain: String,
        /// Component named by the Linux source inventory.
        component: &'static str,
    },
    /// Host descriptor path supplied by the dom0 source inventory.
    Host(&'static str),
}

impl SourceLocation {
    fn path(&self) -> Vec<&str> {
        match self {
            Self::Template(name) => vec!["templates", name],
            Self::Linux { domain, component } => vec!["domains", domain, "backend", component],
            Self::Host(location) => location.split('.').collect(),
        }
    }

    /// Locate the original descriptor without creating missing fields.
    pub fn descriptor<'a>(&self, document: &'a Value) -> Option<&'a Value> {
        self.path()
            .into_iter()
            .try_fold(document, |value, key| value.get(key))
    }

    /// Locate only the source descriptor selected by the declaration inventory.
    fn descriptor_mut<'a>(&self, document: &'a mut Value) -> Option<&'a mut Value> {
        self.path()
            .into_iter()
            .try_fold(document, |value, key| value.get_mut(key))
    }
}

/// Replacement for the source fields of one declared artifact.
pub struct SourceUpdate {
    /// Coordinate of the source-bearing descriptor.
    pub location: SourceLocation,
    /// Resolved local path to publish in place of the source reference.
    pub source: PathBuf,
}

impl SourceUpdate {
    /// Apply source updates without changing any other fields or creating missing descriptors.
    pub fn apply_all(updates: &[Self], topology: &mut Value, system: &mut Value) -> Result<()> {
        for update in updates {
            let document = match update.location {
                SourceLocation::Host(_) => &mut *system,
                _ => &mut *topology,
            };
            let descriptor = update
                .location
                .descriptor_mut(document)
                .and_then(Value::as_object_mut)
                .ok_or_else(|| invalid("source update names a missing descriptor"))?;
            let source = update
                .source
                .to_str()
                .ok_or_else(|| invalid("resolved source path is not UTF-8"))?;
            descriptor.insert("source".into(), Value::String(source.into()));
            descriptor.insert("source_ref".into(), Value::Null);
        }
        Ok(())
    }
}

/// Permit only declared source materialization, preserving every policy, VM, host and action field.
/// The executable Verus gate binds the sealed output bytes to the validated input.
fn resolution_shape(original: &Documents, resolved: Documents) -> Result<()> {
    /// Restore only materialized source coordinates, retaining all other descriptor fields for comparison.
    fn descriptor(
        source: &system::SourceDescriptor,
        original: Option<&Value>,
        resolved: Option<&mut Value>,
    ) -> Result<()> {
        if source.source.is_none() && source.source_ref.is_none() {
            return Ok(());
        }
        #[derive(Deserialize)]
        struct Materialized<'a> {
            /// Concrete path written by the source resolver.
            source: &'a str,
            /// Resolution explicitly clears the build reference, even for older direct inputs.
            #[serde(rename = "source_ref")]
            _cleared_reference: (),
        }

        let resolved = resolved.ok_or_else(|| invalid("resolved declared source descriptor"))?;
        Materialized::deserialize(&*resolved)
            .ok()
            .filter(|source| !source.source.is_empty())
            .ok_or_else(|| invalid("concrete source and cleared source reference"))?;
        let resolved = resolved
            .as_object_mut()
            .ok_or_else(|| invalid("resolved declared source descriptor"))?;
        for key in ["source", "source_ref"] {
            if let Some(value) = original.and_then(|document| document.get(key)) {
                resolved.insert(key.into(), value.clone());
            } else {
                resolved.remove(key);
            }
        }
        Ok(())
    }

    let Documents {
        topology: mut normalized_topology,
        system: mut normalized_system,
        ..
    } = resolved;
    let sources = &original.topology_shape.declarations;
    for (location, source) in sources.source_locations() {
        if matches!(location, SourceLocation::Template(_)) && source.source_ref.is_none() {
            continue;
        }
        descriptor(
            source,
            location.descriptor(&original.topology),
            location.descriptor_mut(&mut normalized_topology),
        )?;
    }
    for (component, source) in original.system_shape.dom0.sources() {
        let location = SourceLocation::Host(component);
        descriptor(
            source,
            location.descriptor(&original.system),
            location.descriptor_mut(&mut normalized_system),
        )?;
    }
    if normalized_topology != original.topology || normalized_system != original.system {
        return Err(invalid(
            "source resolution must preserve all non-source configuration fields",
        ));
    }
    Ok(())
}

/// Validated source and immutable evaluated documents; callers cannot replace either document.
///
/// ```compile_fail,E0616
/// use airlock_nix_core::configuration::ValidatedConfiguration;
/// /// A caller cannot replace the checked topology with independently supplied JSON.
/// fn substitute(checked: &mut ValidatedConfiguration, topology: serde_json::Value) {
///     checked.documents.topology = topology;
/// }
/// ```
pub struct ValidatedConfiguration {
    // Complete accepted content identity.
    identity: ConfigurationIdentity,
    // Original validator receipt, retained for archival without rebuilding its fields.
    record: ValidationRecord,
    // Checked host and topology declarations alongside all original extension values.
    documents: Documents,
    // Exact original document bytes retained for content-verifiable archival evidence.
    raw: CandidateDocuments,
    // Verified correspondence and complete mandatory-check evidence.
    evidence: verified::Validated,
}

impl ValidatedConfiguration {
    /// Authenticate received artifacts against both the original submission and complete validator evidence.
    pub fn check(
        submitted: &SubmittedConfiguration,
        record: ValidationRecord,
        raw: CandidateDocuments,
        files: CandidateFiles,
    ) -> Result<Self> {
        let manifest: CandidateManifest = decode(&raw.manifest, "manifest.json")?;
        let actual = ConfigurationIdentity {
            source: SubmittedConfiguration {
                commit: files.bundle_commit,
                bundle: files.bundle,
                manifest: content_hash(&raw.manifest),
            },
            topology: content_hash(&raw.topology),
            system: content_hash(&raw.system),
            prepared: files.prepared,
        };
        let identity = record.identity()?;
        let checks = ValidationCheck::project(&record.checks);
        let status = match record.status {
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
        let documents = documents(&raw.topology, &raw.system)?;
        Ok(Self {
            identity,
            record,
            documents,
            raw,
            evidence,
        })
    }

    /// Original content identity, including generated-source presence.
    pub fn identity(&self) -> &ConfigurationIdentity {
        &self.identity
    }

    /// Original complete validator receipt for persistence and diagnostics.
    pub fn record(&self) -> &ValidationRecord {
        &self.record
    }

    /// Immutable evaluated topology supplied to source resolution.
    pub fn topology(&self) -> &Value {
        &self.documents.topology
    }

    /// Immutable evaluated host contract supplied to source resolution.
    pub fn system(&self) -> &Value {
        &self.documents.system
    }

    /// Template and guest source coordinates decoded from the validated topology.
    pub fn topology_sources(&self) -> &topology::TopologySources {
        &self.documents.topology_shape.declarations
    }

    /// Host source and activation declarations decoded from the validated host contract.
    pub fn host_declaration(&self) -> &system::Dom0 {
        &self.documents.system_shape.dom0
    }

    /// Exact evaluated topology bytes retained for audit, before any source resolution.
    pub fn topology_bytes(&self) -> &[u8] {
        &self.raw.topology
    }

    /// Exact evaluated host bytes retained for audit, before any source resolution.
    pub fn system_bytes(&self) -> &[u8] {
        &self.raw.system
    }

    /// Apply typed resolver updates to the checked input and seal the resulting documents.
    /// Source-reference resolution itself remains ordinary Rust and external Nix execution.
    pub fn resolved(self, updates: &[SourceUpdate]) -> Result<ResolvedConfiguration> {
        let mut topology = self.documents.topology.clone();
        let mut system = self.documents.system.clone();
        SourceUpdate::apply_all(updates, &mut topology, &mut system)?;
        let topology = serde_json::to_vec(&topology).map_err(|source| Error::Json {
            path: "resolved topology".into(),
            source,
        })?;
        let system = serde_json::to_vec(&system).map_err(|source| Error::Json {
            path: "resolved system".into(),
            source,
        })?;
        let record = ResolutionRecord {
            schema: ResolutionSchema::V1,
            input: self.identity.clone(),
            topology: content_hash(&topology),
            system: content_hash(&system),
        };
        ResolvedConfiguration::restore(self, record, topology, system)
    }
}

/// Closed persisted resolution format.
#[derive(Debug, Serialize, Deserialize)]
pub enum ResolutionSchema {
    /// Exact original input and resolved-output binding.
    #[serde(rename = "airlock.config-resolution.v1")]
    V1,
}

/// Persisted correspondence for explicit setup/system stage retries; this grants no permission.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionRecord {
    /// Supported binding format.
    pub schema: ResolutionSchema,
    /// Complete original validation identity.
    pub input: ConfigurationIdentity,
    /// Actual resolver-produced topology bytes.
    pub topology: ConfigurationHash,
    /// Actual resolver-produced host bytes.
    pub system: ConfigurationHash,
}

/// Resolved documents sealed against the original validated candidate and their own content digests.
pub struct ResolvedConfiguration {
    // Persisted input/output binding retained for explicit later stages.
    record: ResolutionRecord,
    // Exact resolved topology bytes; no mutable access is exposed.
    topology: Vec<u8>,
    // Exact resolved host bytes; no mutable access is exposed.
    system: Vec<u8>,
    // Verified content selection token, without activation authority.
    evidence: verified::ApplyInput,
}

impl ResolvedConfiguration {
    /// Exact bytes sealed as the resolved topology, also used for stage-retry evidence.
    pub fn topology_bytes(&self) -> &[u8] {
        &self.topology
    }

    /// Exact bytes sealed as the resolved host contract, also used for stage-retry evidence.
    pub fn system_bytes(&self) -> &[u8] {
        &self.system
    }

    /// Restore a staged result only after revalidating its original candidate and both actual output documents.
    pub fn restore(
        validated: ValidatedConfiguration,
        record: ResolutionRecord,
        topology: Vec<u8>,
        system: Vec<u8>,
    ) -> Result<Self> {
        let resolved = documents(&topology, &system)?;
        resolution_shape(&validated.documents, resolved)?;
        let evidence = validated
            .evidence
            .resolve(
                &record.input.evidence(),
                record.topology.to_string(),
                record.system.to_string(),
            )
            .and_then(|r| {
                r.select(
                    content_hash(&topology).as_str(),
                    content_hash(&system).as_str(),
                )
            })
            .ok_or_else(|| invalid("unchanged original validation and resolved output content"))?;
        Ok(Self {
            record,
            topology,
            system,
            evidence,
        })
    }

    /// Persisted input/output correspondence; reloading it still requires fresh validation of actual artifacts.
    pub fn record(&self) -> &ResolutionRecord {
        &self.record
    }

    /// Publish private input snapshots for the apply adapters, avoiding mutable diagnostic files as authority.
    pub fn inputs(self) -> Result<ApplyInputs> {
        let directory = tempfile::tempdir().map_err(|e| {
            crate::error::io_error(
                "create configuration input directory",
                Path::new("<temporary>"),
                e,
            )
        })?;
        for (name, bytes) in [
            ("topology.json", self.topology),
            ("system.json", self.system),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, bytes).map_err(|e| {
                crate::error::io_error("write checked configuration input", &path, e)
            })?;
        }
        Ok(ApplyInputs {
            directory,
            evidence: self.evidence,
        })
    }
}

/// Private snapshots consumed by setup and host apply; possessing these is not permission to execute them.
pub struct ApplyInputs {
    // Owns the exact private snapshots for the entire adapter invocation.
    directory: tempfile::TempDir,
    // Retains the original verified candidate/output correspondence.
    evidence: verified::ApplyInput,
}

impl ApplyInputs {
    /// Original validated commit carried through the production verified resolution gate.
    pub fn commit(&self) -> &str {
        self.evidence.commit()
    }

    /// Exact checked topology snapshot, never an independently supplied filename.
    pub fn topology(&self) -> std::path::PathBuf {
        self.directory.path().join("topology.json")
    }

    /// Exact checked host snapshot, never a mutable diagnostic record.
    pub fn system(&self) -> std::path::PathBuf {
        self.directory.path().join("system.json")
    }
}

/// Source-defined GUI border style, optionally bound to a reviewed revision.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuiStyleRequest {
    /// Version of the border-style protocol.
    pub schema: String,
    /// Width of the colored border in pixels.
    pub color_width: u8,
    /// Source revision authorizing a runtime change, absent in boot defaults.
    pub revision: Option<crate::identity::GitRevision>,
}

impl GuiStyleRequest {
    /// Check the protocol version and the supported range of border widths.
    pub fn is_supported(&self) -> bool {
        self.schema == "airlock.gui-style.v1" && (1..=16).contains(&self.color_width)
    }
}

/// Receipt binding generated files to a prepared source snapshot.
#[derive(serde::Deserialize, serde::Serialize)]
pub struct PreparedSourceReceipt {
    /// Wire format of the preparation receipt.
    pub schema: String,
    /// Digest of the compiler that emitted the artifacts.
    pub compiler_sha256: Option<String>,
    /// Git revision of the source snapshot.
    pub revision: Option<crate::identity::GitRevision>,
    /// Whether the source includes tracked changes outside the revision.
    pub dirty: Option<bool>,
    /// File checksums before emitting generated artifacts.
    pub source_files: Option<std::collections::BTreeMap<String, String>>,
    /// Digest of the complete artifact file inventory.
    pub artifact_sha256: Option<String>,
    /// File checksums after artifact generation, including executability.
    pub artifact_files: Option<std::collections::BTreeMap<String, String>>,
    /// Directory inventory, omitted by older receipts.
    pub artifact_directories: Option<std::collections::BTreeSet<String>>,
}

impl PreparedSourceReceipt {
    /// Version emitted by the preparation command.
    pub const SCHEMA: &str = "airlock.prepared-source.v1";
}

/// Git metadata captured before discarding the source tree's Git directory.
#[derive(Deserialize, Serialize)]
pub struct CapturedSource {
    /// Commit checked out when the snapshot was made.
    pub revision: GitRevision,
    /// Commit time in seconds since the Unix epoch, absent in older exports.
    pub timestamp: Option<u64>,
    /// Whether tracked files differ from the recorded commit.
    pub dirty: Option<bool>,
}
