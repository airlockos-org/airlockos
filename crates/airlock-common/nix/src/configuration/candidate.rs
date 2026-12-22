//! Authenticate the received candidate and bind the exact resolved documents used for apply.
use super::{
    CandidateManifest, ConfigurationIdentity, SourceLocation, SourceUpdate, SubmittedConfiguration,
    ValidationRecord, content_hash, invalid, resolution::Document, system, topology,
};
use crate::{
    Error, Result,
    identity::{ConfigurationHash, GitRevision},
};
use airlock_machine_planning::validation as verified;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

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
        const DOCUMENT_LIMIT: u64 = 16 * 1024 * 1024;
        let read = |name: &str| crate::state::read_record(&directory.join(name), DOCUMENT_LIMIT);
        Ok(Self {
            manifest: read("manifest.json")?,
            topology: read("topology.json")?,
            system: read("system.json")?,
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

/// Validated source and immutable evaluated documents; callers cannot replace either document.
///
/// ```compile_fail,E0616
/// use airlock_nix_core::configuration::ValidatedConfiguration;
/// /// A caller cannot replace the checked topology with independently supplied JSON.
/// fn substitute(checked: &mut ValidatedConfiguration, topology: serde_json::Value) {
///     checked.topology.value = topology;
/// }
/// ```
pub struct ValidatedConfiguration {
    // Complete accepted content identity.
    identity: ConfigurationIdentity,
    // Original validator receipt, retained for archival without rebuilding its fields.
    record: ValidationRecord,
    // Exact topology and source declarations selected by validation.
    topology: Document<topology::EvaluatedTopology>,
    // Exact host contract and activation declarations.
    system: Document<system::SystemConfiguration>,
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
        let manifest: CandidateManifest =
            crate::state::parse_json(&raw.manifest, Path::new("manifest.json"))?;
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
        let (identity, evidence) = record.authenticate(submitted, &actual, &manifest)?;
        Ok(Self {
            identity,
            record,
            topology: Document::new(raw.topology, "topology.json")?,
            system: Document::new(raw.system, "system.json")?,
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
        &self.topology.value
    }

    /// Immutable evaluated host contract supplied to source resolution.
    pub fn system(&self) -> &Value {
        &self.system.value
    }

    /// Template and guest source coordinates decoded from the validated topology.
    pub fn topology_sources(&self) -> &topology::TopologySources {
        &self.topology.shape.declarations
    }

    /// Host source and activation declarations decoded from the validated host contract.
    pub fn host_declaration(&self) -> &system::Dom0 {
        &self.system.shape.dom0
    }

    /// Exact evaluated topology bytes retained for audit, before any source resolution.
    pub fn topology_bytes(&self) -> &[u8] {
        &self.topology.bytes
    }

    /// Exact evaluated host bytes retained for audit, before any source resolution.
    pub fn system_bytes(&self) -> &[u8] {
        &self.system.bytes
    }

    /// Apply typed resolver updates to the checked input and seal the resulting documents.
    /// Source-reference resolution itself remains ordinary Rust and external Nix execution.
    pub fn resolved(self, updates: &[SourceUpdate]) -> Result<ResolvedConfiguration> {
        let mut topology = self.topology.value.clone();
        let mut system = self.system.value.clone();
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
        validated
            .topology
            .check_resolution(&topology, validated.topology_sources().source_locations())?;
        validated.system.check_resolution(
            &system,
            validated
                .host_declaration()
                .sources()
                .map(|(key, source)| (SourceLocation::Host(key), source)),
        )?;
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
