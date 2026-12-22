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

mod inputs;

pub use inputs::*;

mod validation;

pub use validation::*;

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

mod archive;

pub use archive::*;

mod materialization;

pub use materialization::*;

pub mod system;

pub mod vault;

pub mod setup;

pub mod references;

pub mod topology;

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
        let (identity, evidence) = record.authenticate(submitted, &actual, &manifest)?;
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
