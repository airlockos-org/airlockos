//! Query completed builds without compiling or evaluating source. Nix owns dependency
//! traversal, validity and metadata; serde owns its JSON representation. The recipe marker
//! selects reusable build inputs, never authority. Dom0 separately authenticates review.

use crate::{
    admission::{AdmissionReceipt, TransferCounts},
    identity::{
        ClosureHash, FileHash, GenerationId, GitRevision, GuestName, LockHash, ReviewId,
        StoreNamespace,
    },
    runtime::process,
    store_path::{StoreArtifact, StorePath},
    wire::string_enum,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Publication protocol, distinct from deployment and guest activation.
pub const SCHEMA: &str = PublicationSchema::V1.as_str();

/// Retained software namespace for admitted compilation inputs; it is never a guest activation target.
pub const DOMAIN: &str = "sys-ctrl-build-inputs";

/// Maximum reference-complete inventory accepted by the existing transfer boundary.
pub const MAX_PATHS: usize = airlock_machine_planning::build_publication::MAX_OBJECTS;

/// Uncompressed transfer ceiling, additionally restricted by receiver free space.
pub const MAX_BYTES: u64 = airlock_machine_planning::build_publication::MAX_BYTES;

/// Exact approved build and requested immutable objects. Decoding this grants no authority.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Closed protocol version checked before import.
    pub schema: String,
    /// Protected source-review request, reauthenticated in dom0 before publication.
    pub review_authorization: ReviewId,
    /// Original reviewed machine source commit.
    pub revision: GitRevision,
    /// Original reviewed dependency lock digest.
    pub lock_hash: LockHash,
    /// Guest scope; absence identifies a whole-machine build.
    pub target: Option<GuestName>,
    /// Completed build output, used as identity rather than transferred VM payload.
    pub result: StorePath,
    /// Original derivation whose declared outputs must contain that result.
    pub derivation: StorePath,
    /// Complete selected closure and its actual uncompressed NAR sizes.
    pub paths: BTreeMap<StorePath, u64>,
    /// Derivation/source metadata imported first; compiled object bytes go directly to the pool.
    pub metadata: BTreeMap<StorePath, u64>,
    /// Exact Nix dump/load registration accompanying the later pool artifact stream.
    pub registration_sha256: LockHash,
}

impl Request {
    /// Reject unsupported, oversized or incomplete request envelopes before importing bytes.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == SCHEMA,
            "unsupported build publication schema"
        );
        ensure!(
            self.derivation.as_str().ends_with(".drv"),
            "build derivation required"
        );
        ensure!(
            !self.paths.is_empty()
                && self.paths.len() <= MAX_PATHS
                && self.paths.contains_key(&self.derivation),
            "invalid build inventory"
        );
        ensure!(
            !self.metadata.is_empty()
                && self.metadata.contains_key(&self.derivation)
                && self
                    .metadata
                    .iter()
                    .all(|(path, size)| self.paths.get(path) == Some(size)),
            "derivation metadata differs from build inventory"
        );
        let total = self.paths.values().try_fold(0u64, |sum, size| {
            airlock_machine_planning::build_publication::charge(self.paths.len(), sum, *size)
                .context("build inventory exceeds its count or byte limit")
        })?;
        ensure!(
            total <= MAX_BYTES,
            "build publication exceeds transfer budget"
        );
        Ok(())
    }

    /// Compare the exact Nix registration bytes bound before pool negotiation.
    pub fn check_registration(&self, registration: &str) -> Result<()> {
        ensure!(
            registration_hash(registration)? == self.registration_sha256,
            "build registration differs from protected publication request"
        );
        Ok(())
    }

    /// Bind retries and persistence to every field, including exact package variants and sizes.
    pub fn fingerprint(&self) -> Result<LockHash> {
        Ok(format!(
            "{digest:x}",
            digest = Sha256::digest(serde_json::to_vec(self)?)
        )
        .parse()?)
    }
}

string_enum! {
    /// Wire version of a protected build publication.
    pub enum PublicationSchema ("build publication schema") {
        /// Compilation inputs have a separate lifecycle from guest activation.
        V1 => "airlock.build-publication.v1",
    }
}

string_enum! {
    /// Outcome required for each stage in a completed publication receipt.
    enum Complete ("completed publication stage") {
        /// The stage finished and its receipt has been published.
        Complete => "complete",
    }
}

string_enum! {
    /// When builder VMs change to their newly published views.
    enum Adoption ("builder adoption") {
        /// The existing builder remains attached until the next stopped start.
        NextStoppedStart => "next-stopped-start",
    }
}

string_enum! {
    enum Prepared ("prepared admission stage") {
        /// Pool admission may begin under the checked request.
        Prepared => "prepared",
    }
}

string_enum! {
    enum Pending ("pending publication stage") {
        /// Views remain unpublished while awaiting admission.
        Pending => "pending",
    }
}

/// Approval of an input transfer that has yet to reach the pool.
#[derive(Debug, Deserialize, Serialize)]
pub struct PreparedBuild {
    /// Expected build publication wire version.
    schema: PublicationSchema,
    /// Build whose metadata and protected review were checked.
    request_hash: LockHash,
    /// Exact completed build output associated with the inventory.
    result: StorePath,
    /// The original build finished.
    build: Complete,
    /// Dom0 has prepared admission.
    admission: Prepared,
    /// The builder successors still need publishing.
    publication: Pending,
    /// Prepare does not activate a guest.
    activated: bool,
}

impl PreparedBuild {
    /// Construct a reply after saving the request and its protected review binding.
    pub fn new(request_hash: LockHash, result: StorePath) -> Self {
        Self {
            schema: PublicationSchema::V1,
            request_hash,
            result,
            build: Complete::Complete,
            admission: Prepared::Prepared,
            publication: Pending::Pending,
            activated: false,
        }
    }

    /// Bind pending admission to the exact reviewed result and inventory.
    pub fn matches(&self, request_hash: &LockHash, result: &StorePath) -> bool {
        &self.request_hash == request_hash && &self.result == result && !self.activated
    }
}

/// A preparation call either checked an existing publication or saved a fresh admission intent.
#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BuildPreparation {
    /// Both builder views are already committed.
    Published(Box<PublishedBuild>),
    /// Transfer is still needed before either view can be reported as published.
    Pending(PreparedBuild),
}

/// The dom0 preparation reply with observations from its metadata import.
#[derive(Debug, Deserialize, Serialize)]
pub struct TransferredBuildPreparation<P = BuildPreparation> {
    /// Nix metadata traffic measured during this preparation.
    #[serde(flatten)]
    pub counts: TransferCounts,
    /// Time spent on inventory and transfer in the metadata transport.
    pub timings: BuildPreparationTimings,
    /// Prepared admission or the existing publication checked by the coordinator.
    #[serde(flatten)]
    pub preparation: P,
}

/// Elapsed times from the build metadata transport.
#[derive(Debug, Deserialize, Serialize)]
pub struct BuildPreparationTimings {
    /// Time spent checking the inventory and choosing missing objects.
    pub inventory_seconds: f64,
    /// Time spent receiving, decompressing and importing the missing objects.
    pub import_seconds: f64,
}

string_enum! {
    /// Exact protocol marker for each builder role.
    pub enum BuilderSchema("builder schema") {
        /// Frozen software view used by the build controller.
        Controller => "airlock.sys-ctrl-build-store.v1",
        /// Frozen software view used by the assistant.
        Assistant => "airlock.usr-assistant-build-store.v1",
    }
}

impl BuilderSchema {
    /// Select only a role that owns a persistent builder base.
    pub fn for_role(role: &str) -> Result<Self> {
        match role {
            "sys-ctrl" => Ok(Self::Controller),
            "usr-assistant" => Ok(Self::Assistant),
            _ => anyhow::bail!("invalid builder role"),
        }
    }
}

/// Exact retained predecessor required by an additive builder handoff.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct BuilderPredecessor {
    /// Earlier generation in the same builder namespace.
    pub generation: GenerationId,
    /// Immutable object set exposed by that generation.
    pub closure_hash: ClosureHash,
    /// Exact registration retained with that generation.
    pub registration_sha256: FileHash,
    /// Other evidence preserved when copying the predecessor history.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Identity embedded in the builder image before the image's own digest is known.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct BuilderIdentity {
    /// Format bound to the intended builder role.
    pub schema: BuilderSchema,
    /// Pool namespace owned by that role.
    pub domain: StoreNamespace,
    /// Committed view that supplies the builder's packages.
    pub generation: GenerationId,
    /// Digest identifying the immutable software closure.
    pub closure_hash: ClosureHash,
    /// Digest of the complete Nix registration embedded in the image.
    pub registration_sha256: FileHash,
    /// Digest of optional offline source metadata embedded in the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flake_inputs_sha256: Option<FileHash>,
    /// Older images omit predecessor history when they have no prior attachment.
    #[serde(
        default,
        deserialize_with = "predecessor_history",
        skip_serializing_if = "Option::is_none"
    )]
    pub predecessors: Option<Vec<BuilderPredecessor>>,
    /// Additional metadata preserved for exact descriptor comparisons.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// A supplied history must be a list. Omission is the historical empty form.
fn predecessor_history<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<Vec<BuilderPredecessor>>, D::Error> {
    Vec::deserialize(decoder).map(Some)
}

impl BuilderIdentity {
    /// Bind the role's protocol and namespace before using its descriptor.
    pub fn check_role(&self, role: &str) -> Result<()> {
        ensure!(
            self.schema == BuilderSchema::for_role(role)?
                && self.domain.as_str() == format!("{role}-build-store"),
            "invalid builder descriptor"
        );
        Ok(())
    }

    /// Borrow the history, treating an omitted history as an empty list.
    pub fn predecessors(&self) -> &[BuilderPredecessor] {
        self.predecessors.as_deref().unwrap_or_default()
    }
}

/// Descriptor persisted by the publisher and compared during cache reuse and VM handoff.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct BuilderDescriptor {
    /// Identity also available to the builder from inside the image.
    #[serde(flatten)]
    pub identity: BuilderIdentity,
    /// Canonical path of the augmented metadata image.
    pub metadata_image: PathBuf,
    /// Older descriptors omit the checksum and cannot certify a cache hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_image_sha256: Option<FileHash>,
}

/// Published views for both existing build consumers, retained for exact descriptor comparison.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BuilderViews {
    /// Complete descriptor of the controller's builder view.
    #[serde(rename = "sys-ctrl")]
    pub controller: BuilderDescriptor,
    /// Complete descriptor of the assistant's builder view.
    #[serde(rename = "usr-assistant")]
    pub assistant: BuilderDescriptor,
}

string_enum! {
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

string_enum! {
    /// Format of a build seed produced by the image's closure derivation.
    pub enum BuilderSeedSchema("builder seed schema") {
        /// Roots and NAR-size accounting of an original image seed.
        V1 => "airlock.build-seed.v1",
    }
}

/// Inputs retained when assembling the original builder view.
#[derive(Deserialize, Serialize)]
pub struct BuilderSeedInputs {
    /// Exact installed object roots that must be present in the registration.
    pub roots: Vec<StorePath>,
    /// Additional build-source diagnostics from the image derivation.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Image seed identity and accounting stored with its admitted builder generation.
#[derive(Deserialize, Serialize)]
pub struct BuilderSeed {
    /// Format emitted by the image's seed derivation.
    pub schema: BuilderSeedSchema,
    /// Original build inputs, including the checked set of allowed roots.
    pub inputs: BuilderSeedInputs,
    /// Digest of the original seed registration, before later additive publications.
    pub registration_sha256: FileHash,
    /// Logical NAR bytes in the full builder closure at image construction.
    pub builder_nar_bytes: u64,
    /// Logical NAR bytes needed by the VM runtime closure.
    pub runtime_nar_bytes: u64,
    /// Logical NAR bytes added for build inputs.
    pub build_only_nar_bytes: u64,
    /// Additional image metadata retained for reporting.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Completed admission and publication associated with one exact build.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PublishedBuild {
    /// Expected publication wire version.
    schema: PublicationSchema,
    /// Exact originally authorized build inventory.
    request_hash: LockHash,
    /// Completed build result associated with the reusable inputs.
    result: StorePath,
    /// Builder finished before any pool publication.
    build: Complete,
    /// Inputs were admitted into the pool.
    admission: Complete,
    /// Both successor views are durable.
    publication: Complete,
    /// Descriptors that each successor must still match when reusing the receipt.
    pub views: BuilderViews,
    /// Timing of adoption by the builder VM lifecycle.
    adoption: Adoption,
    /// Build publication never activates a guest.
    activated: bool,
    /// Present when the coordinator checked and reused the existing publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused: Option<bool>,
}

impl PublishedBuild {
    /// Report completion after dom0 has admitted inputs and published both views.
    pub fn new(request_hash: LockHash, result: StorePath, views: BuilderViews) -> Self {
        Self {
            schema: PublicationSchema::V1,
            request_hash,
            result,
            build: Complete::Complete,
            admission: Complete::Complete,
            publication: Complete::Complete,
            views,
            adoption: Adoption::NextStoppedStart,
            activated: false,
            reused: None,
        }
    }

    /// Match the receipt to the original build and ensure it claims no activation.
    pub fn matches(&self, request_hash: &LockHash, result: &StorePath) -> bool {
        &self.request_hash == request_hash && &self.result == result && !self.activated
    }
}

/// Receipt from the build admission channel after both builder views are published.
#[derive(Debug, Deserialize, Serialize)]
pub struct BuildPublicationReceipt {
    /// Pool claim to check against the retained admission manifest.
    #[serde(flatten)]
    pub admission: AdmissionReceipt,
    /// Completed publication of the admitted inputs.
    pub build_publication: PublishedBuild,
}

impl std::borrow::Borrow<AdmissionReceipt> for BuildPublicationReceipt {
    fn borrow(&self) -> &AdmissionReceipt {
        &self.admission
    }
}

/// Installed Nix adapters; callers choose the existing worker overlay or host store.
pub struct Tools<'a> {
    /// Nix command for reading derivations and path metadata.
    pub nix: &'a str,
    /// Nix store command for querying registered closures and exporting registrations.
    pub nix_store: &'a str,
}

/// Completed-build observations split by their two transfer destinations.
pub struct Inventory {
    /// Full reference-complete compilation input closure, admitted directly into the shared pool.
    pub paths: BTreeMap<StorePath, u64>,
    /// Original derivation and its source closure, authenticated in dom0 before pool admission.
    pub metadata: BTreeMap<StorePath, u64>,
}

impl Tools<'_> {
    /// Query a completed result's derivation without evaluating or building anything.
    /// Image registrations may omit the recorded deriver; Nix then locates a retained recipe.
    /// Ambiguous recipes fail closed before the inventory checks its declared output.
    pub fn deriver(&self, result: &StorePath) -> Result<StorePath> {
        let raw = self.run(self.nix_store, &["--query", "--deriver", result.as_str()])?;
        let recorded = std::str::from_utf8(&raw)?.trim();
        if recorded != "unknown-deriver" && !recorded.is_empty() {
            return Ok(recorded.parse()?);
        }

        let raw = self.run(
            self.nix_store,
            &["--query", "--valid-derivers", result.as_str()],
        )?;
        let mut recipes = std::str::from_utf8(&raw)?.lines();
        let derivation = recipes
            .next()
            .context("seeded result has no retained recipe")?;
        ensure!(
            recipes.next().is_none(),
            "seeded result has ambiguous retained recipes"
        );
        Ok(derivation.parse()?)
    }

    fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>> {
        Ok(process::run(
            Command::new(program).args(args),
            None,
            Some(Duration::from_secs(120)),
        )?
        .checked("query completed build inputs")?)
    }

    fn query(&self, roots: &[StorePath], options: &[&str]) -> Result<BTreeSet<StorePath>> {
        let mut result = BTreeSet::new();
        for chunk in roots.chunks(128) {
            let mut args = vec!["--query"];
            args.extend_from_slice(options);
            args.extend(chunk.iter().map(StorePath::as_str));
            for line in std::str::from_utf8(&self.run(self.nix_store, &args)?)?.lines() {
                result.insert(line.parse()?);
                ensure!(
                    result.len() <= MAX_PATHS,
                    "build closure exceeds object limit"
                );
            }
        }
        Ok(result)
    }

    /// Read bounded batches of recipes; Nix computes the complete dependency traversal.
    fn recipes(&self, derivation: &StorePath, result: &StorePath) -> Result<Recipes> {
        ensure!(
            self.query(std::slice::from_ref(derivation), &["--outputs"])?
                .contains(result),
            "completed result differs from original derivation"
        );
        let metadata = self.query(std::slice::from_ref(derivation), &["--requisites"])?;
        let derivations: Vec<_> = metadata
            .iter()
            .filter(|p| p.as_str().ends_with(".drv"))
            .cloned()
            .collect();
        let mut selected = Vec::new();
        for chunk in derivations.chunks(32) {
            let mut args = vec![
                "--extra-experimental-features",
                "nix-command",
                "derivation",
                "show",
                "--no-pretty",
            ];
            args.extend(chunk.iter().map(StorePath::as_str));
            #[derive(Deserialize)]
            #[serde(untagged)]
            enum Derivations {
                Versioned {
                    // Nix serialization format version.
                    version: u64,
                    // Responses indexed by derivation store path.
                    derivations: BTreeMap<String, Recipe>,
                },
                Legacy(
                    // Earlier Nix versions return the path map directly.
                    BTreeMap<String, Recipe>,
                ),
            }

            #[derive(Deserialize)]
            struct Recipe {
                // Environment of a traditional derivation.
                env: Option<RecipeMarker>,
                // Attributes of a structured derivation.
                #[serde(rename = "structuredAttrs")]
                structured_attrs: Option<RecipeMarker>,
            }

            #[derive(Deserialize)]
            struct RecipeMarker {
                // Marker emitted only by Airlock's reusable application recipes.
                #[serde(rename = "AIRLOCK_BUILD_ARTIFACT")]
                selected: Option<MarkerValue>,
            }

            #[derive(Deserialize)]
            #[serde(untagged)]
            enum MarkerValue {
                Text(
                    // The exact string "1" opts in to publication.
                    String,
                ),
                // Other JSON forms do not opt in.
                Other(serde::de::IgnoredAny),
            }

            let raw: Derivations = serde_json::from_slice(&self.run(self.nix, &args)?)?;
            let graph = match raw {
                Derivations::Versioned {
                    version,
                    derivations,
                } => {
                    ensure!(version == 4, "unsupported Nix derivation JSON version");
                    derivations
                }
                Derivations::Legacy(derivations) => derivations,
            };
            let mut received = BTreeSet::new();
            for (name, entry) in graph {
                let path = store_path(&name)?;
                ensure!(
                    chunk.contains(&path) && received.insert(path.clone()),
                    "unexpected Nix derivation response"
                );
                if [entry.env, entry.structured_attrs].into_iter().flatten().any(
                    |marker| matches!(marker.selected, Some(MarkerValue::Text(value)) if value == "1"),
                ) {
                    selected.push(path.clone());
                }
            }
            ensure!(
                received.len() == chunk.len(),
                "incomplete Nix derivation response"
            );
        }
        ensure!(
            !selected.is_empty(),
            "build has no reusable Airlock application recipes"
        );
        Ok(Recipes { metadata, selected })
    }

    /// Read actual NAR sizes from Nix, accepting its supported array/map response forms.
    pub fn metadata(&self, paths: &BTreeSet<StorePath>) -> Result<BTreeMap<StorePath, u64>> {
        let ordered: Vec<_> = paths.iter().cloned().collect();
        let mut result = BTreeMap::new();
        for chunk in ordered.chunks(128) {
            let mut args = vec![
                "--extra-experimental-features",
                "nix-command",
                "path-info",
                "--json",
            ];
            args.extend(chunk.iter().map(StorePath::as_str));
            let raw: crate::path_info::PathInfo<crate::path_info::NarSize> =
                crate::state::parse_json(&self.run(self.nix, &args)?, Path::new("nix path-info"))?;
            for (path, value) in raw.into_paths()? {
                ensure!(chunk.contains(&path), "unexpected Nix metadata path");
                ensure!(
                    result.insert(path, value.nar_size).is_none(),
                    "duplicate Nix metadata path"
                );
            }
        }
        ensure!(
            result.keys().cloned().collect::<BTreeSet<_>>() == *paths,
            "incomplete Nix metadata"
        );
        Ok(result)
    }

    /// Inventory registered objects of the completed build and its selected application recipes.
    pub fn inventory(&self, derivation: &StorePath, result: &StorePath) -> Result<Inventory> {
        let recipes = self.recipes(derivation, result)?;
        let metadata = self.metadata(&recipes.metadata)?;
        let mut paths = recipes.metadata;
        paths.extend(self.query(&recipes.selected, &["--requisites", "--include-outputs"])?);
        ensure!(
            paths.len() <= MAX_PATHS,
            "build closure exceeds object limit"
        );
        Ok(Inventory {
            paths: self.metadata(&paths)?,
            metadata,
        })
    }

    /// Verify the first transfer without requiring compiled objects in dom0's own Nix store.
    /// Allowed package identities come from the original recipes, including target/feature variants.
    pub fn prepare(&self, request: &Request) -> Result<()> {
        request.validate()?;
        let recipes = self.recipes(&request.derivation, &request.result)?;
        ensure!(
            self.metadata(&recipes.metadata)? == request.metadata,
            "imported build recipe metadata differs"
        );
        let inputs = self.query(&recipes.selected, &["--requisites"])?;
        let derivations: Vec<_> = inputs
            .iter()
            .filter(|path| path.as_str().ends_with(".drv"))
            .cloned()
            .collect();
        let mut allowed = recipes.metadata;
        // Nix resolves fixed-output identities even when derivation JSON omits their paths.
        // This queries declarations; it neither builds nor imports compiled outputs in dom0.
        allowed.extend(self.query(&derivations, &["--outputs"])?);
        allowed.extend(inputs);
        ensure!(
            request.paths.keys().all(|path| allowed.contains(path)),
            "publication includes unrelated build objects"
        );
        Ok(())
    }

    /// Preserve Nix's own dump/load representation rather than inventing a registration encoder.
    pub fn registration(&self, paths: &BTreeMap<StorePath, u64>) -> Result<String> {
        let ordered: Vec<_> = paths.keys().collect();
        let mut registration = String::new();
        for chunk in ordered.chunks(128) {
            let mut args = vec!["--dump-db"];
            args.extend(chunk.iter().map(|path| path.as_str()));
            registration.push_str(std::str::from_utf8(&self.run(self.nix_store, &args)?)?);
            ensure!(
                registration.len() <= 64 * 1024 * 1024,
                "build registration exceeds limit"
            );
        }
        Ok(registration)
    }
}

/// Nix JSON v4 uses store basenames; earlier supported output uses absolute store paths.
fn store_path(value: &str) -> Result<StorePath> {
    Ok(if value.starts_with("/nix/store/") {
        value.to_owned()
    } else {
        format!("/nix/store/{value}")
    }
    .parse()?)
}

/// Hash the unchanged upstream registration representation with the existing digest library.
pub fn registration_hash(registration: &str) -> Result<LockHash> {
    Ok(format!(
        "{digest:x}",
        digest = Sha256::digest(registration.as_bytes())
    )
    .parse()?)
}

/// Recipe observations, not authority to publish their declared outputs.
struct Recipes {
    // Complete registered derivation/source closure returned by Nix.
    metadata: BTreeSet<StorePath>,
    // Actual marked application recipes inside that closure.
    selected: Vec<StorePath>,
}
