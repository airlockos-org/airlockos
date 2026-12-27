//! Query completed builds without compiling or evaluating source. Nix owns dependency
//! traversal, validity and metadata; serde owns its JSON representation. The recipe marker
//! selects reusable build inputs, never authority. Dom0 separately authenticates review.

use crate::{
    admission::{AdmissionReceipt, TransferCounts},
    identity::{GitRevision, GuestName, LockHash, ReviewId},
    store_path::StorePath,
    wire::string_enum,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[cfg(feature = "artifacts")]
mod inventory;

#[cfg(feature = "artifacts")]
pub use inventory::{Inventory, Tools};

#[cfg(feature = "artifacts")]
mod recipes;

mod builders;

pub use builders::{BuilderDescriptor, BuilderIdentity, BuilderPredecessor, BuilderSchema};

pub use crate::builder_seed::{
    BuilderSeed, BuilderSeedInputs, BuilderSeedProvenance, BuilderSeedSchema,
};
pub use crate::configuration::{OfflineInputs, OfflineInputsSchema};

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
            self.target.is_none(),
            "guest deployments cannot publish build recipes"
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
        self.paths.values().try_fold(0u64, |sum, size| {
            airlock_machine_planning::build_publication::charge(self.paths.len(), sum, *size)
                .context("build inventory exceeds its count or byte limit")
        })?;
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
    /// When each builder may adopt the shared generation.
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
    /// The shared base has been committed.
    Published(Box<PublishedBuild>),
    /// Transfer is still needed before the shared base can be published.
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
    /// The shared successor is durable.
    publication: Complete,
    /// Exact shared descriptor checked before reusing the receipt.
    pub base: BuilderDescriptor,
    /// Timing of adoption by the builder VM lifecycle.
    adoption: Adoption,
    /// Build publication never activates a guest.
    activated: bool,
    /// Present when the coordinator checked and reused the existing publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reused: Option<bool>,
}

impl PublishedBuild {
    /// Report completion after dom0 has admitted inputs and published the shared base.
    pub fn new(request_hash: LockHash, result: StorePath, base: BuilderDescriptor) -> Self {
        Self {
            schema: PublicationSchema::V1,
            request_hash,
            result,
            build: Complete::Complete,
            admission: Complete::Complete,
            publication: Complete::Complete,
            base,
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

/// Receipt from the build admission channel after the shared base is published.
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

/// Hash the unchanged upstream registration representation with the existing digest library.
pub fn registration_hash(registration: &str) -> Result<LockHash> {
    Ok(format!(
        "{digest:x}",
        digest = Sha256::digest(registration.as_bytes())
    )
    .parse()?)
}
