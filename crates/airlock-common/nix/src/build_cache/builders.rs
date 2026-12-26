//! A single additive base retains the predecessor chain used by independent consumers.

use crate::builder_store::{DOMAIN, Role};
use crate::{
    identity::{ClosureHash, FileHash, GenerationId, StoreNamespace},
    wire::string_enum,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

string_enum! {
    /// Shared immutable builder metadata format.
    pub enum BuilderSchema("builder schema") {
        /// Common read-only image mounted below private writable layers.
        Shared => "airlock.shared-build-store.v1",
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
    /// Format of the common read-only image.
    pub schema: BuilderSchema,
    /// Pool namespace shared by all consumers.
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
    /// Reject descriptors from unrelated storage namespaces.
    pub fn check(&self) -> Result<()> {
        ensure!(
            self.domain.as_str() == DOMAIN,
            "invalid shared builder descriptor"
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
    /// Persistent consumers that must each complete a stopped handoff.
    pub consumers: BTreeSet<Role>,
    /// Canonical path of the augmented metadata image.
    pub metadata_image: PathBuf,
    /// Digest of the completed metadata image, including the registration.
    pub metadata_image_sha256: FileHash,
}
