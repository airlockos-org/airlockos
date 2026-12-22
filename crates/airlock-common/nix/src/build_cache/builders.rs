//! Persistent builder views carry the exact generation and predecessor chain used at handoff.
//! Publication retains descriptor extensions. The guest's mounted base uses a closed schema
//! in [crate::builder_store] and independently checks its predecessor history.

use crate::{
    identity::{ClosureHash, FileHash, GenerationId, StoreNamespace},
    wire::string_enum,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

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
