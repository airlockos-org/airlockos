//! Shared identity of the retained object record and its physical tar fragment.

use super::{History, entry, now, record::wire_string};
use airlock_machine_core::model::{StorageObjectObservation, StorageObjectSchema};
use airlock_nix_core::identity::TreeHash;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Logical identity common to both durable records produced by object admission.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub(in crate::store) struct ObjectIdentity {
    /// Nix path requested by the receiver or image builder.
    pub path: String,
    /// Exact basename used by the fragment and its metadata file.
    pub entry: String,
    /// Digest of the admitted file tree.
    pub tree_hash: TreeHash,
}

impl ObjectIdentity {
    pub(super) fn new(logical: &str, hash: &str) -> Result<Self> {
        Ok(Self {
            path: logical.into(),
            entry: entry(logical)?.into(),
            tree_hash: hash.parse()?,
        })
    }

    /// Verify that the Nix path and its recorded basename identify the same object.
    pub(in crate::store) fn check_name(&self, name: &str) -> Result<()> {
        ensure!(
            self.entry == name && entry(&self.path)? == name,
            "object entry mismatch"
        );
        Ok(())
    }
}

/// Physical placement from the mirror, paired with the full canonical field set.
#[derive(Clone, Deserialize)]
#[serde(try_from = "Value")]
pub(in crate::store) struct Placement {
    /// Exact nested fragment evidence used in snapshot and replacement comparisons.
    pub(in crate::store) document: Value,
    /// Validated current and previous segment coordinates.
    pub(in crate::store) history: History,
}

impl TryFrom<Value> for Placement {
    type Error = anyhow::Error;

    fn try_from(document: Value) -> Result<Self> {
        let history = History::decode(&document)?;
        Ok(Self { document, history })
    }
}

impl Serialize for Placement {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.document.serialize(serializer)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(in crate::store) struct ObjectRecord {
    /// Supported version of the durable logical mirror.
    #[serde(deserialize_with = "wire_string")]
    schema: StorageObjectSchema,
    /// Identity checked against the independent fragment metadata before reuse.
    #[serde(flatten)]
    pub identity: ObjectIdentity,
    /// Placement mirror read by the shared extent and history decoder.
    pub tar_fragment: Placement,
    /// Whether an older writer materialized a standalone tree outside the segment.
    #[serde(skip_serializing_if = "Option::is_none")]
    tree_materialized: Option<bool>,
    /// First publication time preserved across repeat admissions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admitted_at: Option<String>,
    /// Informational extensions retained on reuse.
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl ObjectRecord {
    pub(super) fn new(
        identity: ObjectIdentity,
        tar_fragment: Placement,
        admitted_at: Option<String>,
    ) -> Self {
        Self {
            schema: StorageObjectSchema::V2,
            identity,
            tar_fragment,
            tree_materialized: Some(false),
            admitted_at: Some(admitted_at.unwrap_or_else(now)),
            extra: Map::new(),
        }
    }
}

/// Object result returned to a generation builder after publishing or verifying its records.
#[derive(Clone, Serialize)]
pub(in crate::store) struct ObjectAdmission {
    /// Durable identity and placement presented in the generation diagnostics.
    #[serde(flatten)]
    pub(super) object: ObjectRecord,
    /// Whether the operation added an object rather than reusing its durable record.
    pub admitted: bool,
}

impl ObjectAdmission {
    pub(super) fn new(mut object: ObjectRecord, admitted: bool) -> Self {
        object.extra.remove("admitted");
        Self { object, admitted }
    }

    /// Publish typed object identity with the original placement and its extensions.
    pub(in crate::store) fn into_observation(self) -> StorageObjectObservation {
        let ObjectRecord {
            schema,
            identity,
            tar_fragment,
            tree_materialized,
            admitted_at,
            extra,
        } = self.object;
        StorageObjectObservation {
            schema,
            path: identity.path,
            entry: identity.entry,
            tree_hash: identity.tree_hash,
            tar_fragment: tar_fragment.document,
            tree_materialized,
            admitted_at,
            admitted: self.admitted,
            extensions: extra,
        }
    }

    /// Digest independently verified during admission or reuse.
    pub(in crate::store) fn tree_hash(&self) -> &TreeHash {
        &self.object.identity.tree_hash
    }
}
