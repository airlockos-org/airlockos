//! Storage locations shared by host boot configuration and the running storage service.
//! The daemon and admission operations must open the same selected writable overlay.

use crate::model::{GenerationId, StorePath};
use airlock_nix_core::{
    identity::{ClosureHash, FileHash},
    runtime::protocol::deployment::PlanningTimings,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

/// Persistent host-store directory containing retained generations and the active selection.
pub const ROOT: &str = "/var/lib/airlock/host-store";

/// Nix backend for the immutable selected lower store and generation-specific writable layer.
/// The nested local-store URL is encoded because it is a query parameter of the overlay URL.
pub const URI: &str = concat!(
    "local-overlay://?lower-store=",
    "local%3Froot%3D%2Fvar%2Flib%2Fairlock%2Fhost-store%2Flower%26read-only%3Dtrue",
    "&upper-layer=/var/lib/airlock/host-store/active/upper",
);

/// Closed host-record protocol; guest admission receipts are not host generations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HostSchema {
    /// Retained host boot identity and its complete immutable storage metadata.
    #[serde(rename = "airlock.host-store.v1")]
    V1,
}

/// Decoded publication claim; only the storage validator can authenticate it as a host view.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostReceipt {
    /// Known host boot-record schema.
    pub schema: HostSchema,
    /// Exact immutable Nix host system.
    pub system: StorePath,
    /// Positive generation in the host storage namespace.
    pub generation: GenerationId,
    /// Committed generation manifest authenticated by the storage loader.
    pub manifest: PathBuf,
    /// Complete closure identity retained by the generation.
    pub closure_hash: ClosureHash,
    /// Registration database input for this host generation.
    pub registration: PathBuf,
    /// Authenticated registration bytes.
    pub registration_sha256: FileHash,
    /// Immutable metadata image belonging to the host generation.
    pub metadata_image: PathBuf,
    /// Authenticated metadata-image bytes.
    pub metadata_image_sha256: FileHash,
    /// External-data map paired with the metadata image.
    pub blob_map: PathBuf,
    /// Authenticated external-data map bytes.
    pub blob_map_sha256: FileHash,
    /// Omission preserves old active records; malformed/null values never mean active.
    #[serde(
        default,
        deserialize_with = "retirement",
        skip_serializing_if = "Option::is_none"
    )]
    pub retired: Option<bool>,
    /// Publication timing is diagnostic and excluded from the durable identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<PlanningTimings>,
    /// Preserve extensions in the identity rather than silently dropping unclassified metadata.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// An explicitly supplied retirement marker must be boolean.
fn retirement<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<bool>, D::Error> {
    bool::deserialize(decoder).map(Some)
}
