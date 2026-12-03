//! Generation identity and retention fields shared by admission and pool recovery.

use super::{Result, ensure};
use crate::store::views::ViewBinding;
use airlock_nix_core::{
    identity::{ClosureHash, GenerationId},
    store_path::StorePath,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Supported persisted generation format.
#[derive(Deserialize, Serialize)]
enum Schema {
    /// Closure, root and attached store view of one generation.
    #[serde(rename = "airlock.closure-store.generation.v1")]
    V1,
}

/// A manifest is usable only after both it and its transaction have committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::store) enum Status {
    /// Artifacts were prepared but the generation is not yet usable.
    Prepared,
    /// The manifest claims commit, to be checked against its original transaction.
    Committed,
}

/// Retention state persisted on the generation.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct Retention {
    /// Keep this generation even when it is no longer current.
    pub(in crate::store) retain: bool,
    /// Time of a manual retention change. Missing denotes an automatic admission pin.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) updated_at: Option<String>,
    /// Time at which the generation was retired from use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) retired_at: Option<String>,
    /// Additional metadata preserved across recovery and retention changes.
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl Retention {
    /// Start with the admission's requested automatic retention.
    pub(in crate::store) fn new(retain: bool) -> Self {
        Self {
            retain,
            updated_at: None,
            retired_at: None,
            extra: Map::new(),
        }
    }
}

/// The selected closure view and its canonical attachment metadata.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct StoreView {
    /// Canonical view files and content binding used to authenticate attachment.
    #[serde(flatten)]
    pub(in crate::store) binding: ViewBinding,
    /// Content identity used to select the canonical view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) closure_hash: Option<ClosureHash>,
    /// Remaining view properties interpreted by the Qubes and image adapters.
    #[serde(flatten)]
    pub(in crate::store) properties: Map<String, Value>,
}

/// Protected scope of one generation admission.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct GenerationManifest {
    /// Supported wire version.
    schema: Schema,
    /// Whether the generation writer completed publication.
    pub(in crate::store) status: Status,
    /// Logical pool namespace whose generation number was reserved.
    pub(in crate::store) domain: String,
    /// Positive generation in that namespace.
    pub(in crate::store) generation: GenerationId,
    /// Durable transaction that owns this generation.
    pub(in crate::store) transaction: String,
    /// Exact software root of the generation.
    pub(in crate::store) system: StorePath,
    /// View authorized by the committed generation.
    pub(in crate::store) store: StoreView,
    /// Explicit pin, required by retention and collection operations.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) retention: Option<Retention>,
    /// Recovery completion time for a manifest finalized after an interrupted publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) recovered_at: Option<String>,
    /// Additional boot and storage fields retained with the generation.
    #[serde(flatten)]
    details: Map<String, Value>,
}

/// A present field must contain a value of the indicated type.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl GenerationManifest {
    /// Bind typed identity fields before publishing the prepared manifest.
    pub(in crate::store) fn prepared(
        domain: &str,
        generation: u64,
        transaction: &str,
        system: StorePath,
        store: StoreView,
        retention: Retention,
        details: Map<String, Value>,
    ) -> Result<Self> {
        super::component(domain)?;
        super::component(transaction)?;
        ensure!(
            [
                "schema",
                "status",
                "domain",
                "generation",
                "transaction",
                "system",
                "store",
                "retention"
            ]
            .iter()
            .all(|key| !details.contains_key(*key)),
            "generation metadata contains reserved fields"
        );
        Ok(Self {
            schema: Schema::V1,
            status: Status::Prepared,
            domain: domain.into(),
            generation: generation.try_into()?,
            transaction: transaction.into(),
            system,
            store,
            retention: Some(retention),
            recovered_at: None,
            details,
        })
    }
}
