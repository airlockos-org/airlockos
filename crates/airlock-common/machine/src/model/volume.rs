//! Immutable volume declarations shared by image planning and the locked Qubes worker.
//! Deserializing a declaration does not authorize attachment or authenticate files.

use airlock_deployment_core::attachment::{Definition, Slot};
use airlock_nix_core::identity::{ClosureHash, StoreNamespace};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::num::NonZeroU64;

/// Canonical driver identity; numeric rendering is kept at this wire boundary.
pub fn immutable_volume_id(definition: &Definition) -> String {
    format!(
        "domains/{domain}/generations/{generation}/{name}",
        domain = definition.domain,
        generation = definition.generation,
        name = definition.slot.name(),
    )
}

/// View layout selected by an immutable slot's definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImmutableViewFormat {
    /// The EROFS metadata device serves its own backing image.
    MetadataImage,
    /// The data device maps a checked set of immutable byte ranges.
    ErofsBlobMap,
}

/// The accepted wire vocabulary is closed: extra storage effects cannot be silently discarded.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ImmutableVolumeDeclaration {
    /// Immutable slot decoded through the core's exhaustive selector.
    pub name: String,
    /// Requested Qubes storage pool.
    pub pool: String,
    /// Canonical driver identity compared with the typed coordinates below.
    pub vid: String,
    // Requested write access, rejected by the core when true.
    rw: bool,
    // Retention of this immutable view after shutdown.
    save_on_stop: bool,
    // Qubes snapshot derivation, forbidden for immutable views.
    snap_on_start: bool,
    // Parent-volume derivation is forbidden at this boundary.
    source: Option<Value>,
    // Qubes-managed revisions are unsupported for these immutable views.
    revisions_to_keep: u64,
    // Storage namespace, distinct from the consuming VM for both runtime and build views.
    domain_name: StoreNamespace,
    /// Canonical positive decimal generation as persisted by Qubes.
    pub generation: String,
    /// Closure identity common to the complete pair.
    pub closure_hash: ClosureHash,
    // Manifest common to the complete pair.
    manifest_path: String,
    /// Requested logical volume size.
    pub size: u64,
    /// Metadata-image and external-data views have distinct field requirements.
    pub view_kind: ImmutableViewFormat,
    /// Metadata image, present only on metadata slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view_path: Option<String>,
    /// Filtered external map, present only on data slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_map_path: Option<String>,
    // Data address space must agree with the Qubes volume size.
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_logical_size: Option<u64>,
}

impl ImmutableVolumeDeclaration {
    /// Encode the immutable Qubes fields selected by a semantic volume definition.
    pub fn encode(definition: &Definition) -> Result<Self> {
        let metadata = matches!(definition.slot, Slot::Store | Slot::BuilderStore);
        Ok(Self {
            name: definition.slot.name().to_owned(),
            pool: definition.pool.clone(),
            vid: immutable_volume_id(definition),
            rw: definition.writable,
            save_on_stop: definition.persistent,
            snap_on_start: definition.snap_on_start,
            source: None,
            revisions_to_keep: 0,
            domain_name: definition.domain.parse()?,
            generation: definition.generation.to_string(),
            closure_hash: definition.closure_hash.parse()?,
            manifest_path: definition.manifest.clone(),
            size: definition.size,
            view_kind: if metadata {
                ImmutableViewFormat::MetadataImage
            } else {
                ImmutableViewFormat::ErofsBlobMap
            },
            view_path: metadata.then(|| definition.path.clone()),
            blob_map_path: (!metadata).then(|| definition.path.clone()),
            blob_logical_size: (!metadata).then_some(definition.size),
        })
    }

    /// Validate a declaration before it can enter the locked attachment policy.
    pub fn into_definition(self) -> Result<Definition> {
        let wire = self;
        let generation: NonZeroU64 = wire.generation.parse()?;
        ensure!(
            generation.to_string() == wire.generation,
            "noncanonical storage generation"
        );
        ensure!(
            wire.source.is_none() && wire.revisions_to_keep == 0,
            "unsupported storage derivation or revisions"
        );
        let slot = Slot::parse(&wire.name)
            .context("attachment cannot replace writable or unknown volume slots")?;
        let path = match slot {
            Slot::Store | Slot::BuilderStore => {
                ensure!(
                    wire.view_kind == ImmutableViewFormat::MetadataImage
                        && wire.blob_map_path.is_none()
                        && wire.blob_logical_size.is_none(),
                    "invalid metadata volume definition"
                );
                wire.view_path.context("missing metadata image")?
            }
            Slot::StoreData | Slot::BuilderData => {
                ensure!(
                    wire.view_kind == ImmutableViewFormat::ErofsBlobMap
                        && wire.view_path.is_none()
                        && wire.blob_logical_size == Some(wire.size),
                    "invalid data volume definition"
                );
                wire.blob_map_path.context("missing external-data map")?
            }
        };
        super::absolute(&path)?;
        super::absolute(&wire.manifest_path)?;
        let definition = Definition {
            slot,
            pool: wire.pool,
            domain: wire.domain_name.to_string(),
            generation: generation.get(),
            closure_hash: wire.closure_hash.into(),
            manifest: wire.manifest_path,
            path,
            size: wire.size,
            writable: wire.rw,
            persistent: wire.save_on_stop,
            snap_on_start: wire.snap_on_start,
        };
        ensure!(
            wire.vid == immutable_volume_id(&definition),
            "storage backing identity differs from its generation"
        );
        Ok(definition)
    }
}

/// Both persistent builder volumes in their existing CLI response shape.
#[derive(Deserialize, Serialize)]
pub struct BuilderVolumeDeclarations {
    /// Immutable builder filesystem metadata.
    #[serde(rename = "builder-store")]
    pub metadata: ImmutableVolumeDeclaration,
    /// Immutable external package data for that filesystem.
    #[serde(rename = "builder-data")]
    pub data: ImmutableVolumeDeclaration,
}

impl BuilderVolumeDeclarations {
    /// Require the intended slot identities and return them in Xen frontend order.
    pub fn into_pair(self) -> Result<[ImmutableVolumeDeclaration; 2]> {
        ensure!(
            self.metadata.name == Slot::BuilderStore.name()
                && self.data.name == Slot::BuilderData.name(),
            "builder response names the wrong volume slots"
        );
        Ok([self.metadata, self.data])
    }
}
