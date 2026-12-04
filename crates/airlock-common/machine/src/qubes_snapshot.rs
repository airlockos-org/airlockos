//! Shared storage observations from Qubes and its driver objects.

use airlock_nix_core::identity::GuestName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

/// Reloaded Qubes state and the storage declarations selected by the image planner.
#[derive(Deserialize, Serialize)]
pub struct SnapshotCheck {
    /// Observed upstream state reloaded from the image's Qubes database.
    pub snapshot: Snapshot,
    /// Expected immutable volumes and their frontend order.
    pub volumes: Vec<crate::model::ImmutableVolumeDeclaration>,
    /// Prepared closure source expected in the VM's features.
    pub source: String,
}

/// Stable backing identity, independent of a VM's current device frontend.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VolumeIdentity {
    /// Qubes pool namespace containing this backing object.
    pub pool: String,
    /// Driver-defined backing-object identity, unique within its pool.
    pub vid: String,
}

/// Both persisted definition and live driver properties of one ordered boot volume.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Volume {
    /// Boot-volume key; order in the containing vector is significant.
    pub name: String,
    /// Stable backing identity used for writable-volume isolation.
    #[serde(flatten)]
    pub identity: VolumeIdentity,
    /// Whether the guest may mutate this backing object.
    pub rw: bool,
    /// Whether Qubes derives a fresh snapshot at VM start.
    pub snap_on_start: bool,
    /// Whether Qubes preserves changes and backing identity after stop.
    pub save_on_stop: bool,
    /// Optional backing volume from which this volume derives its contents.
    pub source: Option<VolumeIdentity>,
    /// Immutable Airlock generation, absent on conventional Qubes volumes.
    pub generation: Option<String>,
    /// Closure digest binding an Airlock volume to its committed manifest.
    pub closure_hash: Option<String>,
    /// Metadata image or currently attached runtime device.
    pub path: Option<PathBuf>,
    /// Filtered external-data map, absent for metadata images.
    pub blob_map_path: Option<PathBuf>,
    /// Guest-visible logical size reported by the storage driver.
    pub size: u64,
    /// Exact persisted definition, retained for compare-and-swap and policy checks.
    pub config: Value,
}

// Snapshot freshness compares recorded spellings, not filesystem-equivalent paths.
// Exhaustive destructuring keeps every volume field in this comparison as the record evolves.
impl PartialEq for Volume {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            name,
            identity,
            rw,
            snap_on_start,
            save_on_stop,
            source,
            generation,
            closure_hash,
            path,
            blob_map_path,
            size,
            config,
        } = self;
        let Self {
            name: other_name,
            identity: other_identity,
            rw: other_rw,
            snap_on_start: other_snap,
            save_on_stop: other_save,
            source: other_source,
            generation: other_generation,
            closure_hash: other_closure,
            path: other_path,
            blob_map_path: other_blob,
            size: other_size,
            config: other_config,
        } = other;

        (name, identity, rw, snap_on_start, save_on_stop, source)
            == (
                other_name,
                other_identity,
                other_rw,
                other_snap,
                other_save,
                other_source,
            )
            && (
                generation,
                closure_hash,
                path.as_ref().map(|p| p.as_os_str()),
                blob_map_path.as_ref().map(|p| p.as_os_str()),
                size,
                config,
            ) == (
                other_generation,
                other_closure,
                other_path.as_ref().map(|p| p.as_os_str()),
                other_blob.as_ref().map(|p| p.as_os_str()),
                other_size,
                other_config,
            )
    }
}

impl Eq for Volume {}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
/// A backing volume owned by another VM.
pub struct Reference {
    /// Other VM owning or deriving from the observed backing volume.
    pub domain: String,
    /// Stable backing identity of that VM's volume.
    #[serde(flatten)]
    pub identity: VolumeIdentity,
    /// Optional parent backing identity that also counts as sharing.
    pub source: Option<VolumeIdentity>,
}

/// One observed Qubes state used for policy validation and compare-and-swap updates.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Snapshot {
    /// VM whose exact state was inspected through Qubes.
    pub domain: GuestName,
    /// Upstream VM class; immutable system views require StandaloneVM.
    pub klass: String,
    /// Runtime state observed through libvirt rather than inferred from XML.
    pub running: bool,
    /// Missing legacy power evidence is readable but cannot authorize installation.
    #[serde(default)]
    pub power_state: Option<String>,
    /// Persisted feature bindings used by setup to identify the attached generation.
    pub features: BTreeMap<String, String>,
    /// Current boot-volume order, including standard and additional volumes.
    pub volumes: Vec<Volume>,
    /// Persisted pool definitions, including their driver and installed root.
    pub pools: BTreeMap<String, Value>,
    /// Backing identities of other VMs needed to detect shared writable storage.
    pub references: Vec<Reference>,
}
