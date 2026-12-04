//! Storage handoffs have distinct identities: generations name namespaces, installations name guests.
//! These records validate wire shape, not filesystem authenticity or permission to attach volumes.

use super::{GenerationId, StoreMode, StorePath};
use airlock_nix_core::{
    identity::{GuestName, StoreNamespace},
    root_artifact::RootDescriptor,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

/// Boot and frontend identities shared by an admitted generation and its installation result.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageIdentity {
    /// Positive generation in the separately named storage namespace.
    pub generation: GenerationId,
    /// Guest system identity; native manual setup may use a local artifact path.
    pub system: String,
    /// Original root-image source, independent of the resolved retained image.
    pub root_source: String,
    /// Closure or prepared-descriptor identity, independent of its physical storage path.
    pub source: String,
    /// Kernel bundle selected for this guest.
    pub kernel_name: String,
    /// Supported immutable sharing protocol.
    pub mode: StoreMode,
    /// Guest metadata block-device frontend.
    pub device: String,
    /// Guest data block-device frontend.
    pub blob_device: String,
    /// Guest software-store mountpoint.
    pub mountpoint: String,
    /// Implementation of the immutable software view.
    pub view_backend: String,
}

/// Object accounting shared by admission, retained generation reads and guest installation.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct GenerationObjectCounts {
    /// Number of objects in the source closure, when counted by the view publisher.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub objects_total: Option<Option<u64>>,
    /// Number of objects newly admitted as part of the operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects_admitted: Option<u64>,
    /// Number of objects reused, when counted by the view publisher.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub objects_reused: Option<Option<u64>>,
}

/// Measurements carried forward from a generation into a guest installation report.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct GenerationMeasurements {
    /// Package object accounting when supplied by the storage engine.
    #[serde(flatten)]
    pub objects: GenerationObjectCounts,
    /// Length of the measured immutable metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_size: Option<u64>,
    /// A measured retained root path, including explicit absence for a store-only view.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub root_image: Option<Option<PathBuf>>,
    /// Identity of the measured root, including explicit absence for a store-only view.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub root_artifact: Option<Option<RootDescriptor>>,
}

/// Admission protocol marker shared with build and controller components.
pub use airlock_nix_core::admission::GenerationReceiptSchema;

/// A generation projection addressed to storage, never a consuming guest.
/// The default namespace names a guest runtime or builder. Pool admission also uses
/// a local namespace type for host and administrative generations; callers must
/// validate that namespace before supplying a guest receipt to attachment.
///
/// ```compile_fail
/// use airlock_machine_core::model::GenerationReceipt;
/// fn attach(receipt: GenerationReceipt) {}
/// fn administrative_receipt(receipt: GenerationReceipt<String>) { attach(receipt); }
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenerationReceipt<Namespace = StoreNamespace> {
    /// Admission marker when present; installed or inspection schemas cannot masquerade as a load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<GenerationReceiptSchema>,
    /// Runtime or builder namespace; attachment applies its stricter runtime-pair checks.
    pub domain: Namespace,
    /// Complete boot and frontend identity retained from the committed manifest.
    #[serde(flatten)]
    pub identity: StorageIdentity,
    /// Manifest whose filesystem authentication remains the storage loader's duty.
    pub manifest: PathBuf,
    /// Immutable metadata image belonging to this generation.
    pub metadata_image: PathBuf,
    /// External-data address map belonging to the same generation.
    pub blob_map: PathBuf,
    /// Complete logical address space exposed by the data volume.
    pub blob_logical_size: u64,
    /// Content identity of the admitted software closure.
    pub closure_hash: String,
    /// Approved source identity; older admission responses omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_source: Option<String>,
    /// Preferred metadata image for installed guest features.
    #[serde(default)]
    pub view_image: Option<String>,
    /// Compatibility metadata image for older native responses.
    #[serde(default)]
    pub image: Option<String>,
    /// Immutable data-volume slot, when supplied by the view implementation.
    #[serde(default)]
    pub blob_volume: Option<String>,
    /// Whether this invocation materialized a view.
    #[serde(default)]
    pub view_created: bool,
    /// Optional measurements, supplied by the generation loader or local admission.
    #[serde(flatten)]
    pub measurements: GenerationMeasurements,
    /// Diagnostics preserved only when serializing a response; decisions use typed fields.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

/// Generation identity and the files measured by the retained view loader.
#[derive(Debug, Deserialize, Serialize)]
pub struct GenerationObservation {
    /// Existing generation receipt, with storage identity fields at the top level.
    #[serde(flatten)]
    pub receipt: GenerationReceipt,
    /// Size of the measured immutable EROFS metadata image.
    pub view_size: u64,
    /// Readable retained boot disk path. A store-only view has no such path.
    pub root_image: Option<PathBuf>,
    /// Description of the measured retained boot disk when applicable.
    pub root_artifact: Option<RootDescriptor>,
}

/// Select one checked generation from a prepared image pool for a guest.
#[derive(Deserialize, Serialize)]
pub struct PreparedImageInspection {
    /// File carrying the prepared boot coordinates.
    pub descriptor: PathBuf,
    /// Pool on the build machine from which to read the generation.
    pub physical_pool: PathBuf,
    /// Pool path expected after the image boots.
    pub pool_root: PathBuf,
    /// Guest whose runtime namespace is being inspected.
    pub domain: GuestName,
    /// Independently expected NixOS configuration.
    pub system: StorePath,
    /// Original root image source, including the empty store-only form.
    pub root_source: String,
    /// Kernel expected for this generation.
    pub kernel_name: String,
}

impl PreparedImageInspection {
    /// Check that a decoded response describes exactly the requested guest boot inputs.
    pub fn check(&self, receipt: &GenerationReceipt) -> Result<()> {
        ensure!(
            receipt.domain.as_str() == format!("{domain}-runtime-store", domain = self.domain)
                && receipt.identity.system == self.system.as_str()
                && receipt.identity.root_source == self.root_source
                && receipt.identity.kernel_name == self.kernel_name,
            "prepared identity differs from committed generation"
        );
        Ok(())
    }
}

/// Closed installation-result schema, distinct from admission and generation inspection.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum InstallationSchema {
    /// Result of ensuring or switching a guest's software storage.
    #[serde(rename = "airlock.nix-domain-storage.v1")]
    V1,
}

/// Observations made while reconciling a guest's immutable Qubes volumes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InstallationObservations {
    /// Primary metadata volume whose configuration was checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// Whether the installed store volume is read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    /// Whether installing runtime or builder volumes changed Qubes metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_changed: Option<bool>,
    /// Whether Qubes was active before any storage update in this call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qubesd_was_active: Option<bool>,
    /// Qubes pool assigned to the immutable volumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Whether this call registered the immutable closure pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_created: Option<bool>,
    /// Root directory backing the assigned pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_root: Option<PathBuf>,
    /// Checked manifest for the selected generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<PathBuf>,
    /// Metadata-image path attached by the selected generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_image: Option<PathBuf>,
    /// Logical size of the attached external-data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_logical_size: Option<u64>,
    /// Approval source for the generation, explicitly null when checked and absent.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub approval_source: Option<Option<String>>,
    /// Generation published as current by this operation, if selection changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_current_generation: Option<GenerationId>,
}

/// Storage installation result addressed to a guest, not a storage namespace.
///
/// ```compile_fail
/// use airlock_machine_core::model::{GenerationReceipt, InstalledStorageReceipt};
/// fn attach(generation: GenerationReceipt) {}
/// fn wrong_handoff(receipt: InstalledStorageReceipt) { attach(receipt); }
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledStorageReceipt {
    /// Exact result protocol; other storage response formats are rejected during decoding.
    pub schema: InstallationSchema,
    /// Consuming guest whose configuration was reconciled.
    pub domain: GuestName,
    /// Actual installed generation and boot identity.
    #[serde(flatten)]
    pub identity: StorageIdentity,
    /// Whether qubesd still needs restoration; omission must not mean false.
    pub qubesd_restart_required: bool,
    /// Whether this call already restored qubesd; omission must not mean false.
    pub qubesd_restarted: bool,
    /// Created immutable volume slots; absence supports the older single-volume counter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes_created: Option<Vec<String>>,
    /// Legacy single-volume creation counter.
    #[serde(default)]
    pub volume_created: bool,
    /// Whether a new immutable view was materialized.
    #[serde(default)]
    pub view_created: bool,
    /// Closure identity supplied for derived guest features.
    #[serde(default)]
    pub closure_hash: Option<String>,
    /// Preferred metadata-image identity supplied for derived guest features.
    #[serde(default)]
    pub view_image: Option<String>,
    /// Compatibility metadata-image field used by older native responses.
    #[serde(default)]
    pub image: Option<String>,
    /// External-data map supplied for derived guest features.
    #[serde(default)]
    pub blob_map: Option<String>,
    /// Qubes data-volume slot supplied for derived guest features.
    #[serde(default)]
    pub blob_volume: Option<String>,
    /// Typed observations about the installation and any reused volumes.
    #[serde(flatten)]
    pub observations: InstallationObservations,
    /// Measurements copied from the generation whose storage was installed.
    #[serde(flatten)]
    pub measurements: GenerationMeasurements,
    /// Diagnostics retained at serialization boundaries, never interpreted as decision fields.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}
