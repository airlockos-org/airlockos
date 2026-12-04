//! Storage handoffs have distinct identities: generations name namespaces, installations name guests.
//! These records validate wire shape, not filesystem authenticity or permission to attach volumes.

use super::{GenerationId, StoreMode, StorePath, VerificationReport, present};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::CheckOutcome,
    identity::{ClosureHash, FileHash, GuestName, StoreNamespace},
    root_artifact::RootDescriptor,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

/// Whether a recorded segment still accepts new objects.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentStatus {
    /// New extents may still be appended.
    Open,
    /// The recorded backing file has been sealed.
    Sealed,
}

impl SegmentStatus {
    /// Return the spelling used by generation and relocation checks.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Sealed => "sealed",
        }
    }
}

/// Segment metadata recorded beside the addressable extent rows.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct MapSegment {
    /// Stable pool segment identity.
    pub id: String,
    /// Backing file for this segment.
    pub blob: PathBuf,
    /// Backing file length at the time of observation.
    pub size: u64,
    /// Whether append operations remain possible.
    pub status: SegmentStatus,
    /// Layout-specific information retained with the segment record.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// Canonical files required to authenticate an attached view.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ViewBinding {
    /// Map located in the canonical closure directory rather than its generation symlink.
    pub canonical_blob_map: PathBuf,
    /// Canonical metadata image, required for attachment but optional in older retention records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_metadata_image: Option<PathBuf>,
    /// Measurement stored by the view publisher, required before attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<ViewIntegrity>,
}

/// Exact content observations bound to the map and its metadata image.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ViewIntegrity {
    /// SHA-256 of the EROFS metadata image.
    pub metadata_sha256: FileHash,
    /// SHA-256 of the canonical logical tar layout.
    pub layout_sha256: FileHash,
}

/// Preparation measurements shared by local admission and artifact transfer reports.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct IndexPreparation {
    /// Object headers reused from checked cached indexes.
    pub index_reused_objects: usize,
    /// Object headers assembled for the first time.
    pub index_new_objects: usize,
    /// Wall time spent assembling an index when the view did not already exist.
    pub index_build_seconds: f64,
}

/// The selected closure view and its canonical attachment metadata.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StoreView {
    /// Canonical view files and content binding used to authenticate attachment.
    #[serde(flatten)]
    pub binding: ViewBinding,
    /// Content identity used to select the canonical view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_hash: Option<ClosureHash>,
    /// Source designation used by local or transferred storage admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Exact Nix store objects retained in the closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<StorePath>>,
    /// Immutable store mounting protocol, required for a guest-facing inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<StoreMode>,
    /// Guest mountpoint for the immutable view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mountpoint: Option<String>,
    /// Guest block-device frontend for the metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Guest block-device frontend for external package data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_device: Option<String>,
    /// Storage adapter that serves the immutable view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_backend: Option<String>,
    /// Generation-local metadata image exposed to the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_image: Option<PathBuf>,
    /// Historical name for the generation-local metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Historical name for the canonical metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_image: Option<PathBuf>,
    /// Canonical list of retained object names used to build the prepared inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_object_refs: Option<PathBuf>,
    /// Generation-local address map for the external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_map: Option<PathBuf>,
    /// Size of the logical stream exposed by the external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_logical_size: Option<u64>,
    /// Guest's persistent name for the immutable external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_volume: Option<String>,
    /// Number of objects in the selected view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_count: Option<u64>,
    /// Whether the published view is immutable.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_only: Option<Option<bool>>,
    /// Measurements and file coordinates published with the view.
    #[serde(flatten)]
    pub observations: ViewObservations,
}

/// Measurements and diagnostic coordinates supplied by the store view publisher.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ViewObservations {
    /// Filesystem read by the guest kernel.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub filesystem: Option<Option<String>>,
    /// Directory containing the canonical view files.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub view_dir: Option<Option<PathBuf>>,
    /// Generation-local list of retained objects.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_refs: Option<Option<PathBuf>>,
    /// Installed bytes of package data excluding the tar trailer.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_data_bytes: Option<Option<u64>>,
    /// Number of checked logical extents.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub object_extent_count: Option<Option<usize>>,
    /// Number of backing segments reported by the map.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub segment_count: Option<Option<usize>>,
    /// Whether the metadata image embeds all package data.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub image_contains_materialized_store_copy: Option<Option<bool>>,
    /// Predecessor index depth needed to reconstruct the view.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub index_depth: Option<Option<u64>>,
    /// Requested segment size target used for this admission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub segment_target_bytes: Option<Option<u64>>,
    /// Whether transferred admission created a new view image.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub image_created: Option<Option<bool>>,
    /// Index construction measurements recorded by transferred admission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub preparation: Option<Option<IndexPreparation>>,
    /// Segment descriptors preserved from the address map, including layout-specific extensions.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub segments: Option<Option<Vec<MapSegment>>>,
}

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

impl StorageIdentity {
    /// Bind all recorded boot fields to their guest for comparison by the deployment verifier.
    /// The caller supplies the guest after resolving the record's storage namespace.
    pub fn into_selection(self, domain: &GuestName) -> airlock_deployment_core::boot::Selection {
        let Self {
            generation,
            system,
            root_source,
            source,
            kernel_name,
            mode,
            device,
            blob_device,
            mountpoint,
            view_backend,
        } = self;
        airlock_deployment_core::boot::Selection {
            domain: domain.to_string(),
            generation: generation.get(),
            system,
            root: root_source,
            source,
            kernel: kernel_name,
            mode: mode.as_str().into(),
            device,
            blob_device,
            mountpoint,
            backend: view_backend,
        }
    }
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

/// Published closure-view facts copied into an installation receipt.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GenerationViewEvidence {
    /// Canonical external-data map, independent of the generation-local symlink.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_blob_map: Option<PathBuf>,
    /// Canonical metadata image, with explicit absence retained on observation.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub canonical_metadata_image: Option<Option<PathBuf>>,
    /// Integrity observations bound to the canonical view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<ViewIntegrity>,
    /// Exact store paths retained in the view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<StorePath>>,
    /// Historical alias for the canonical metadata image.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_image: Option<PathBuf>,
    /// Canonical list of retained object names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_object_refs: Option<PathBuf>,
    /// Number of objects in the view when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_count: Option<u64>,
    /// Measurements from the publisher.
    #[serde(flatten)]
    pub observations: ViewObservations,
}

impl From<&StoreView> for GenerationViewEvidence {
    fn from(view: &StoreView) -> Self {
        Self {
            canonical_blob_map: Some(view.binding.canonical_blob_map.clone()),
            canonical_metadata_image: view.binding.canonical_metadata_image.clone().map(Some),
            integrity: view.binding.integrity.clone(),
            paths: view.paths.clone(),
            canonical_image: view.canonical_image.clone(),
            canonical_object_refs: view.canonical_object_refs.clone(),
            object_count: view.object_count,
            observations: view.observations.clone(),
        }
    }
}

/// Wall-clock and index measurements taken during local storage admission.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AdmissionTimings {
    /// Cached and newly built index measurements.
    #[serde(flatten)]
    pub preparation: IndexPreparation,
    /// Time spent checking admitted object identities.
    pub object_verification_seconds: f64,
    /// Time spent writing newly admitted objects.
    pub object_admission_seconds: f64,
    /// Time spent preparing the complete closure view.
    pub view_preparation_seconds: f64,
}

/// Known generation observations shared by admission and guest installation.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct StorageReceiptEvidence {
    /// Canonical view coordinates and metadata.
    #[serde(flatten)]
    pub view: GenerationViewEvidence,
    /// Admission status, present when this invocation admitted storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<CheckStatus>,
    /// Admission timing source, absent when loading an existing generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<AdmissionTimings>,
    /// Selection before admission, including an explicitly absent selection.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub previous_generation: Option<Option<GenerationId>>,
    /// Selection after admission, including an explicitly absent selection.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub current_generation: Option<Option<GenerationId>>,
    /// Whether admission selected the committed generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activated: Option<bool>,
    /// Whether admission requested retention explicitly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retained: Option<bool>,
    /// Object verification carried forward from admission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub verification: Option<Option<VerificationReport<CheckOutcome>>>,
    /// Exact committed storage view included in an admission report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<StoreView>,
    /// Reports of object admission, preserved as recorded evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admitted: Option<Vec<StorageObjectObservation>>,
    /// Reports of object reuse, preserved as recorded evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reused: Option<Vec<StorageObjectObservation>>,
    /// Canonical metadata image, in the receipt's historical field.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub canonical_view_image: Option<Option<PathBuf>>,
}

/// One admitted or reused package object as reported in storage receipts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StorageObjectObservation {
    /// Format of the recorded package object.
    pub schema: StorageObjectSchema,
    /// Logical Nix path whose contents were checked.
    pub path: String,
    /// Object basename recorded by the storage engine.
    pub entry: String,
    /// Digest of the admitted object tree.
    pub tree_hash: airlock_nix_core::identity::TreeHash,
    /// Complete recorded fragment evidence, including its placement history.
    pub tar_fragment: Value,
    /// Whether the pool also materialized a separate tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tree_materialized: Option<bool>,
    /// Time of original object admission, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admitted_at: Option<String>,
    /// Whether this operation admitted the object.
    pub admitted: bool,
    /// Additional uninterpreted object evidence.
    #[serde(flatten)]
    pub extensions: serde_json::Map<String, Value>,
}

/// Object record supported by closure-store admissions.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum StorageObjectSchema {
    /// Canonical logical object and its placement mirror.
    #[serde(rename = "airlock.closure-store.object.v2")]
    V2,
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
    /// Whether the published view is immutable.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_only: Option<Option<bool>>,
    /// Root of the pool where admission took place.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool_root: Option<PathBuf>,
    /// Checked and measured view facts carried into installation.
    #[serde(flatten)]
    pub evidence: StorageReceiptEvidence,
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
    /// View facts and admission evidence for the installed generation.
    #[serde(flatten)]
    pub evidence: StorageReceiptEvidence,
}
