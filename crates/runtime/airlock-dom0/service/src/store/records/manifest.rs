//! Generation identity and retention fields shared by admission and pool recovery.

use super::{Result, ensure};
use crate::store::views::ViewBinding;
use airlock_deployment_core::retention::{Candidate, Generation, Pin};
use airlock_machine_core::model::{
    GenerationApproval, GenerationProvenance, StoreMode, VerificationReport,
};
use airlock_nix_core::{
    artifact::RootDescriptor,
    build_cache::{BuilderDescriptor, BuilderSeed},
    configuration::CheckOutcome,
    identity::{ClosureHash, GenerationId},
    store_path::StorePath,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, path::PathBuf};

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
    /// Source designation used by local or transferred storage admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) source: Option<String>,
    /// Exact Nix store objects retained in the closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) paths: Option<Vec<StorePath>>,
    /// Immutable store mounting protocol, required for a guest-facing inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) mode: Option<StoreMode>,
    /// Guest mountpoint for the immutable view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) mountpoint: Option<String>,
    /// Guest block-device frontend for the metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) device: Option<String>,
    /// Guest block-device frontend for external package data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) blob_device: Option<String>,
    /// Storage adapter that serves the immutable view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) view_backend: Option<String>,
    /// Generation-local metadata image exposed to the guest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) metadata_image: Option<PathBuf>,
    /// Historical name for the generation-local metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) image: Option<String>,
    /// Historical name for the canonical metadata image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) canonical_image: Option<PathBuf>,
    /// Canonical list of retained object names used to build the prepared inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) canonical_object_refs: Option<PathBuf>,
    /// Generation-local address map for the external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) blob_map: Option<PathBuf>,
    /// Size of the logical stream exposed by the external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) blob_logical_size: Option<u64>,
    /// Guest's persistent name for the immutable external data volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) blob_volume: Option<String>,
    /// Number of objects in the selected view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) object_count: Option<u64>,
    /// Measurements and file coordinates published with the view.
    #[serde(flatten)]
    pub(in crate::store) observations: ViewObservations,
    /// Remaining view properties interpreted by the Qubes and image adapters.
    #[serde(flatten)]
    pub(in crate::store) properties: Map<String, Value>,
}

/// Measurements and diagnostic coordinates supplied by the store view publisher.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct ViewObservations {
    /// Filesystem read by the guest kernel.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) filesystem: Option<Option<String>>,
    /// Directory containing the canonical view files.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) view_dir: Option<Option<PathBuf>>,
    /// Generation-local list of retained objects.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) object_refs: Option<Option<PathBuf>>,
    /// Installed bytes of package data excluding the tar trailer.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) object_data_bytes: Option<Option<u64>>,
    /// Number of checked logical extents.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) object_extent_count: Option<Option<usize>>,
    /// Number of backing segments reported by the map.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) segment_count: Option<Option<usize>>,
    /// Whether the metadata image embeds all package data.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) image_contains_materialized_store_copy: Option<Option<bool>>,
    /// Predecessor index depth needed to reconstruct the view.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) index_depth: Option<Option<u64>>,
    /// Whether the published view is immutable.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) read_only: Option<Option<bool>>,
    /// Requested segment size target used for this admission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) segment_target_bytes: Option<Option<u64>>,
    /// Whether transferred admission created a new view image.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) image_created: Option<Option<bool>>,
    /// Index construction measurements recorded by transferred admission.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) preparation: Option<Option<crate::store::views::IndexPreparation>>,
    /// Segment descriptors preserved from the address map, including layout-specific extensions.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) segments: Option<Option<Vec<crate::store::views::MapSegment>>>,
}

/// Immutable root source and the corresponding sparse artifact.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct GenerationRoot {
    /// Configured root source. Host and build views can use an empty string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) source: Option<String>,
    /// Missing on incomplete metadata. Explicit null declares a store-only generation.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) artifact: Option<Option<RootDescriptor>>,
    /// Additional root metadata retained across manifest updates.
    #[serde(flatten)]
    pub(in crate::store) diagnostics: BTreeMap<String, Value>,
}

impl GenerationRoot {
    /// Borrow the retained disk descriptor, where this selection records one.
    pub(in crate::store) fn artifact(&self) -> Option<&RootDescriptor> {
        self.artifact.as_ref()?.as_ref()
    }
}

/// Kernel choice made during admission.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct GenerationKernel {
    /// Kernel name in the Qubes kernel directory.
    pub(in crate::store) name: String,
    /// Additional kernel metadata retained across manifest updates.
    #[serde(flatten)]
    pub(in crate::store) diagnostics: BTreeMap<String, Value>,
}

/// Boot and approval fields associated with a generation and its storage view.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct GenerationDetails {
    /// Separate root image selection, absent for manifests with no root record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) root: Option<GenerationRoot>,
    /// Kernel selection, absent on older manifests without a kernel record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) kernel: Option<GenerationKernel>,
    /// Original admission context, absent on manifests without an approval record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) approval: Option<GenerationApproval>,
    /// Source coordinates supplied by an authenticated transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) provenance: Option<GenerationProvenance>,
    /// Object verification result, including deliberately disabled local verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) verification: Option<VerificationReport<CheckOutcome>>,
    /// Persisted builder base if a publisher augmented this generation for compilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) builder: Option<BuilderDescriptor>,
    /// Original image seed used to initialize the builder's software view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) build_seed: Option<BuilderSeed>,
    /// Last selected generation before this admission. Older records can omit this field.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) previous_generation: Option<Option<GenerationId>>,
    /// Time at which admission recorded the generation metadata.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::store) created_at: Option<Option<String>>,
    /// Remaining generation metadata retained across recovery and retention updates.
    #[serde(flatten)]
    pub(in crate::store) diagnostics: BTreeMap<String, Value>,
}

impl GenerationDetails {
    /// Borrow the recorded root source without substituting an empty source for a missing record.
    pub(in crate::store) fn root_source(&self) -> Option<&str> {
        self.root.as_ref()?.source.as_deref()
    }

    /// Borrow the recorded kernel name without choosing a fallback.
    pub(in crate::store) fn kernel_name(&self) -> Option<&str> {
        self.kernel.as_ref().map(|kernel| kernel.name.as_str())
    }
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
    pub(in crate::store) details: GenerationDetails,
}

/// A present field must contain a value of the indicated type.
pub(in crate::store) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl GenerationManifest {
    /// Project the same observed generation and pin into advisory and locked retention decisions.
    pub(in crate::store) fn retention_candidate(&self) -> Result<(Candidate, Pin)> {
        let retention = self.retention.as_ref().context("invalid retention pin")?;
        let candidate = Candidate {
            generation: Generation {
                domain: self.domain.clone(),
                number: self.generation.get(),
            },
            system: self.system.to_string(),
        };
        Ok((
            candidate,
            Pin::classify(retention.retain, retention.updated_at.is_some()),
        ))
    }

    /// Bind typed identity fields before publishing the prepared manifest.
    pub(in crate::store) fn prepared(
        domain: &str,
        generation: u64,
        transaction: &str,
        system: StorePath,
        store: StoreView,
        retention: Retention,
        details: GenerationDetails,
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
                "retention",
                "recovered_at",
                "root",
                "kernel",
                "approval",
                "provenance",
                "verification",
                "builder",
                "build_seed",
                "previous_generation",
            ]
            .iter()
            .all(|key| !details.diagnostics.contains_key(*key)),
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
