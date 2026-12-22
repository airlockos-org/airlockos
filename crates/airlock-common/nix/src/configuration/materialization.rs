//! Materialized guest source descriptors and their validated projection.

use super::topology;
use crate::{Error, Result, identity::GuestName};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Fixed outcome describing the Linux domains whose sources were materialized.
#[derive(Deserialize, Serialize)]
pub struct DomainMaterializations {
    /// Schema of the materialization report, absent in direct setup observations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// Exact materialized domain identities and descriptive configuration.
    pub domains: Vec<MaterializedDomain>,
}

/// Report fields for one Linux domain, retaining upstream settings and source descriptors.
#[derive(Deserialize, Serialize)]
pub struct MaterializedDomain {
    /// Domain being materialized.
    pub domain: GuestName,
    /// Evaluated Qubes class.
    pub class: Option<String>,
    /// Requested Qubes label.
    pub label: Option<String>,
    /// Evaluated NetVM spelling, including upstream sentinel values.
    pub netvm: Option<String>,
    /// Qubes preference settings.
    #[serde(default, deserialize_with = "null_settings")]
    pub prefs: BTreeMap<String, topology::QubesScalar>,
    /// Upstream feature extensions.
    #[serde(default, deserialize_with = "null_settings")]
    pub features: BTreeMap<String, topology::QubesScalar>,
    /// VM service settings.
    #[serde(default, deserialize_with = "null_settings")]
    pub services: BTreeMap<String, bool>,
    /// Device classes and assignments.
    #[serde(default, deserialize_with = "null_settings")]
    pub devices: BTreeMap<String, Value>,
    /// Source and storage descriptors as originally evaluated.
    #[serde(flatten)]
    pub backend: MaterializedBackend,
}

fn null_settings<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<BTreeMap<String, T>, D::Error> {
    Ok(Option::deserialize(decoder)?.unwrap_or_default())
}

/// Materialized backend descriptors, including extensions inside each original descriptor.
#[derive(Deserialize, Serialize)]
pub struct MaterializedBackend {
    /// Immutable guest system source.
    pub system: Option<MaterializedArtifact>,
    /// Kernel selection and its source.
    pub kernel: Option<topology::BootComponent>,
    /// Optional initrd declaration.
    pub initrd: Option<topology::BootComponent>,
    /// Optional kernel modules declaration.
    pub modules: Option<topology::BootComponent>,
    /// Root image declaration.
    pub root: Option<MaterializedArtifact>,
    /// Immutable store declaration.
    pub store: Option<MaterializedArtifact>,
    /// Persistent and volatile state declarations.
    pub state: Option<topology::PrivateState>,
}

/// Source and layout metadata for a materialized system, root image, or store view.
#[derive(Deserialize, Serialize)]
pub struct MaterializedArtifact {
    /// Resolved artifact path included in the report.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source: Option<Option<String>>,
    /// Declared source reference before materialization.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_ref: Option<Option<topology::ArtifactReference>>,
    /// Image or store layout selected by the evaluator.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mode: Option<Option<String>>,
    /// Whether the backing device is mounted read-only.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub read_only: Option<Option<bool>>,
    /// Guest mountpoint for the reported store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mountpoint: Option<Option<String>>,
    /// Guest-facing block device backing the store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub device: Option<Option<String>>,
    /// Guest-facing block device supplying store data.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub blob_device: Option<Option<String>>,
    /// Device name emitted under the evaluator’s alternate key.
    #[serde(
        rename = "blobDevice",
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_blob_device: Option<Option<String>>,
    /// Driver selected for the store view.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub view_backend: Option<Option<String>>,
    /// Driver name emitted under the evaluator’s alternate key.
    #[serde(
        rename = "viewBackend",
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_view_backend: Option<Option<String>>,
    /// Other evaluator fields retained in the descriptive report.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl MaterializedDomain {
    /// Project the report from the existing lossless topology after source resolution.
    pub fn from_domain(domain: GuestName, declaration: &Value) -> Result<Self> {
        #[derive(Deserialize)]
        struct Settings {
            /// Evaluated Qubes class.
            class: Option<String>,
            /// Requested Qubes label.
            label: Option<String>,
            /// Evaluated network provider.
            netvm: Option<String>,
            /// Upstream preferences.
            #[serde(default, deserialize_with = "null_settings")]
            prefs: BTreeMap<String, topology::QubesScalar>,
            /// Upstream features.
            #[serde(default, deserialize_with = "null_settings")]
            features: BTreeMap<String, topology::QubesScalar>,
            /// Upstream services.
            #[serde(default, deserialize_with = "null_settings")]
            services: BTreeMap<String, bool>,
            /// Upstream device assignments.
            #[serde(default, deserialize_with = "null_settings")]
            devices: BTreeMap<String, Value>,
            /// Original backend descriptors.
            backend: MaterializedBackend,
        }

        let settings = Settings::deserialize(declaration).map_err(|source| Error::Json {
            path: "<materialized domain>".into(),
            source,
        })?;
        Ok(Self {
            domain,
            class: settings.class,
            label: settings.label,
            netvm: settings.netvm,
            prefs: settings.prefs,
            features: settings.features,
            services: settings.services,
            devices: settings.devices,
            backend: settings.backend,
        })
    }
}
