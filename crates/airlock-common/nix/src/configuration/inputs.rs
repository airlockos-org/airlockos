//! Pinned inputs and their projection into the evaluation environment.

use crate::{
    identity::{GitRevision, LockHash},
    store_path::{StoreArtifact, StorePath},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

crate::wire::string_enum! {
    /// Format of the pinned flake input manifest placed in the builder image.
    pub enum OfflineInputsSchema("offline flake input schema") {
        /// Machine lock identity paired with immutable input paths.
        V1 => "airlock.sys-agent-offline-inputs.v1",
    }
}

/// Pinned inputs shared by image preparation, admission, and the offline worker.
#[derive(Deserialize, Eq, PartialEq, Serialize)]
pub struct OfflineInputs {
    /// Exact input manifest protocol.
    pub schema: OfflineInputsSchema,
    /// Originating machine revision. Older inputs identify only the lock file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<GitRevision>,
    /// Lock bytes against which the worker checks its actual checkout.
    pub lock_hash: LockHash,
    /// Flake input or nested input name and its pinned source location.
    pub inputs: BTreeMap<String, StoreArtifact>,
    /// Optional runtime outputs of the installed, pinned machine evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation_seed: Option<StorePath>,
}

crate::wire::string_enum! {
    /// Schema identifiers of the resolver's retained build evidence.
    pub enum SourceBuildSchema ("configuration source build schema") {
        /// Build evidence for Qubes templates.
        Template => "airlock.template-builds.v1",
        /// Build evidence for sources belonging to native Linux domains.
        LinuxDomain => "airlock.nix-domain-builds.v1",
        /// Build evidence for host profile and boot sources.
        System => "airlock.system-builds.v1",
    }
}

impl SourceBuildSchema {
    /// Artifact name used in the compatibility build report and combined log.
    pub const fn family(self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::LinuxDomain => "nix-domain",
            Self::System => "system",
        }
    }
}

/// Admitted local source trees used to compile an editable configuration candidate.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sources {
    /// Pinned nixpkgs source used for target package and module evaluation.
    pub nixpkgs: String,
    /// Pinned compatibility package source used for Qubes libvirt.
    pub libvirt: String,
    /// Upstream Qubes modules and overlays.
    pub qubes: String,
    /// Machine integration patches, assets and generated seed artifacts.
    pub machine: String,
    /// Native application and authoring workspace.
    pub applications: String,
}

impl Sources {
    /// Use the known source names within an admitted configuration input directory.
    pub fn under(root: &str) -> Self {
        let separator = if root.is_empty() || root.ends_with('/') {
            ""
        } else {
            "/"
        };
        let path = |input| format!("{root}{separator}{input}");
        Self {
            nixpkgs: path("nixpkgs"),
            libvirt: path("nixpkgs-libvirt_10_5"),
            qubes: path("nixos-qubes"),
            machine: path("airlock-support"),
            applications: path("airlock-apps"),
        }
    }
}

impl Default for Sources {
    /// Use the read-only input mount supplied to configuration VMs.
    fn default() -> Self {
        Self::under("/etc/airlock/config-inputs")
    }
}

/// Canonical input directory names used when exporting to staging and verification VMs.
pub const INPUT_NAMES: [&str; 5] = [
    "airlock-apps",
    "airlock-support",
    "nixos-qubes",
    "nixpkgs",
    "nixpkgs-libvirt_10_5",
];

/// Version of the input archive shared by dom0 and the receiving VM.
#[derive(Debug, Deserialize, Serialize)]
pub enum ConfigurationInputsSchema {
    /// Checked Nix store artifacts indexed by their canonical names.
    #[serde(rename = "airlock.config-inputs.v1")]
    V1,
}

/// Store artifacts exported as configuration source inputs.
#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigurationInputs {
    /// Supported input archive format.
    pub schema: ConfigurationInputsSchema,
    /// Exact locations of the transmitted input roots or their child directories.
    pub inputs: BTreeMap<String, StoreArtifact>,
}

/// Named outputs from the legacy Nix expression that produces input sources.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatedInputs {
    /// Nixpkgs source selected for the configuration.
    nixpkgs: StoreArtifact,
    /// Legacy Nixpkgs source carrying the supported libvirt version.
    nixpkgs_libvirt105: StoreArtifact,
    /// Upstream NixOS Qubes source.
    nixos_qubes: StoreArtifact,
    /// Shared Airlock support library source.
    airlock_support: StoreArtifact,
    /// Optional Airlock application authoring source in older inputs.
    airlock_apps: Option<StoreArtifact>,
}

impl From<EvaluatedInputs> for ConfigurationInputs {
    fn from(value: EvaluatedInputs) -> Self {
        let mut inputs: BTreeMap<_, _> = [
            ("nixpkgs".into(), value.nixpkgs),
            ("nixpkgs-libvirt_10_5".into(), value.nixpkgs_libvirt105),
            ("nixos-qubes".into(), value.nixos_qubes),
            ("airlock-support".into(), value.airlock_support),
        ]
        .into();
        if let Some(apps) = value.airlock_apps {
            inputs.insert("airlock-apps".into(), apps);
        }

        Self {
            schema: ConfigurationInputsSchema::V1,
            inputs,
        }
    }
}

/// Installed source manifests support both the original Nix projection and the archive form.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum InstalledInputs {
    /// An explicit archive-version manifest.
    Manifest(ConfigurationInputs),
    /// Original named source outputs written by Nix.
    Evaluated(EvaluatedInputs),
}

impl From<InstalledInputs> for ConfigurationInputs {
    fn from(value: InstalledInputs) -> Self {
        match value {
            InstalledInputs::Manifest(inputs) => inputs,
            InstalledInputs::Evaluated(inputs) => inputs.into(),
        }
    }
}
