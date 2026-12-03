//! Read-only development observations and the host-repair build input derived from them.

use crate::model::{MachineProfile, Manifest, StorePath};
use airlock_nix_core::{
    configuration::record_digest,
    identity::{ConfigurationHash, GitRevision, LockHash},
    store_path::StoreFile,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Committed source of an installed boot entry. Legacy snapshots can omit the timestamp.
#[derive(Clone, Deserialize, Serialize)]
pub struct BootSource {
    /// Source revision of the image or installed host generation.
    pub revision: GitRevision,
    /// Timestamp used by boot-menu presentation when supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u64>,
    /// Informational details retained across development observation.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Runtime state sampled by the read-only dom0 development observer.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DevelopmentSnapshot {
    /// Actual running dom0 NixOS store closure.
    pub host: StorePath,
    /// Active machine configuration name.
    pub profile: MachineProfile,
    /// Whether the image was built with the existing development route.
    pub dev_mode: bool,
    /// Source embedded in the image, used when no machine release is selected.
    pub boot: BootSource,
    /// Manifest of the locally selected release, if any.
    pub manifest: Option<Manifest>,
    /// Exact evaluated topology, retaining the evaluator's extension fields.
    pub topology: Value,
    /// Canonical fingerprint of that topology.
    pub topology_hash: ConfigurationHash,
}

impl DevelopmentSnapshot {
    /// Check the observed topology against its fingerprint before passing it into a build.
    pub fn check_topology(&self) -> Result<()> {
        ensure!(
            record_digest(&self.topology)? == self.topology_hash,
            "development snapshot topology differs from its fingerprint"
        );
        Ok(())
    }
}

/// Checked-out source and exact baseline passed to the existing Nix host-repair constructor.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairSnapshot {
    /// Running host to which the eventual repair must still apply.
    pub host: StorePath,
    /// Active machine configuration name to preserve.
    pub profile: MachineProfile,
    /// Observed image provenance for diagnostics.
    pub boot: BootSource,
    /// Complete unmodified evaluated topology retained through the Nix build.
    pub topology: Value,
    /// Baseline fingerprint independently checked again before activation.
    pub topology_hash: ConfigurationHash,
    /// Verified machine baseline source selected by the workstation.
    pub revision: GitRevision,
    /// Digest of the lock file at that baseline source.
    pub lock_hash: LockHash,
    /// Exact pinned flake URI for evaluating the baseline.
    pub baseline_flake: String,
    /// Committed source revision used for the repair tooling.
    pub repair_revision: GitRevision,
}

/// Release coordinates needed to select the packaged workstation deployment engine.
#[derive(Deserialize)]
pub struct ReleaseLaunch {
    /// Release version, absent on earlier launcher replies.
    #[serde(rename = "schema")]
    _schema: Option<ReleaseSchema>,
    /// Source used to build the requested release.
    pub revision: GitRevision,
    /// Deployment profile selected for this release.
    pub profile: MachineProfile,
    /// Exact store-resident deployment executable.
    pub coordinator: StoreFile,
}

/// Release protocols supported by the workstation launcher.
#[derive(Deserialize)]
enum ReleaseSchema {
    /// Existing machine release format interpreted by the coordinator.
    #[serde(rename = "airlock.machine-release.v1")]
    V1,
}

/// Evidence from the disposable pool-admission and rollback scenario.
#[derive(Deserialize, Serialize)]
pub struct PoolAdmissionSmoke {
    /// Protocol version of the smoke receipt.
    pub schema: String,
    /// Overall outcome reported by the scenario.
    pub status: String,
    /// Result of importing the guest closure through the pool transport.
    pub admission: airlock_nix_core::admission::AdmissionReceipt,
    /// Deployment phase recorded after applying the admitted guest.
    pub apply_phase: crate::model::Phase,
    /// Deployment phase recorded after rolling it back.
    pub rollback_phase: crate::model::Phase,
    /// Whether the guest's private file survived both operations.
    pub sentinel_preserved: bool,
}

impl PoolAdmissionSmoke {
    /// Identify the supported pool admission smoke receipt.
    pub const SCHEMA: &str = "airlock.pool-admission-smoke.v1";
}
