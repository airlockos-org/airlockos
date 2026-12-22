//! Retention evidence for machine storage.
use super::*;

/// Version marker accepted when reading release-pruning history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum PruneSchema {
    #[serde(rename = "airlock.machine-release-prune.v1")]
    /// Version one of this enclosing wire record.
    V1,
}

/// Outcome recorded for a previous advisory release-pruning operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneStatus {
    /// Release pruning started and may require recovery after interruption.
    Pruning,
    /// The release artifacts have been removed according to retention policy.
    Pruned,
}

/// Release and recorded prune outcome used when proposing retention actions.
#[derive(Debug, Deserialize)]
pub struct PruneRecord {
    /// Prune-record format marker checked when loading retention history.
    #[serde(rename = "schema")]
    pub _schema: PruneSchema,
    /// Recorded prune outcome used to avoid proposing already-pruned releases.
    pub status: PruneStatus,
    /// Release directory to which this retained history entry refers.
    pub release: ReleasePath,
}

/// Version marker accepted for retired-VM storage entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrashSchema {
    #[serde(rename = "airlock.machine-trash.v1")]
    /// Version one of this enclosing wire record.
    V1,
}

/// Retired-storage lifecycle state used to determine purge eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrashStatus {
    /// Record intended retirement before changing the VM.
    Planned,
    /// Remove retired VMs from active configuration while preserving recovery data.
    Retiring,
    /// The VM is retired and its recovery data remains retained.
    Trashed,
    /// Permanent removal of retained recovery data is in progress.
    Purging,
    /// Retained recovery data has been permanently removed.
    Purged,
    /// The retired VM has returned to active configuration.
    Restored,
}

impl TrashStatus {
    /// Return whether retirement is in progress, retained as trash or currently being purged.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Retiring | Self::Trashed | Self::Purging)
    }
}

/// Retired VM identity and recoverable storage, retained through restoration or explicit purge.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrashRecord {
    /// Trash-record format marker checked before planning purges.
    #[serde(rename = "schema")]
    pub _schema: TrashSchema,
    /// Transaction-and-VM identity required for an explicit purge confirmation.
    pub id: String,
    /// Guest VM to which this stored generation or observation belongs.
    pub domain: GuestName,
    /// Lifecycle state controlling whether the retired data can be purged.
    pub status: TrashStatus,
    /// Registered Qubes UUID, preventing deletion of a replacement VM with the same name.
    pub uuid: crate::model::BootId,
    /// Configuration and storage identity captured when this VM left the active topology.
    pub domain_config: crate::model::Domain,
    /// Release that still retains the VM as a rollback choice.
    pub source_release: ReleasePath,
    /// Deployment transaction that initiated retirement.
    pub source_transaction: crate::model::TransactionId,
    /// Selected guest pool generation retained with the retired VM.
    pub pool_generation: crate::model::GenerationId,
    /// Earliest Unix time at which explicit purge may proceed without an override.
    pub purge_after: f64,
    /// Number of days to retain recoverable data after retirement.
    pub retention_days: u32,
    /// Time of the first completed retirement, which starts the retention period.
    #[serde(
        default,
        deserialize_with = "crate::model::positive_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub retired_at: Option<f64>,
    /// Explicit early-purge authorization recorded with a started purge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purged_before_expiry: Option<bool>,
    /// Persistent volume identities and the retained pool manifest.
    pub storage: TrashStorage,
    /// Typed observations recorded when restoration or purge completes.
    #[serde(flatten)]
    pub outcome: TrashOutcome,
    /// Additional audit timestamps and restore or purge details.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Audit details from a completed restoration or purge.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrashOutcome {
    /// Unix timestamp of completed restoration.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub restored_at: Option<Option<f64>>,
    /// Release that restored the retained guest.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub restored_by_release: Option<Option<PathBuf>>,
    /// Deployment that restored the retained guest.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub restored_by_transaction: Option<Option<crate::model::TransactionId>>,
    /// Unix timestamp of completed purge.
    #[serde(
        default,
        deserialize_with = "crate::model::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub purged_at: Option<Option<f64>>,
}

/// Storage that must match before a retired VM can be permanently deleted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrashStorage {
    /// Registered-stopped, active or purged state of the VM's data.
    pub disposition: String,
    /// Persistent-state declaration captured from the topology.
    pub private: Option<crate::model::PrivateVolumeSetting>,
    /// Pool generation's immutable manifest path.
    pub pool_manifest: String,
    /// Per-volume ownership snapshot used to detect aliases and foreign snapshots.
    pub volumes: BTreeMap<String, crate::model::Volume>,
}

/// Release with its first successful verification time, used to retain recovery points.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifiedGeneration {
    /// Release directory to which this retained history entry refers.
    pub release: ReleasePath,
    /// First successful verification time, in seconds since the Unix epoch.
    pub first_verified_at: f64,
}

/// Whether host policy permits automatic retention proposals.
#[derive(Debug, Deserialize)]
pub struct RetentionPolicy {
    /// Whether automatic retention planning is enabled by host policy.
    pub enabled: bool,
}
