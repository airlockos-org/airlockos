//! A deployment journal records intended effects and the last attempted phase.
//! Native entries bind both release snapshots so recovery can reject changed inputs.

use super::{ApprovalFingerprint, BootId, Phase, ReleaseFingerprint, ReleasePath, TransactionId};
use airlock_nix_core::identity::{GuestName, ReviewId};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Journal format binding exact guest selections to the durable operation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum NativeVersion {
    #[serde(rename = "airlock-dom0-service-v3")]
    /// Authoritative intent also retains exact target-specific guest selections.
    V3,
}

/// Complete native version and candidate/baseline fingerprints required for recovery.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NativeJournal {
    /// Native journal version identifying supported recovery semantics.
    pub native_coordinator: NativeVersion,
    /// Content digest binding the candidate release to this transaction.
    pub release_fingerprint: ReleaseFingerprint,
    /// Content digest binding the rollback baseline to this transaction.
    pub previous_fingerprint: ReleaseFingerprint,
}

/// GUI provider and guest boot identity captured before a display-provider restart.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuiSnapshot {
    /// GUI domain displaying the preserved guest windows.
    pub provider: GuestName,
    /// Guest boot identity used to confirm it survived GUI reconnection.
    pub boot_id: BootId,
}

/// Authority checked before publishing an operation's intent; recovery rechecks it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OperationAuthority {
    /// A protected human decision bounds the candidate and all recovery effects.
    Reviewed {
        /// Protected request supplying the decision and maximum effect scope.
        request_id: ReviewId,
        /// Digest of the immutable decision, source, scope and reviewed baseline.
        decision: ApprovalFingerprint,
        /// Original candidate, retained even while rolling back to its baseline.
        release: ReleasePath,
        /// Original candidate contents; a path alone is insufficient identity.
        fingerprint: ReleaseFingerprint,
    },
    /// The installed machine policy did not require human source review.
    ReviewNotRequired,
    /// Explicit dom0 administrative repair, available only in development mode.
    Administrative,
}

/// Stable identity and checked authority shared by deployment recovery attempts.
///
/// This is evidence in a trusted journal, not a transferable capability. A reader
/// must validate the journal, current policy and protected decision before effects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentOperation {
    /// Identity fixed at first publication, preserved across recovery.
    pub id: TransactionId,
    /// Authority must remain identical throughout this operation's recovery chain.
    pub authority: OperationAuthority,
}

/// Exact target-specific guest selection retained before any deployment effects.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestGenerationSnapshot {
    /// Stable original deployment identity and source authority.
    pub operation: DeploymentOperation,
    /// Release endpoint for which these selections were checked.
    pub release: ReleasePath,
    /// Complete immutable release contents, independent of its path.
    pub fingerprint: ReleaseFingerprint,
    /// Complete original storage-definition order, including unchanged and nonnative VMs.
    pub entries: Vec<GuestGenerationEntry>,
}

/// One named VM's original staging classification; decoding alone grants no permission.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestGenerationEntry {
    /// No native generation can be selected for this VM.
    NonNative {
        /// Original VM at this coordinate.
        domain: GuestName,
    },
    /// Unchanged, unpinned VM retaining its original reuse/prepared compatibility policy.
    Existing {
        /// Original VM at this coordinate.
        domain: GuestName,
    },
    /// Concrete generation and complete immutable boot identity.
    Retained {
        /// Original consuming VM, not a storage namespace.
        domain: GuestName,
        /// Full identity reauthenticated from committed storage on every attempt.
        identity: Box<super::StorageIdentity>,
    },
}

/// Evidence that a guest retained its boot identity and reconnected to its GUI provider.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuiReconnectEvidence {
    /// Provider whose current Xen identity was checked.
    pub provider: GuestName,
    /// Guest boot identity observed before and after reconnection.
    pub boot_id: BootId,
    /// Xen ID reported for the provider, in its original decimal spelling.
    pub gui_xid: String,
    /// Connection status reported by the guest.
    pub status: String,
}

/// Optional recovery links and diagnostics retained alongside an activation journal.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct JournalDetails {
    /// Digest of the exact boot binding acknowledged after all guest checks, before selecting dom0.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub boot_binding: Option<airlock_nix_core::identity::LockHash>,
    /// Durable authorization-to-execution handoff required at publication.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub operation: Option<DeploymentOperation>,
    /// Original target selections, retained unchanged when recovering either endpoint.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub guest_generations: Option<Vec<GuestGenerationSnapshot>>,
    /// GUI-provider and guest boot identities captured before disruption.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui_preserved: Option<BTreeMap<GuestName, GuiSnapshot>>,
    /// Reconnection result retained for recovery diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui_reconnected: Option<BTreeMap<GuestName, GuiReconnectEvidence>>,
    /// Original transaction this recovery attempt continues or rolls back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_of: Option<TransactionId>,
    /// Later recovery transaction that supersedes this journal entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_by: Option<TransactionId>,
    /// Last activation phase attempted before failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_phase: Option<Phase>,
    /// Human-readable failure reason saved for recovery inspection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Whether this attempt used the administrative path. Recovery checks development mode again.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub administrative: Option<bool>,
    /// Failure when saving the superseded journal after recovery.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub recovery_history_error: Option<Option<String>>,
    /// Failure when queuing maintenance after a deployment.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maintenance_error: Option<Option<String>>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Native journal identity and recovery evidence.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "JournalWire")]
pub struct JournalMetadata {
    /// Candidate and rollback baseline fingerprints.
    #[serde(flatten)]
    pub origin: NativeJournal,
    /// Recovery links, verification evidence and diagnostic metadata.
    #[serde(flatten)]
    pub details: JournalDetails,
}

// Optional override fields can be omitted, but a present value must decode as its type.
pub(crate) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct JournalWire {
    /// Current journal protocol and immutable endpoints.
    #[serde(flatten)]
    origin: NativeJournal,
    /// Recovery links, verification evidence and diagnostic metadata.
    #[serde(flatten)]
    details: JournalDetails,
}

impl TryFrom<JournalWire> for JournalMetadata {
    type Error = anyhow::Error;

    fn try_from(w: JournalWire) -> Result<Self> {
        let operation = w
            .details
            .operation
            .as_ref()
            .context("missing durable operation")?;
        ensure!(
            w.details.administrative.unwrap_or(false)
                == matches!(operation.authority, OperationAuthority::Administrative),
            "administrative marker differs from the recorded operation authority"
        );
        ensure!(
            w.details.guest_generations.is_some(),
            "missing guest generation snapshots"
        );
        Ok(Self {
            origin: w.origin,
            details: w.details,
        })
    }
}
