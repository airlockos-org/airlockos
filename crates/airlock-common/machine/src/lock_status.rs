//! Shared lock diagnostics. Decoding a status conveys observations only.

use crate::model::{BootId, MachineOperation, Phase};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::num::{NonZeroU32, NonZeroU64};

/// Operation name in the coordinator lock owner record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OperationLabel {
    /// Label understood by the coordinator.
    Native(
        /// Recognized native operation or phase used by this service.
        MachineOperation,
    ),
    /// Compatible external label retained for display.
    External(
        /// Operation or phase label written by a compatible external coordinator.
        String,
    ),
}

/// Phase label in the coordinator lock owner record.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PhaseLabel {
    /// Label understood by the coordinator.
    Native(
        /// Recognized native operation or phase used by this service.
        Phase,
    ),
    /// Compatible external label retained for display.
    External(
        /// Operation or phase label written by a compatible external coordinator.
        String,
    ),
}

/// Owner metadata written while a process holds the coordinator lock.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Owner {
    /// Human-readable entity currently performing the machine operation.
    pub owner: String,
    /// Why the owner needs the whole-machine mutation lock.
    pub reason: String,
    /// Kind of work for which the named owner is holding exclusion.
    pub operation: OperationLabel,
    /// Process identity checked against the current boot and process start time.
    pub pid: NonZeroU32,
    /// Host boot identity, preventing metadata from a prior boot being trusted.
    pub boot_id: BootId,
    /// Process start time from procfs, preventing PID reuse from matching a stale owner.
    pub process_start: String,
    /// Open descriptor number used to verify the recorded lock holder.
    pub lock_fd: u32,
    /// Random seek position tying diagnostics to this lock acquisition.
    pub lock_position: NonZeroU64,
    /// Wall-clock acquisition time in seconds since the Unix epoch.
    pub acquired_at: f64,
    /// Monotonic acquisition time used to compute trustworthy elapsed duration.
    pub acquired_monotonic: f64,
    /// Latest reported phase of the operation; diagnostic rather than authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<PhaseLabel>,
    /// Associated transaction text, if the operation has created a journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Additional protocol metadata retained without treating it as authority.
    #[serde(flatten)]
    pub extra: std::collections::BTreeMap<String, Value>,
}

/// A contended coordinator lock, with owner information when the kernel check succeeded.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(try_from = "HeldLockWire", into = "HeldLockWire")]
pub enum HeldLockStatus {
    /// Matched the owner metadata to the lock's live process and descriptor.
    Verified {
        /// Owner metadata from the current lock holder.
        owner: Box<Owner>,
        /// Hold time measured on the lock owner's monotonic clock.
        elapsed_seconds: f64,
    },
    /// The kernel showed contention but did not establish the owner's identity.
    Unknown {
        /// Fallback label displayed to the caller.
        owner: String,
        /// Explanation for the missing owner verification.
        reason: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
enum HeldLockWire {
    Verified {
        /// True for an observation of contention.
        held: bool,
        /// True for owner metadata correlated with the lock.
        verified: bool,
        /// Hold time measured by the producer.
        elapsed_seconds: f64,
        /// Complete owner metadata reported on the wire.
        #[serde(flatten)]
        owner: Box<Owner>,
    },
    Unknown(UnknownOwner),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UnknownOwner {
    /// True for an observation of contention.
    held: bool,
    /// False when owner metadata was unavailable.
    verified: bool,
    /// Fallback label displayed to the caller.
    owner: String,
    /// Explanation for the missing owner verification.
    reason: String,
}

impl TryFrom<HeldLockWire> for HeldLockStatus {
    type Error = &'static str;

    fn try_from(wire: HeldLockWire) -> Result<Self, Self::Error> {
        match wire {
            HeldLockWire::Verified {
                held: true,
                verified: true,
                elapsed_seconds,
                owner,
            } => Ok(Self::Verified {
                elapsed_seconds,
                owner,
            }),
            HeldLockWire::Unknown(UnknownOwner {
                held: true,
                verified: false,
                owner,
                reason,
            }) => Ok(Self::Unknown { owner, reason }),
            _ => Err("invalid held lock status"),
        }
    }
}

impl From<HeldLockStatus> for HeldLockWire {
    fn from(value: HeldLockStatus) -> Self {
        match value {
            HeldLockStatus::Verified {
                mut owner,
                elapsed_seconds,
            } => {
                // An extension in the saved owner record cannot replace kernel observations.
                for name in ["held", "verified", "elapsed_seconds"] {
                    owner.extra.remove(name);
                }
                Self::Verified {
                    held: true,
                    verified: true,
                    owner,
                    elapsed_seconds,
                }
            }
            HeldLockStatus::Unknown { owner, reason } => Self::Unknown(UnknownOwner {
                held: true,
                verified: false,
                owner,
                reason,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The shared decoder preserves both kinds of contention reported by dom0.
    #[test]
    fn held_status_preserves_existing_lock_reply_shapes() -> serde_json::Result<()> {
        let unverified = json!({
            "held": true, "verified": false, "owner": "Unknown operation",
            "reason": "Current owner details could not be verified"
        });
        let verified = json!({
            "held": true, "verified": true, "owner": "Apply", "reason": "Activate deployment",
            "operation": "apply", "pid": 42, "boot_id": "12345678-1234-1234-1234-123456789abc",
            "process_start": "200", "lock_fd": 11, "lock_position": 42,
            "acquired_at": 1000.0, "acquired_monotonic": 10.0, "elapsed_seconds": 0.5,
            "future_diagnostic": "retained"
        });
        let mut status: HeldLockStatus = serde_json::from_value(verified.clone())?;
        let HeldLockStatus::Verified { owner, .. } = &mut status else {
            panic!("expected verified owner");
        };
        owner.extra.insert("verified".into(), Value::Bool(false));
        assert_eq!(serde_json::to_value(status)?, verified);
        for wire in [unverified, verified] {
            let value: HeldLockStatus = serde_json::from_value(wire.clone())?;
            assert_eq!(serde_json::to_value(value)?, wire);
        }
        assert!(
            serde_json::from_value::<HeldLockStatus>(json!({
                "held": true, "verified": true, "owner": "Apply", "reason": "Incomplete owner"
            }))
            .is_err()
        );
        Ok(())
    }
}
