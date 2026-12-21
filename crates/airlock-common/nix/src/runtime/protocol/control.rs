//! Machine control requests shared by the CLI, sys-ctrl, and dom0.

use airlock_machine_planning::qrexec::{GuestControl, Observation};
use serde::{Deserialize, Serialize};

/// Schema label also used by the acknowledgement for asynchronous control operations.
pub const SCHEMA: &str = "airlock.machine-control.v1";

/// Maximum number of early purge exceptions accepted per prune request.
pub const MAX_PRUNE_EXCEPTIONS: usize = 100;

/// Check the component syntax common to candidate and retired-data names.
pub fn record_name(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// A prune exception is also a single filesystem entry passed as a CLI argument.
pub fn valid_trash_identity(value: &str) -> bool {
    value.len() <= 255 && !value.starts_with('-') && record_name(value)
}

#[test]
fn trash_names_fit_one_argument_and_directory_entry() {
    assert!(valid_trash_identity(&"a".repeat(255)));
    for name in ["", ".", "..", "-option", "a/b", &"a".repeat(256)] {
        assert!(!valid_trash_identity(name));
    }
}

/// Versioned request. Senders and the receiver can apply their own checks to path and record identities.
#[derive(Deserialize, Serialize)]
#[serde(tag = "schema")]
pub enum MachineControlRequest<Release = String, Trash = String> {
    /// Existing protected machine-control endpoint.
    #[serde(rename = "airlock.machine-control.v1")]
    V1(MachineControlAction<Release, Trash>),
}

/// Read-only machine status request used by the controller.
pub const STATUS_REQUEST: MachineControlRequest =
    MachineControlRequest::V1(MachineControlAction::Status {});

/// Exact operation and its fields on the machine-control endpoint.
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "action",
    rename_all = "kebab-case",
    deny_unknown_fields,
    bound(deserialize = "Release: Deserialize<'de>, Trash: Deserialize<'de>")
)]
pub enum MachineControlAction<Release, Trash> {
    /// Read the selected release and observations from the coordinator.
    Status {},
    /// Verify the selected whole-machine generation.
    Verify {},
    /// Continue the recorded deployment after an interruption.
    Resume {},
    /// Restore the preceding recorded deployment.
    Rollback {},
    /// List retained data from retired guests.
    TrashList {},
    /// Permanently remove one retired-data record after the receiver checks retention.
    TrashPurge {
        /// Exact source record selected for deletion.
        identity: Trash,
        /// Complete record identity repeated by the caller.
        confirm: Trash,
        /// Permit purging before ordinary retention expires.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        before_expiry: bool,
    },
    /// Enumerate recorded releases and their retention state.
    ReleaseList {},
    /// Report blockers to pruning a specific release.
    ReleasePrunePlan {
        /// Recorded release to inspect.
        release: Release,
        /// Retired-data records explicitly exempted from ordinary expiry protection.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_unexpired_trash: Vec<Trash>,
    },
    /// Remove one obsolete release after the receiver checks its references.
    ReleasePrune {
        /// Recorded release selected for removal.
        release: Release,
        /// Complete release path repeated by the caller.
        confirm: Release,
        /// Retired-data records explicitly exempted from ordinary expiry protection.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_unexpired_trash: Vec<Trash>,
    },
    /// Set or clear explicit rollback retention for a recorded release.
    ReleaseRetain {
        /// Recorded release whose retention marker may change.
        release: Release,
        /// Requested value for the explicit retention marker.
        retain: ReleaseRetention,
    },
}

impl<R, T> MachineControlAction<R, T> {
    /// Classify every wire action before dispatch. Mutation arguments never reach a guest handler.
    pub fn guest_control(self) -> GuestControl<R, T> {
        match self {
            Self::Status {} => GuestControl::Observe(Observation::Status),
            Self::TrashList {} => GuestControl::Observe(Observation::TrashList),
            Self::ReleaseList {} => GuestControl::Observe(Observation::ReleaseList),
            Self::ReleasePrunePlan {
                release,
                allow_unexpired_trash,
            } => GuestControl::Observe(Observation::PrunePlan(release, allow_unexpired_trash)),
            Self::Verify {} | Self::Resume {} | Self::Rollback {} => GuestControl::Recovery,
            Self::TrashPurge { .. } | Self::ReleasePrune { .. } | Self::ReleaseRetain { .. } => {
                GuestControl::Maintenance
            }
        }
    }
}

use crate::wire::string_enum;

string_enum! {
    /// The retention choice is a string in the existing control protocol.
    pub enum ReleaseRetention ("release retention choice") {
        /// Retain the release as a rollback choice.
        True => "true",
        /// Remove the explicit marker, subject to ordinary protection rules.
        False => "false",
    }
}
