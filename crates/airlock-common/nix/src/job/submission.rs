//! Source submission records shared by uploaders, the controller and saved jobs.

use crate::{
    identity::{GuestName, SourceIdentity},
    wire::string_enum,
};
use serde::{Deserialize, Serialize};

string_enum! {
    /// Versioned source-submission format shared by sender and receiver.
    pub enum RequestSchema ("submission schema") {
        /// Committed-source submission through the normal review workflow.
        V1 => "airlock.sys-ctrl-guest-request.v1",
    }
}

string_enum! {
    /// Work requested from sys-ctrl; authorization is checked separately in dom0.
    pub enum Action ("submission action") {
        /// Prepare a guest change and return its plan without activation.
        GuestPrepare => "prepare",
        /// Prepare and submit a guest-only activation.
        GuestApply => "apply",
        /// Build machine release artifacts without activating them.
        MachineBuild => "machine-build",
        /// Prepare a machine change and return its plan without activation.
        MachinePrepare => "machine-prepare",
        /// Prepare and submit a whole-machine activation.
        MachineApply => "machine-apply",
    }
}

impl Action {
    /// Return whether the action targets the whole machine rather than a guest.
    pub fn is_machine(self) -> bool {
        matches!(
            self,
            Self::MachineBuild | Self::MachinePrepare | Self::MachineApply
        )
    }

    /// Return whether the requested action computes effects without activation.
    pub fn is_prepare(self) -> bool {
        matches!(self, Self::GuestPrepare | Self::MachinePrepare)
    }

    /// Return whether the requested action prepares and submits activation.
    pub fn is_apply(self) -> bool {
        matches!(self, Self::GuestApply | Self::MachineApply)
    }
}

/// Bounded source-upload envelope validated before accepting its archive.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    /// Wire format identifier used to reject unsupported record versions.
    pub schema: RequestSchema,
    /// Requested controller operation, independent of human approval.
    pub action: Action,
    /// Guest name for guest operations; absent for whole-machine work.
    pub target: Option<GuestName>,
    /// Git commit identifying the candidate source tree.
    pub revision: crate::identity::GitRevision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: crate::identity::LockHash,
    /// Declared compressed source archive size, bounded before receiving it.
    pub archive_bytes: u64,
}

impl Header {
    /// Return the source revision and dependency-lock identity carried by this envelope.
    pub fn source(&self) -> SourceIdentity {
        SourceIdentity {
            revision: self.revision.clone(),
            lock_hash: self.lock_hash.clone(),
        }
    }
}
