//! Read-only boot observations shared by the supervisor and the desktop readers.

use airlock_nix_core::identity::GuestName;
use serde::{Deserialize, Serialize, de::value::StrDeserializer};
use std::str::FromStr;

/// Boot outcome, including whether later background work degraded a ready desktop.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootStatus {
    /// The boot supervisor is still working.
    #[default]
    Working,
    /// A critical checkpoint failed.
    Failed,
    /// This attempt ended before reaching a safe checkpoint.
    Interrupted,
    /// The safe recovery console is required.
    RecoveryRequired,
    /// Required guests and services passed readiness checks.
    Complete,
    /// Optional background startup failed after the desktop became usable.
    Degraded,
}

/// Readiness of one guest independently of application-menu publication.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestState {
    /// Startup has not reached the guest.
    #[default]
    Waiting,
    /// Qubes is starting the guest or its services.
    Starting,
    /// The running generation and required services passed readiness checks.
    Ready,
    /// Starting or verifying the guest failed.
    Failed,
}

impl GuestState {
    /// Argument spelling used by the local supervisor command.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for GuestState {
    type Err = serde::de::value::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::deserialize(StrDeserializer::new(value))
    }
}

/// Response returned by the read-only boot-status RPC. This carries no startup authority.
#[derive(Deserialize, Serialize)]
pub struct DesktopStatus {
    /// Current supervisor outcome, required even on older images.
    pub status: BootStatus,
    /// Current host boot identity. Older replies may be unscoped.
    #[serde(default)]
    pub boot_id: String,
    /// Whether the graphical desktop passed its readiness checks.
    #[serde(default)]
    pub desktop_ready: bool,
    /// Systemd unit or guest being prepared or started.
    #[serde(default)]
    pub stage: String,
    /// Operator-facing checkpoint explanation.
    #[serde(default)]
    pub detail: String,
    /// Observed guest checkpoints, absent in the original reply.
    #[serde(default)]
    pub guests: Vec<DesktopGuest>,
}

impl DesktopStatus {
    /// Describe the checkpoint while bounding notification and terminal text.
    pub fn progress(&self) -> String {
        let text = if self.detail.is_empty() {
            &self.stage
        } else {
            &self.detail
        };
        text.chars().filter(|c| !c.is_control()).take(512).collect()
    }
}

/// Observation about one declared guest, addressed by its Qubes identity.
#[derive(Deserialize, Serialize)]
pub struct DesktopGuest {
    /// Guest whose startup was observed.
    pub name: GuestName,
    /// Last observed checkpoint.
    pub phase: GuestState,
    /// Whether this guest publishes application launchers to the desktop.
    pub applications: bool,
}
