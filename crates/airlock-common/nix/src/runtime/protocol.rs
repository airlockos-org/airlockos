//! Source-submission envelope and validation shared by sender and receiver.

pub mod deployment;

pub mod control;

pub mod worker;

use super::{Result, process, require};
use crate::{
    identity::{GuestName, ReviewId, SourceIdentity},
    review::{CandidateIdentity, DeploymentTarget},
    wire::{present, string_enum},
};

pub use crate::job::submission::{Action, Header, RequestSchema};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};

/// Maximum compressed source bundle size accepted by both transport endpoints.
pub const ARCHIVE_LIMIT: u64 = 512 * 1024 * 1024;

/// The committed parameter document understood by the machine compiler and sys-ctrl.
pub const FIREWALL_SETTINGS_FILE: &str = "firewall-parameters.json";

/// A deployment carries this feature only if its machine compiler consumes the data file.
pub const FIREWALL_SETTINGS_SOURCE: &str = "airlock-hermit-firewall-settings-source";

string_enum! {
    /// When a selected firewall parameter document can become effective.
    pub enum FirewallParameterActivation ("firewall parameter activation") {
        /// The firewall reads the selected document at its next start.
        NextVmStart => "next-vm-start",
    }
}

/// Selected and observed settings for one firewall. This is observation, not update approval.
#[derive(Deserialize, Serialize)]
pub struct FirewallParameterStatus {
    /// Explicit parameters in the selected release, if it declares them.
    pub selected: Option<airlock_firewall_parameters::Document>,
    /// Parameters sampled from the currently running Xen identity, when available.
    pub effective: Option<airlock_firewall_parameters::Document>,
    /// Whether observed running parameters differ from the explicit selection.
    pub pending_restart: Option<bool>,
    /// Startup point at which a selected document is read.
    pub activation: FirewallParameterActivation,
    /// Provenance of the selection when it supports reviewed settings-only updates.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub settings_source: Option<SourceIdentity>,
    /// Reason observation could not be correlated with the running firewall.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_error: Option<String>,
}

/// Firewall observations carried by the machine status reply.
#[derive(Deserialize, Serialize)]
pub struct MachineFirewallStatus {
    /// Selected firewall domains. Older status producers can omit this projection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_parameters: Option<BTreeMap<GuestName, FirewallParameterStatus>>,
}

string_enum! {
    /// Schema of the settings-only request on the existing machine deployment service.
    pub enum FirewallSettingsSchema ("firewall settings request schema") {
        /// Change one protected startup document while retaining the selected release's artifacts.
        V1 => "airlock.firewall-settings-update.v1",
    }
}

/// A settings-only candidate derived from two committed trees by sys-ctrl.
/// Dom0 still checks source approval, the selected baseline and the generated plan.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallSettingsUpdate {
    /// Protocol version understood by both deployment endpoints.
    pub schema: FirewallSettingsSchema,
    /// Source currently selected by the machine.
    pub baseline: SourceIdentity,
    /// Candidate committed source, with the same dependency lock.
    pub candidate: SourceIdentity,
    /// Setting observed in the baseline source tree.
    pub before: airlock_firewall_parameters::Limits,
    /// Setting read from the approved candidate tree.
    pub after: airlock_firewall_parameters::Limits,
    /// Exact source approval issued by dom0 for this candidate.
    pub review_authorization: ReviewId,
}

impl Header {
    /// Validate action, target and archive size before identifying the candidate.
    pub fn candidate(&self) -> Result<CandidateIdentity> {
        require(
            self.action.is_machine() == self.target.is_none(),
            "deployment target differs from action",
        )?;
        if let Some(target) = &self.target {
            require(
                [
                    "usr-assistant",
                    "sys-ctrl",
                    "sys-gui",
                    "sys-net",
                    "sys-firewall",
                    "usr-home",
                ]
                .contains(&target.as_str()),
                "unsupported guest deployment target",
            )?;
        }
        require(
            self.archive_bytes > 0 && self.archive_bytes <= ARCHIVE_LIMIT,
            "invalid source archive size",
        )?;

        Ok(CandidateIdentity {
            source: self.source(),
            target: self
                .target
                .clone()
                .map(DeploymentTarget::Guest)
                .unwrap_or(DeploymentTarget::Machine),
        })
    }
}

/// Require a clean checkout and read its committed revision and dependency-lock digest.
pub fn identity(repo: &Path) -> Result<SourceIdentity> {
    let repo = repo
        .to_str()
        .ok_or_else(|| super::Error::Message("non-UTF-8 repository path".into()))?;
    require(
        process::text("git", &["-C", repo, "status", "--porcelain"])?.is_empty(),
        "commit or stash checkout changes before submission",
    )?;

    let revision = process::text("git", &["-C", repo, "rev-parse", "HEAD"])?.parse()?;
    let lock_hash = format!(
        "{:x}",
        Sha256::digest(fs::read(Path::new(repo).join("flake.lock"))?)
    )
    .parse()?;

    Ok(SourceIdentity {
        revision,
        lock_hash,
    })
}
