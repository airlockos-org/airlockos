//! Source-submission envelope and validation shared by sender and receiver.

pub mod deployment;

use super::{Result, process, require};
use crate::{
    identity::{ReviewId, SourceIdentity},
    review::{CandidateIdentity, DeploymentTarget},
    wire::string_enum,
};

pub use crate::job::submission::{Action, Header, RequestSchema};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

/// Maximum compressed source bundle size accepted by both transport endpoints.
pub const ARCHIVE_LIMIT: u64 = 512 * 1024 * 1024;

/// The committed parameter document understood by the machine compiler and sys-ctrl.
pub const FIREWALL_SETTINGS_FILE: &str = "firewall-parameters.json";

/// A deployment carries this feature only if its machine compiler consumes the data file.
pub const FIREWALL_SETTINGS_SOURCE: &str = "airlock-hermit-firewall-settings-source";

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
