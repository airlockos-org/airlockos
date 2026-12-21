//! Publish the current topology and setup evidence together under the configuration writer lock.

use super::{candidate, publish_group};
use crate::{setup_config::report::CombinedBoot, state::public_save, store};
use anyhow::Result;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

pub(super) const GROUP: &str = "setup";
pub(super) const TOPOLOGY: &str = "current-topology.json";
pub(super) const REPORT: &str = "current-setup.json";

/// Only configuration apply has a separate validated topology. Boot publishes public observations.
pub(crate) enum Setup<'a> {
    Apply {
        /// Resolved topology consumed by setup.
        topology: &'a Path,
        /// Validation evidence captured for this candidate.
        validated: &'a Path,
        /// Successful setup receipt.
        report: &'a Path,
    },
    Standalone {
        /// Topology supplied by the operator.
        topology: &'a Path,
        /// Finished session receipt.
        report: &'a Path,
    },
    Boot {
        /// Entire selected topology across both scopes.
        topology: &'a serde_json::Value,
        /// Combined GUI and background completion evidence.
        report: &'a CombinedBoot<'a>,
    },
}

impl Setup<'_> {
    pub(crate) fn publish(self, state: &Path) -> Result<()> {
        let current = state.join(TOPOLOGY);
        let receipt = state.join(REPORT);
        publish_group(state, GROUP, || match self {
            Self::Apply {
                topology,
                validated,
                report,
            } => {
                store::replace_record(
                    &current,
                    &candidate::bytes(topology)?,
                    fs::metadata(topology)?.permissions().mode() & 0o777,
                )?;
                store::copy_record(validated, &state.join("current-validated-topology.json"))?;
                store::copy_record(report, &receipt)
            }
            Self::Standalone { topology, report } => {
                store::copy_record(topology, &current)?;
                store::copy_record(report, &receipt)
            }
            Self::Boot { topology, report } => {
                public_save(&current, topology)?;
                public_save(&receipt, report)
            }
        })
    }
}
