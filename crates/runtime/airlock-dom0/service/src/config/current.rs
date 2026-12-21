//! Publish the current topology and setup evidence together under the configuration writer lock.

use super::{candidate, publish_group};
use crate::{
    setup_config::report::{CombinedBoot, ExpectedSetup},
    state::public_save,
    store,
};
use airlock_nix_core::state::parse_json;
use anyhow::{Result, ensure};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

pub(super) const GROUP: &str = "setup";
pub(super) const TOPOLOGY: &str = "current-topology.json";
pub(super) const REPORT: &str = "current-setup.json";

/// Inputs fixed before administrative setup is dispatched.
pub(super) struct ApplySetup<'a> {
    /// Location checked again before publication.
    path: &'a Path,
    /// Exact input bytes to publish after successful reconciliation.
    topology: Vec<u8>,
    /// Fresh invocation identity and expected work derived from the topology.
    expected: ExpectedSetup,
}

impl<'a> ApplySetup<'a> {
    pub(super) fn capture(path: &'a Path) -> Result<Self> {
        let topology = candidate::bytes(path)?;
        let expected = ExpectedSetup::fresh(&parse_json(&topology, path)?)?;
        Ok(Self {
            path,
            topology,
            expected,
        })
    }

    pub(super) fn run(&self) -> &str {
        self.expected.run()
    }

    /// Publish only the bytes that proved completion, including every requested task.
    pub(super) fn publish(self, state: &Path, validated: &Path, report: &Path) -> Result<()> {
        let receipt = candidate::bytes(report)?;
        self.expected
            .check(parse_json(&receipt, report)?)?
            .require(&self.expected)?;
        ensure!(
            candidate::bytes(self.path)? == self.topology,
            "topology changed during VM setup"
        );
        publish_group(state, GROUP, || {
            store::replace_record(
                &state.join(TOPOLOGY),
                &self.topology,
                fs::metadata(self.path)?.permissions().mode() & 0o777,
            )?;
            store::copy_record(validated, &state.join("current-validated-topology.json"))?;
            store::replace_record(
                &state.join(REPORT),
                &receipt,
                fs::metadata(report)?.permissions().mode() & 0o777,
            )
        })
    }
}

/// Standalone setup retains diagnostics. Boot publishes checked observations.
pub(crate) enum Setup<'a> {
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
