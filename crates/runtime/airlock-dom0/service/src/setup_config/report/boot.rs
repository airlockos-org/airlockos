//! Carry checked helper results between the GUI and background boot stages.

use super::{Counts, Schema, SetupReport};
use crate::model::CheckStatus;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Boot diagnostics distinguish a cache hit from a helper that applied zero changes.
#[derive(Serialize, Deserialize)]
#[serde(tag = "boot_outcome", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum BootReport {
    /// The coordinator verified its existing boot cache for this scope.
    Reused,
    /// Native helper result retained after completion checks.
    Applied(Box<SetupReport>),
}

/// Outcome of one boot configuration scope.
#[derive(Serialize)]
pub(crate) struct BootConfiguration {
    // Boot configuration result wire version.
    pub(crate) schema: &'static str,
    // Successful completion of the requested scope.
    pub(crate) status: CheckStatus,
    // Scope whose topology was reconciled.
    pub(crate) scope: BootScope,
    // Whether existing configuration passed the boot cache checks.
    pub(crate) reused: bool,
    // Guests included in the scope.
    pub(crate) domains: Vec<GuestName>,
    // Time spent on the scope.
    pub(crate) elapsed_seconds: f64,
}

/// Scope represented in a boot configuration result.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BootScope {
    /// Early desktop configuration.
    Gui,
    /// Remaining configuration after desktop startup.
    Background,
}

/// Final setup result combining foreground and background application.
#[derive(Serialize)]
pub(crate) struct CombinedBoot<'a> {
    // Counters summed across both scopes, with zero work for a reused scope.
    #[serde(flatten)]
    counts: Counts,
    // Existing setup result wire version.
    schema: Schema,
    // Successful completion after both scope checks.
    status: CheckStatus,
    // Configuration was applied or reused under the same checks.
    mode: super::Mode,
    // Combined result covers all configured guests.
    scope: super::Scope,
    // Explanation shown in setup status.
    reason: &'static str,
    // Background result completing the combined setup.
    boot_configuration: &'a BootConfiguration,
    // Boot setup has no pending guest restart.
    restart_required: bool,
    // GUI scope reused previously checked configuration.
    gui_reused: bool,
}

impl BootReport {
    /// Return the helper's own envelope to an unscoped setup caller.
    pub(crate) fn helper_result(self) -> Result<Box<SetupReport>> {
        match self {
            Self::Applied(report) => Ok(report),
            Self::Reused => anyhow::bail!("cached scope has no helper report"),
        }
    }

    /// Reopen the checked GUI report for the combined boot status.
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let outcome: Self = crate::state::read(path)?;
        if let Self::Applied(report) = &outcome {
            ensure!(
                report.rust_reconciled.as_ref() == Some(&report.run_id),
                "GUI setup handoff was not finalized"
            );
            airlock_deployment_core::setup::CompletedSetup::check(
                report.run_id.as_str(),
                report.topology_hash.as_str(),
                report.scope.as_str(),
                report.evidence(),
            )
            .context("GUI setup handoff contains unfinished work")?;
        }
        Ok(outcome)
    }

    fn counts(&self) -> Counts {
        match self {
            Self::Reused => Counts::default(),
            Self::Applied(report) => report.counts.clone(),
        }
    }

    /// Combine the checked helper counters without overflowing.
    pub(crate) fn combined<'a>(
        &self,
        background: &Self,
        configuration: &'a BootConfiguration,
    ) -> Result<CombinedBoot<'a>> {
        let mut counts = self.counts();
        counts.add(&background.counts())?;
        Ok(CombinedBoot {
            counts,
            schema: Schema::V1,
            status: CheckStatus::Passed,
            mode: super::Mode::Apply,
            scope: super::Scope::All,
            reason: "GUI and background configuration are ready",
            boot_configuration: configuration,
            restart_required: false,
            gui_reused: matches!(self, Self::Reused),
        })
    }
}
