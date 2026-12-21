//! Carry checked helper results between the GUI and background boot stages.

use super::{Counts, Schema, SetupReport};
use crate::model::CheckStatus;
use airlock_machine_core::model::BootId;
use airlock_nix_core::identity::{GuestName, LockHash};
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
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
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

/// Configuration evidence passed between separate startup processes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuiHandoff {
    // Current kernel boot, even when a persistent startup directory is configured.
    boot: BootId,
    // Exact setup program, complete declaration and generation map.
    selection: LockHash,
    // Result for the GUI partition of this selection.
    outcome: BootReport,
}

impl BootReport {
    /// Return the helper's own envelope to an unscoped setup caller.
    pub(crate) fn helper_result(self) -> Result<Box<SetupReport>> {
        match self {
            Self::Applied(report) => Ok(report),
            Self::Reused => anyhow::bail!("cached scope has no helper report"),
        }
    }

    /// Bind both reused and freshly applied GUI evidence to this startup.
    pub(crate) fn save_gui(self, path: &Path, selection: &LockHash) -> Result<()> {
        crate::state::public_save(
            path,
            &GuiHandoff {
                boot: crate::state::boot_id()?,
                selection: selection.clone(),
                outcome: self,
            },
        )
    }

    /// Require the current boot, selected inputs and complete GUI partition.
    pub(crate) fn read_gui(
        path: &Path,
        selection: &LockHash,
        topology: &serde_json::Value,
    ) -> Result<Self> {
        let GuiHandoff {
            boot,
            selection: saved,
            outcome,
        } = crate::state::read(path)?;
        ensure!(
            boot == crate::state::boot_id()? && saved == *selection,
            "GUI setup handoff belongs to another boot or selection"
        );
        if let Self::Applied(report) = &outcome {
            ensure!(
                report.rust_reconciled.as_ref() == Some(&report.run_id),
                "GUI setup handoff was not finalized"
            );
            airlock_deployment_core::setup::CompletedSetup::check(
                report.run_id.as_str(),
                super::fingerprint(topology)?.as_str(),
                super::Scope::All.as_str(),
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
