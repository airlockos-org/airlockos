//! Carry checked helper results between the GUI and background boot stages.

use super::{Counts, Schema, SetupReport};
use crate::model::CheckStatus;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

impl BootReport {
    /// Return the helper's own envelope to an unscoped setup caller.
    pub(crate) fn helper_result(self) -> Result<Value> {
        match self {
            Self::Applied(report) => Ok(serde_json::to_value(report)?),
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

    /// Publish a total only when both scopes accounted for that counter.
    pub(crate) fn combined(&self, background: &Self, configuration: &Value) -> Result<Value> {
        let mut counts = self.counts();
        counts.add(&background.counts())?;
        let mut result = serde_json::to_value(counts)?;
        let fields = result
            .as_object_mut()
            .context("setup counts must be an object")?;
        fields.extend([
            ("schema".into(), json!(Schema::V1)),
            ("status".into(), json!(CheckStatus::Passed)),
            ("mode".into(), json!(super::Mode::Apply)),
            ("scope".into(), json!(super::Scope::All)),
            (
                "reason".into(),
                json!("GUI and background configuration are ready"),
            ),
            ("boot_configuration".into(), configuration.clone()),
            ("restart_required".into(), json!(false)),
            ("gui_reused".into(), json!(matches!(self, Self::Reused))),
        ]);
        Ok(result)
    }
}
