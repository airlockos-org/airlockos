//! Carry checked helper results between the GUI and background boot stages.

use super::{Counts, Schema, SetupReport};
use crate::model::CheckStatus;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::Path;

/// Boot diagnostics distinguish a cache hit from a helper that applied zero changes.
#[derive(Serialize, Deserialize)]
#[serde(tag = "boot_outcome", rename_all = "snake_case")]
pub(crate) enum BootReport {
    /// The coordinator verified its existing boot cache for this scope.
    Reused,
    /// Native helper result retained after completion checks.
    Applied(Box<SetupReport>),
    /// Result of a helper admitted under the older completion contract.
    Legacy(LegacyReport),
}

/// Historical helpers require explicit completion evidence but may omit diagnostic counters.
#[derive(Serialize, Deserialize)]
pub(crate) struct LegacyReport {
    // Closed result schema accepted from the admitted helper.
    schema: Schema,
    // Explicit success is required even when the process exited successfully.
    status: CheckStatus,
    // Number of domains that the helper could not reconcile.
    unsupported_domains_count: u64,
    // Historical helpers reported outstanding work as a flag or a list.
    restart_required: LegacyPending,
    // Preserve helper diagnostics, including the counters this version actually reported.
    #[serde(flatten)]
    diagnostics: Map<String, Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum LegacyPending {
    /// Old boolean completion flag.
    Flag(bool),
    /// Only an empty list permits completion.
    Actions(Vec<Value>),
}

impl LegacyReport {
    /// Require an explicit successful result and validate each reported diagnostic count.
    pub(super) fn check(&self) -> Result<()> {
        ensure!(
            self.status == CheckStatus::Passed
                && self.unsupported_domains_count == 0
                && match &self.restart_required {
                    LegacyPending::Flag(flag) => !flag,
                    LegacyPending::Actions(actions) => actions.is_empty(),
                },
            "legacy setup left failed, unsupported or deferred work"
        );
        ensure!(
            !self.diagnostics.contains_key("boot_outcome"),
            "reserved boot outcome in helper report"
        );
        self.counts()?;
        Ok(())
    }

    /// Record absence separately from a reported zero. Reject malformed known counters.
    fn counts(&self) -> Result<(Counts, Vec<String>)> {
        let mut counts = Counts {
            unsupported_domains_count: self.unsupported_domains_count,
            ..Counts::default()
        };
        let mut missing = Vec::new();
        let fields = serde_json::to_value(&counts)?;
        for key in fields
            .as_object()
            .context("setup counts must be an object")?
            .keys()
        {
            if key == "unsupported_domains_count" {
                continue;
            }
            match self.diagnostics.get(key) {
                Some(value) => {
                    *counts.counter(key)? = value
                        .as_u64()
                        .with_context(|| format!("invalid legacy setup count {key}"))?
                }
                None => missing.push(key.clone()),
            }
        }
        Ok((counts, missing))
    }
}

impl BootReport {
    /// Return the helper's own envelope to an unscoped setup caller.
    pub(crate) fn helper_result(self) -> Result<Value> {
        match self {
            Self::Applied(report) => Ok(serde_json::to_value(report)?),
            Self::Legacy(report) => Ok(serde_json::to_value(report)?),
            Self::Reused => anyhow::bail!("cached scope has no helper report"),
        }
    }

    /// Older GUI stages saved either the helper envelope directly or an empty object on reuse.
    /// This handoff is used only to aggregate diagnostics after both scopes have completed.
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let value: Value = crate::state::read(path)?;
        let fields = value.as_object().context("invalid GUI setup handoff")?;
        let report = if fields.contains_key("boot_outcome") {
            ensure!(
                fields["boot_outcome"] != "reused" || fields.len() == 1,
                "unexpected fields in reused boot scope"
            );
            serde_json::from_value(value)?
        } else if fields.is_empty() {
            Self::Reused
        } else if fields.contains_key("run_id") || fields.contains_key("topology_hash") {
            Self::Applied(serde_json::from_value(value)?)
        } else {
            Self::Legacy(serde_json::from_value(value)?)
        };
        match &report {
            Self::Applied(report) => {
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
            Self::Legacy(report) => report.check()?,
            Self::Reused => {}
        }
        Ok(report)
    }

    fn counts(&self) -> Result<(Counts, Vec<String>)> {
        match self {
            Self::Reused => Ok((Counts::default(), Vec::new())),
            Self::Applied(report) => Ok((report.counts.clone(), Vec::new())),
            Self::Legacy(report) => report.counts(),
        }
    }

    /// Publish a total only when both scopes accounted for that counter.
    pub(crate) fn combined(&self, background: &Self, configuration: &Value) -> Result<Value> {
        let (mut counts, missing_gui) = self.counts()?;
        let (other, missing_background) = background.counts()?;
        counts.add(&other)?;
        let mut result = serde_json::to_value(counts)?;
        let fields = result
            .as_object_mut()
            .context("setup counts must be an object")?;
        for name in missing_gui.iter().chain(&missing_background) {
            fields.remove(name);
        }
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
