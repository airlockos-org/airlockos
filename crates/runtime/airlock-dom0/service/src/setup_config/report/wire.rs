//! Typed setup protocol; extension fields are diagnostics, never completion evidence.

use crate::model::{CheckStatus, TransactionId};
use airlock_deployment_core::setup::Evidence;
use airlock_nix_core::identity::{GuestName, LockHash};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

/// Families of events emitted when the common Rust VM reconciler changes a setting.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::setup_config) enum ActionKind {
    /// Registration of a Qubes VM.
    Domain,
    /// Qubes property or provider change.
    DomainPref,
    /// Qubes feature change.
    DomainFeature,
    /// Qubes service setting.
    DomainService,
    /// PCI or other device assignment.
    DomainDevice,
}

impl ActionKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::DomainPref => "domain-pref",
            Self::DomainFeature => "domain-feature",
            Self::DomainService => "domain-service",
            Self::DomainDevice => "domain-device",
        }
    }

    /// Select the counter corresponding to this observed change.
    pub(super) fn counter(self, counts: &mut Counts) -> &mut u64 {
        match self {
            Self::Domain => &mut counts.domains_changed,
            Self::DomainPref => &mut counts.prefs_changed,
            Self::DomainFeature => &mut counts.features_changed,
            Self::DomainService => &mut counts.services_changed,
            Self::DomainDevice => &mut counts.devices_changed,
        }
    }
}

/// Changes and deferred work emitted by the common VM reconciler.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::setup_config) enum Action {
    /// Register a VM.
    Create,
    /// Set the declared value.
    Set,
    /// Assign a device.
    Assign,
    /// Leave work pending until a prerequisite becomes available.
    Defer,
    /// A VM restart is needed to finish the change.
    Restart,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Set => "set",
            Self::Assign => "assign",
            Self::Defer => "defer",
            Self::Restart => "restart",
        }
    }
}

/// Common reconciliation event used to count changes and check for pending work.
#[derive(Deserialize, Serialize)]
pub(in crate::setup_config) struct VmAction {
    /// Kind of setting affected by the action.
    #[serde(rename = "type")]
    pub(in crate::setup_config) kind: ActionKind,
    /// Change made, planned, or deferred.
    pub(in crate::setup_config) action: Action,
    /// Affected declared guest, omitted by some older aggregate events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::setup_config) domain: Option<GuestName>,
    /// Whether applying the setting requires a subsequent VM restart.
    #[serde(
        default,
        deserialize_with = "restart_flag",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::setup_config) restart: Option<bool>,
    /// Name of the changed setting, when the observation concerns a specific property.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::setup_config) field: Option<String>,
    /// Explanation for deferred or partially applied changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::setup_config) reason: Option<String>,
    /// Rendered setting value supplied by reconciliation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::setup_config) value: Option<String>,
    /// Observed power state when this change needs a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::setup_config) state: Option<String>,
}

impl VmAction {
    /// Return whether the observed setting can take effect only after more work.
    pub(super) fn pending(&self) -> bool {
        self.restart.unwrap_or(false) || matches!(self.action, Action::Defer | Action::Restart)
    }

    /// Present one observed change without the internal restart flag used by reconciliation.
    pub(super) fn into_setup_event(self) -> SetupEvent {
        SetupEvent {
            kind: Some(self.kind.as_str().into()),
            action: Some(self.action.as_str().into()),
            domain: self.domain.as_ref().map(ToString::to_string),
            field: self.field,
            reason: self.reason,
            value: self.value,
            state: self.state,
        }
    }
}

/// Earlier records could omit the restart flag. When present it must be boolean.
fn restart_flag<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(decoder).map(Some)
}

/// A live action or pending change from the setup protocol. Older helper reports
/// can omit event details, and helpers supply additional diagnostics by event kind.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct SetupEvent {
    /// Group of affected settings or resources.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Operation reported by the helper, including `defer` for incomplete work.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Guest affected by this event, if one applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Specific setting or resource that changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Reported reason a change requires further work.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Rendered setting value reported by the helper.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Observed guest power state, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl SetupEvent {
    /// Mark the same setting as pending until the guest restarts.
    pub(in crate::setup_config) fn require_restart(&mut self) {
        self.action = Some(Action::Restart.as_str().into());
    }
}

/// A prediction is never evidence of applied configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    /// Apply the requested changes.
    Apply,
    /// Describe proposed changes only.
    Plan,
}

/// Scope of one invocation, independent of its phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Scope {
    /// All VMs in the supplied topology.
    All,
    /// Network-provider bootstrap scope.
    BootCritical,
    /// Complement of the bootstrap scope.
    Deferred,
    /// One backend or device helper.
    Single,
}

impl Scope {
    /// Stable scope identity shared with verified completion evidence.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::BootCritical => "boot-critical",
            Self::Deferred => "deferred",
            Self::Single => "single",
        }
    }
}

/// Global finalization cannot be supplied by a preparation or per-VM result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Phase {
    /// Entire requested scope.
    All,
    /// Global preparation before VM reconciliation.
    PrepareOnly,
    /// Finish after global preparation and VM reconciliation.
    FinishOnly,
    /// One VM's storage and boot metadata.
    BackendOnly,
    /// One VM's devices.
    DevicesOnly,
}

/// Strict counters; missing or malformed values cannot be interpreted as zero.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Counts {
    /// Template definitions reconciled by this invocation.
    pub templates_changed: u64,
    /// Kernel bundles installed by this invocation.
    pub kernels_changed: u64,
    /// VM registrations created or reconciled.
    pub domains_changed: u64,
    /// VM or global properties changed.
    pub prefs_changed: u64,
    /// VM feature settings changed.
    pub features_changed: u64,
    /// VM service settings changed.
    pub services_changed: u64,
    /// VM device assignments changed.
    pub devices_changed: u64,
    /// Managed Qubes policy publications.
    pub qrexec_policy_changed: u64,
    /// Immutable root images imported.
    pub root_images_changed: u64,
    /// Immutable software-volume definitions changed.
    pub store_volumes_changed: u64,
    /// Private-volume capacities changed.
    pub state_volumes_changed: u64,
    /// Immutable software views materialized.
    pub store_views_changed: u64,
    /// Qubes daemon restorations requested or observed.
    pub qubesd_restarts: u64,
    /// Declared VMs that setup could not reconcile.
    pub unsupported_domains_count: u64,
}

impl Counts {
    /// Select a supported diagnostic counter, refusing unknown names.
    pub(crate) fn counter(&mut self, name: &str) -> Result<&mut u64> {
        Ok(match name {
            "templates_changed" => &mut self.templates_changed,
            "kernels_changed" => &mut self.kernels_changed,
            "domains_changed" => &mut self.domains_changed,
            "prefs_changed" => &mut self.prefs_changed,
            "features_changed" => &mut self.features_changed,
            "services_changed" => &mut self.services_changed,
            "devices_changed" => &mut self.devices_changed,
            "qrexec_policy_changed" => &mut self.qrexec_policy_changed,
            "root_images_changed" => &mut self.root_images_changed,
            "store_volumes_changed" => &mut self.store_volumes_changed,
            "state_volumes_changed" => &mut self.state_volumes_changed,
            "store_views_changed" => &mut self.store_views_changed,
            "qubesd_restarts" => &mut self.qubesd_restarts,
            "unsupported_domains_count" => &mut self.unsupported_domains_count,
            _ => anyhow::bail!("unknown setup count"),
        })
    }

    /// Add informational counts with checked arithmetic. Security aggregation is separately verified.
    pub(super) fn add(&mut self, other: &Self) -> Result<()> {
        self.templates_changed = self
            .templates_changed
            .checked_add(other.templates_changed)
            .context("setup count overflow")?;
        self.kernels_changed = self
            .kernels_changed
            .checked_add(other.kernels_changed)
            .context("setup count overflow")?;
        self.domains_changed = self
            .domains_changed
            .checked_add(other.domains_changed)
            .context("setup count overflow")?;
        self.prefs_changed = self
            .prefs_changed
            .checked_add(other.prefs_changed)
            .context("setup count overflow")?;
        self.features_changed = self
            .features_changed
            .checked_add(other.features_changed)
            .context("setup count overflow")?;
        self.services_changed = self
            .services_changed
            .checked_add(other.services_changed)
            .context("setup count overflow")?;
        self.devices_changed = self
            .devices_changed
            .checked_add(other.devices_changed)
            .context("setup count overflow")?;
        self.qrexec_policy_changed = self
            .qrexec_policy_changed
            .checked_add(other.qrexec_policy_changed)
            .context("setup count overflow")?;
        self.root_images_changed = self
            .root_images_changed
            .checked_add(other.root_images_changed)
            .context("setup count overflow")?;
        self.store_volumes_changed = self
            .store_volumes_changed
            .checked_add(other.store_volumes_changed)
            .context("setup count overflow")?;
        self.state_volumes_changed = self
            .state_volumes_changed
            .checked_add(other.state_volumes_changed)
            .context("setup count overflow")?;
        self.store_views_changed = self
            .store_views_changed
            .checked_add(other.store_views_changed)
            .context("setup count overflow")?;
        self.qubesd_restarts = self
            .qubesd_restarts
            .checked_add(other.qubesd_restarts)
            .context("setup count overflow")?;
        self.unsupported_domains_count = self
            .unsupported_domains_count
            .checked_add(other.unsupported_domains_count)
            .context("setup count overflow")?;
        Ok(())
    }
}

/// Diagnostic files published by one setup invocation.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct SetupPaths {
    /// Log of changes requested against live VMs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_actions_log: Option<PathBuf>,
    /// Log of work deferred until VMs can restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_actions_log: Option<PathBuf>,
    /// Log explaining declared domains that setup could not prepare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_domains_log: Option<PathBuf>,
    /// Path selected for active Qubes RPC policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qrexec_policy_file: Option<PathBuf>,
    /// Path holding the rendered rules for this invocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qrexec_policy_rendered: Option<PathBuf>,
    /// Transcript of the helper commands that setup ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_log: Option<PathBuf>,
}

/// Native report shared by producers, aggregation and completion consumers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SetupReport {
    /// Closed envelope version.
    pub schema: super::Schema,
    /// Observable helper outcome.
    pub status: CheckStatus,
    /// Applied work versus a prediction.
    pub mode: Mode,
    /// Requested VM scope.
    pub scope: Scope,
    /// Requested stage of setup.
    pub phase: Phase,
    /// Exact invocation, propagated to every helper.
    pub run_id: TransactionId,
    /// Canonical fingerprint of the effective input, not its filename.
    pub topology_hash: LockHash,
    /// Required diagnostic and unsupported-work counters.
    #[serde(flatten)]
    pub counts: Counts,
    /// Actual requests, retained for diagnostic consumers.
    pub live_actions: Vec<SetupEvent>,
    /// Required restart/deferred-work evidence.
    pub restart_actions: Vec<SetupEvent>,
    /// Required unsupported-work evidence.
    pub unsupported_domains: Vec<GuestName>,
    /// Explicit remaining-work flag; missing never means false.
    pub restart_required: bool,
    /// Run for which helper aggregation has already completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_reconciled: Option<TransactionId>,
    /// Helper-owned task identity, absent for root preparation/finalization reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<super::tasks::Task>,
    /// Complete task outcomes, checked independently against the caller's configuration.
    #[serde(default)]
    pub task_results: Vec<super::tasks::Outcome>,
    /// Human-readable outcome, independent of success classification.
    pub reason: String,
    /// Topology file used by the helper, rechecked before finalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topology: Option<std::path::PathBuf>,
    /// Optional filesystem coordinates for this invocation's diagnostic evidence.
    #[serde(flatten)]
    pub paths: SetupPaths,
    /// Informational extensions retained for external diagnostic consumers.
    #[serde(flatten)]
    pub diagnostics: BTreeMap<String, Value>,
}

impl SetupReport {
    /// Project every completion blocker, even when a counter and its list disagree.
    pub(super) fn evidence(&self) -> Evidence {
        Evidence {
            run: self.run_id.as_str().into(),
            topology: self.topology_hash.to_string(),
            scope: self.scope.as_str().into(),
            passed: self.status == CheckStatus::Passed,
            applied: self.mode == Mode::Apply,
            final_phase: matches!(self.phase, Phase::All | Phase::FinishOnly),
            pending: self.restart_required
                || !self.restart_actions.is_empty()
                || self
                    .live_actions
                    .iter()
                    .any(|event| event.action.as_deref() == Some(Action::Defer.as_str())),
            unsupported: self
                .counts
                .unsupported_domains_count
                .max(self.unsupported_domains.len() as u64),
        }
    }
}
