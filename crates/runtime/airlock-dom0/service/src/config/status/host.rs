//! Resolve host selection and outstanding reboot work from a single set of observations.

use super::*;

impl PendingReboot {
    /// Resolve partial legacy fields, preferring the current plan over the last activation.
    fn resolve(current: &RebootEvidence, last: &RebootEvidence, active: Option<&Path>) -> Self {
        let requested = current
            .reboot_actions
            .as_deref()
            .or(last.reboot_actions.as_deref())
            .unwrap_or(&[]);
        let actions: Vec<_> = requested
            .iter()
            .filter(|action| {
                let target = action.source.as_ref().and_then(Option::as_deref);
                let completed = active.is_some_and(|running| {
                    action.is_host_boot() && target.is_none_or(|path| running == Path::new(path))
                });
                !completed
            })
            .cloned()
            .collect();
        let required_flag = current
            .reboot_required
            .or(last.reboot_required)
            .unwrap_or(false);
        // A bare current requirement cannot be discharged by an older action
        // whose host happens to match the running generation.
        let unexplained = required_flag
            && (requested.is_empty()
                || (current.reboot_required == Some(true) && current.reboot_actions.is_none()));
        let prior_reasons = current
            .reboot_reasons
            .as_deref()
            .or(last.reboot_reasons.as_deref())
            .unwrap_or(&[]);
        let reasons = if !actions.is_empty() {
            actions
                .iter()
                .filter_map(|action| action.reason.clone())
                .collect()
        } else if unexplained {
            prior_reasons.to_vec()
        } else {
            Vec::new()
        };
        Self {
            required: !actions.is_empty() || unexplained,
            actions,
            reasons,
        }
    }
}

/// Collected independently of setup logs and VM diagnostics.
pub(super) struct HostObservation {
    // Installed system declaration, for diagnostics.
    current_system: Option<SystemEvidence>,
    // A missing plan permits reading reboot intent from the activation receipt.
    plan: Option<PlanEvidence>,
    // Last host activation, including failures.
    last_apply: Option<ApplyReceipt>,
    // Airlock deployment profile.
    profile: LinkObservation,
    // Selected NixOS boot generation.
    host: LinkObservation,
    // Generation currently running in dom0.
    running: LinkObservation,
}

impl HostObservation {
    pub(super) fn collect(state: &Path, issues: &mut collect::Issues) -> Result<Self> {
        let plan: Option<PlanEvidence> = collect::record(&state.join("current-plan.json"))
            .context("invalid current host plan")?;
        let last_apply: Option<ApplyReceipt> = collect::record(&state.join("last-apply.json"))
            .context("invalid last host activation receipt")?;
        let profile = LinkObservation::observe(path(
            "AIRLOCK_CONFIG_STATUS_SYSTEM_PROFILE",
            "/nix/var/nix/profiles/airlock-system",
        ));
        let host = LinkObservation::observe(path(
            "AIRLOCK_CONFIG_STATUS_HOST_SYSTEM_PROFILE",
            "/nix/var/nix/profiles/system",
        ));
        let running = LinkObservation::observe(path(
            "AIRLOCK_CONFIG_STATUS_RUN_CURRENT_SYSTEM",
            "/run/current-system",
        ));

        Ok(Self {
            current_system: issues.read(&state.join("current-system.json")),
            plan,
            last_apply,
            profile,
            host,
            running,
        })
    }

    pub(super) fn resolve(self, state: &Path) -> SystemStatus {
        let Self {
            current_system,
            plan,
            last_apply,
            profile,
            host,
            running,
        } = self;
        let active = !host.resolved_target.as_os_str().is_empty()
            && host.resolved_target == running.resolved_target;
        let current_reboot = plan.as_ref().map(PlanEvidence::reboot).unwrap_or_default();
        let empty_reboot = RebootEvidence::default();
        let last_reboot = last_apply
            .as_ref()
            .map_or(&empty_reboot, |record| &record.reboot);
        let pending = PendingReboot::resolve(
            &current_reboot,
            last_reboot,
            active.then_some(running.resolved_target.as_path()),
        );
        let last_source = last_apply
            .as_ref()
            .and_then(|record| record.activation.host_system_source.as_deref());
        let staged = if pending.required {
            last_source.unwrap_or(&host.resolved_target)
        } else {
            Path::new("")
        };
        let activation = last_apply.as_ref().map(|record| &record.activation);
        let generation = HostGeneration {
            active,
            current_source: running.resolved_target.clone(),
            staged_source: staged.to_owned(),
            profile: host.clone(),
            running: running.clone(),
            pending_reboot: pending,
            last_apply: LastHostApply {
                status: last_apply.as_ref().map(|record| record.status),
                host_system_status: activation.and_then(|value| value.host_system_status),
                source: last_source.unwrap_or(Path::new("")).to_owned(),
                source_physical: activation
                    .and_then(|value| value.host_system_source_physical.clone())
                    .unwrap_or_default(),
                switch_action: activation
                    .and_then(|value| value.host_system_switch_action)
                    .map_or("", SwitchAction::as_str),
                reboot_required: last_reboot.reboot_required.unwrap_or(false),
            },
        };
        SystemStatus {
            current_system,
            state_dir: state.to_owned(),
            current_plan: plan,
            pending_reboot: generation.pending_reboot.clone(),
            host_generation: generation,
            last_apply,
            profile: profile.path,
            profile_target: profile.target,
            profile_resolved_target: profile.resolved_target,
            host_system_profile: host.path,
            host_system_profile_target: host.target,
            host_system_profile_resolved_target: host.resolved_target,
            run_current_system: running.path,
            run_current_system_target: running.target,
            run_current_system_resolved_target: running.resolved_target,
        }
    }
}
