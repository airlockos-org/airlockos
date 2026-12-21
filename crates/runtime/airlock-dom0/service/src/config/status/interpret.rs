//! Resolve the display sources and milestones without reading more files or running helpers.

use super::*;

/// Return stable unique nonempty reason or guest strings from restart observations.
fn unique<'a>(
    actions: &'a [report::SetupEvent],
    field: impl Fn(&'a report::SetupEvent) -> Option<&'a str>,
) -> Vec<String> {
    actions
        .iter()
        .filter_map(field)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

impl Inventory {
    fn status(self, declared: &BTreeMap<String, IgnoredAny>) -> QvmStatus {
        let (status, domains) = match self {
            Self::Observed(rows) => ("ok", rows),
            Self::Failed => ("failed", Vec::new()),
            Self::Missing => ("missing", Vec::new()),
        };
        let managed_domains = domains
            .iter()
            .filter(|domain| declared.contains_key(&domain.name))
            .cloned()
            .collect();
        QvmStatus {
            available: status == "ok",
            status,
            domains,
            managed_domains,
        }
    }
}

impl Snapshot {
    pub(super) fn interpret(self) -> Result<StatusDocument> {
        self.deployment.validate()?;
        let system = self.host.resolve(&self.state);
        let boot_present = self.boot.value.is_some();
        let current_present = self.current.value.is_some();
        let (topology_path, topology_source, topology) = if let Some(requested) = self.requested {
            (requested.path, "override", requested.value)
        } else if current_present {
            (self.current.path.clone(), "current", self.current.value)
        } else {
            (self.boot.path.clone(), "boot", self.boot.value)
        };
        let (setup_source, setup) = if self.setup_log.value.is_some() && !self.setup_generation {
            ("log", &self.setup_log.value)
        } else {
            ("current", &self.current_setup.value)
        };
        let restarts = setup
            .as_ref()
            .map(SetupEvidence::restarts)
            .unwrap_or_default();
        let actions = restarts.restart_actions.unwrap_or_default();
        let pending_restarts = PendingRestarts {
            required: restarts.restart_required.unwrap_or(false) || !actions.is_empty(),
            domains: unique(&actions, |event| event.domain.as_deref()),
            reasons: unique(&actions, |event| event.reason.as_deref()),
            actions,
        };
        let topology_present = topology.is_some();
        let topology = topology.unwrap_or_default();
        let declared = topology.domains.unwrap_or_default();
        let qvm = self.inventory.status(&declared);
        let expected_rules = topology
            .qrexec_policy
            .and_then(|policy| policy.rules)
            .map_or(0, |rules| rules.len());
        let rule_count = self
            .policy
            .value
            .as_deref()
            .unwrap_or("")
            .lines()
            .filter(|line| {
                let line = line.trim();
                !line.is_empty() && !line.starts_with('#')
            })
            .count();
        let status = if self
            .apply
            .value
            .as_ref()
            .is_some_and(AttemptEvidence::passed)
        {
            "applied"
        } else if setup.as_ref().is_some_and(SetupEvidence::passed) {
            "setup"
        } else if topology_present {
            "declared"
        } else {
            "unknown"
        };
        Ok(StatusDocument {
            schema: "airlock.config-status.v1",
            status,
            invalid_sources: self.invalid_sources,
            host_generation: system.host_generation.clone(),
            paths: StatusPaths {
                topology: topology_path,
                boot_topology: self.boot.path,
                current_topology: self.current.path,
                setup: self.setup_log.path,
                current_setup: self.current_setup.path,
                apply: self.apply.path,
                system_state_dir: self.state,
                qrexec_policy_file: self.policy.path.clone(),
            },
            topology: TopologyStatus {
                source: topology_source,
                present: topology_present,
                boot_present,
                current_present,
                domain_names: declared.into_keys().collect(),
                template_names: topology.templates.unwrap_or_default().into_keys().collect(),
                kernel_names: topology.kernels.unwrap_or_default().into_keys().collect(),
                qrexec_policy_rule_count: expected_rules,
            },
            qvm,
            qrexec_policy: PolicyStatus {
                file: self.policy.path,
                exists: self.policy.value.is_some(),
                rule_count,
            },
            pending_reboot: system.pending_reboot.clone(),
            pending_vm_restarts: pending_restarts,
            deployment: self.deployment,
            setup: setup.clone(),
            setup_source,
            setup_log: self.setup_log.value,
            current_setup: self.current_setup.value,
            apply: self.apply.value,
            system,
        })
    }
}
