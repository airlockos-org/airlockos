//! One provider-first order for execution and independent task enumeration.

use super::{
    report::Scope,
    wire::{BootDomain, TopologyDomains},
};
use airlock_nix_core::identity::GuestName;
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// Resolve only declared local NetVM relationships; external and disabled references add no edge.
fn dependency<'a>(
    domains: &'a BTreeMap<GuestName, BootDomain>,
    name: &GuestName,
) -> Option<&'a GuestName> {
    let provider = domains.get(name)?.provider()?;
    domains.get_key_value(&provider).map(|(name, _)| name)
}

/// Preserve setup's provider-first NetVM ordering and typed boot-scope selection.
pub(super) fn selected(
    topology: &TopologyDomains<BootDomain>,
    scope: Scope,
) -> Result<Vec<String>> {
    let domains = &topology.domains;
    ensure!(
        scope != Scope::Single,
        "single helper is not a complete setup scope"
    );
    let mut pending = domains.keys().cloned().collect::<Vec<_>>();
    let mut ordered = Vec::<GuestName>::new();
    let mut scheduled = BTreeSet::new();
    let network: GuestName = "sys-net".parse()?;
    if domains.contains_key(&network) && dependency(domains, &network).is_none() {
        pending.retain(|name| *name != network);
        scheduled.insert(network.clone());
        ordered.push(network);
    }
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        for name in pending {
            if dependency(domains, &name).is_none_or(|parent| scheduled.contains(parent)) {
                scheduled.insert(name.clone());
                ordered.push(name);
            } else {
                next.push(name);
            }
        }
        ensure!(
            next.len() < before,
            "declared domain NetVM dependency cycle: {next:?}"
        );
        pending = next;
    }
    if scope == Scope::All {
        return Ok(ordered.into_iter().map(|name| name.to_string()).collect());
    }
    let mut critical = domains
        .iter()
        .filter(|(_, definition)| definition.autostart())
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>();
    // Every local provider precedes its children, so one reverse walk closes the set.
    for name in ordered.iter().rev() {
        if critical.contains(name)
            && let Some(provider) = dependency(domains, name)
        {
            critical.insert(provider.clone());
        }
    }
    Ok(ordered
        .into_iter()
        .filter(|name| critical.contains(name) == (scope == Scope::BootCritical))
        .map(|name| name.to_string())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup_config::report::tasks;
    use serde::Deserialize;
    use serde_json::json;

    /// Boot-critical setup closes only local NetVM dependencies; deferred setup is its complement.
    #[test]
    fn setup_scopes_partition_provider_order() -> Result<()> {
        let topology = json!({"domains":{
            "app":{"prefs":{"autostart":true},"netvm":"sys-firewall"},
            "idle":{"prefs":{"autostart":false}},
            "sys-firewall":{"netvm":"sys-net"},
            "sys-net":{"netvm":null}
        }});
        let topology = TopologyDomains::deserialize(&topology)?;
        let critical = tasks::required(&topology, Scope::BootCritical)?;
        let deferred = tasks::required(&topology, Scope::Deferred)?;
        // Both phases need their own global preparation; each selected VM contributes three tasks.
        assert_eq!(critical.len(), 10);
        assert_eq!(deferred.len(), 4);
        assert!(matches!(critical[0], tasks::Task::Preparation));
        assert_eq!(
            selected(&topology, Scope::All)?,
            ["sys-net", "idle", "sys-firewall", "app"]
        );
        assert_eq!(
            selected(&topology, Scope::BootCritical)?,
            ["sys-net", "sys-firewall", "app"]
        );
        assert_eq!(selected(&topology, Scope::Deferred)?, ["idle"]);
        Ok(())
    }

    /// A local cycle is rejected even when none of its members is autostarted.
    #[test]
    fn setup_rejects_netvm_cycles() {
        assert!(
            TopologyDomains::deserialize(&json!({"domains":{"a":{"netvm":"b"},"b":{"netvm":"a"}}}))
                .map_err(Into::into)
                .and_then(|topology| selected(&topology, Scope::All))
                .is_err()
        );
    }
}
