//! Compare intended VM configurations and observed running state without activation.

use crate::model::*;
use crate::relationships::{Relationships, guests, strings};
use airlock_machine_planning::deployment::{Change, Configuration, SeedPlan};
use airlock_nix_core::{
    identity::GuestName,
    review::{FirewallParameterActivation, FirewallParameterChange, PciHandoff},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// VM identities appearing in a dependency or observed-running set.
type Names = BTreeSet<GuestName>;

/// Match serde_json number equality: positive and negative floating zero compare equal.
struct EqualityFormatter;

impl serde_json::ser::Formatter for EqualityFormatter {
    fn write_f64<W: std::io::Write + ?Sized>(
        &mut self,
        writer: &mut W,
        value: f64,
    ) -> std::io::Result<()> {
        let value = if value == 0.0 { 0.0 } else { value };
        serde_json::ser::CompactFormatter.write_f64(writer, value)
    }
}

/// Encode complete typed values for verified equality without hashing or flattening them again.
/// Ordered maps retain all fields; the formatter preserves JSON's signed-zero equality.
fn configuration_value(value: &impl Serialize) -> Result<String> {
    let mut bytes = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes,
        EqualityFormatter,
    ))?;
    Ok(String::from_utf8(bytes)?)
}

/// Resolve runtime dependencies using the same reference rules as machine authoring.
pub fn dependencies(t: &Topology, omit_display: bool) -> Result<BTreeMap<GuestName, Names>> {
    crate::relationships::Relationships::from(t).dependencies(omit_display)
}

/// Return dependency-first startup order, rejecting cycles among declared VMs.
pub fn ordered(t: &Topology) -> Result<Vec<GuestName>> {
    crate::relationships::Relationships::from(t).ordered()
}

fn pci_owner(t: &Topology) -> Result<Option<GuestName>> {
    let names: Vec<_> = t
        .domains
        .iter()
        .filter(|(n, d)| {
            ["usr-assistant", "sys-net"].contains(&n.as_str())
                && d.prefs.provides_network()
                && d.netvm.as_deref().is_none_or(str::is_empty)
                && (n.as_str() == "sys-net" || d.features.auto_network_pci())
                && !d
                    .devices
                    .as_ref()
                    .is_some_and(DeviceAssignments::has_pci_assignments)
        })
        .map(|(n, _)| n.clone())
        .collect();
    ensure!(names.len() <= 1, "multiple automatic network PCI owners");
    Ok(names.into_iter().next())
}

/// Compute changed guests, ordered lifecycle effects, private-data transfers and reboot impact.
pub fn plan(
    old: &Topology,
    new: &Topology,
    running: &Names,
    retire: &[GuestName],
    retain_removed: bool,
) -> Result<Plan> {
    old.validate()?;
    new.validate()?;

    check_retirements(old, new, retire, retain_removed)?;
    check_migrations(old, new)?;
    let planner = lifecycle(old, new, running)?;
    let mut result = effects(old, new, &planner)?;
    record_firewall_changes(old, new, running, &mut result)?;
    Ok(result)
}

/// Recognize a whole-machine change consisting exclusively of personal application
/// stores. Reconstruct the entire candidate so new fields are protected by default.
/// The coordinator must separately check admission, pins and available disk slots.
pub fn applications(old: &Topology, new: &Topology, running: &BTreeSet<GuestName>) -> Option<Plan> {
    let mut projected = old.clone();
    let mut stage = Vec::new();
    for (name, prior) in &mut projected.domains {
        let next = new.domains.get(name)?;
        if prior == next {
            continue;
        }
        if !matches!(name.as_str(), "usr-home" | "usr-work") || !running.contains(name) {
            return None;
        }
        let GuestBackend::Nixos(linux) = &mut prior.backend.guest else {
            return None;
        };
        let source = &next.backend.nixos().ok()?.store.source;
        if linux.store.source == *source {
            return None;
        }
        linux.store.source.clone_from(source);
        stage.push(name.clone());
    }
    if stage.is_empty() || projected != *new {
        return None;
    }
    Some(Plan {
        configure: new.domains.keys().cloned().collect(),
        stage,
        live_applications: true,
        ..Plan::default()
    })
}

/// Identify the first surviving use so retirement and recovery protect the same references.
enum Reference<'a> {
    /// Domain that still needs the retiring provider.
    Dependency(&'a GuestName),
    Default,
    Policy,
}

fn surviving_reference<'a>(
    topology: &Topology,
    edges: &'a BTreeMap<GuestName, Names>,
    matches: impl Fn(&str) -> bool,
) -> Option<Reference<'a>> {
    for (owner, deps) in edges {
        if deps.iter().any(|name| matches(name.as_str())) {
            return Some(Reference::Dependency(owner));
        }
    }
    if topology.prefs.string_claims().any(&matches) {
        return Some(Reference::Default);
    }
    topology
        .qrexec_policy
        .iter()
        .flat_map(|p| &p.rules)
        .any(|rule| matches(&rule.source) || matches(&rule.target))
        .then_some(Reference::Policy)
}

fn check_retirements(
    old: &Topology,
    new: &Topology,
    retire: &[GuestName],
    retain_removed: bool,
) -> Result<()> {
    let removed: Names = old
        .domains
        .keys()
        .filter(|n| !new.domains.contains_key(*n))
        .cloned()
        .collect();
    let authorized: Names = retire.iter().cloned().collect();
    ensure!(
        authorized.is_subset(&removed),
        "retirement does not match removed VMs"
    );
    ensure!(
        retain_removed || removed.is_subset(&authorized),
        "VM removal requires explicit retirement"
    );

    let refs = dependencies(new, false)?;

    let removed: BTreeSet<_> = removed.iter().map(GuestName::as_str).collect();
    match surviving_reference(new, &refs, |name| removed.contains(name)) {
        Some(Reference::Dependency(name)) => anyhow::bail!("{name}: still depends on a removed VM"),
        Some(Reference::Default) => anyhow::bail!("topology still references a removed VM"),
        Some(Reference::Policy) => anyhow::bail!("policy references a removed VM"),
        None => Ok(()),
    }
}

fn check_migrations(old: &Topology, new: &Topology) -> Result<()> {
    for (name, d) in &new.domains {
        if let Some(before) = old.domains.get(name) {
            ensure!(
                d.class_name == before.class_name
                    && d.template == before.template
                    && d.devices == before.devices
                    && d.backend.kind() == before.backend.kind()
                    && d.backend.state() == before.backend.state(),
                "{name}: domain class, devices or state changes require migration"
            );
            ensure!(
                d.prefs.retains(&before.prefs)
                    && d.features.retains(&before.features)
                    && before
                        .services
                        .keys()
                        .all(|key| d.services.contains_key(key)),
                "{name}: removing properties requires explicit reset values"
            );
        }
    }

    // An omitted kernel declaration never deletes the installed directory. Permit an
    // upgrade or rollback to leave an old selection behind only when the candidate
    // no longer uses it. A name shared by two releases must keep its source.
    for (name, previous) in &old.kernels {
        if let Some(next) = new.kernels.get(name) {
            ensure!(
                previous == next || previous.source()? == next.source()?,
                "kernel {name} changed source under an existing name"
            );
        } else {
            ensure!(
                new.prefs.default_kernel_name() != Some(name.as_str())
                    && new
                        .domains
                        .values()
                        .all(|vm| vm.prefs.kernel_name() != Some(name.as_str())
                            && !vm
                                .backend
                                .nixos()
                                .is_ok_and(|backend| backend.kernel.name == *name)),
                "removed kernel {name} is still selected"
            );
        }
    }

    ensure!(
        new.prefs.retains(&old.prefs)
            && old
                .templates
                .keys()
                .all(|key| new.templates.contains_key(key)),
        "removing topology defaults requires migration"
    );

    Ok(())
}

fn configuration(topology: &Topology) -> Result<Configuration> {
    let relationships = Relationships::from(topology);
    Ok(Configuration {
        names: topology.domains.keys().map(ToString::to_string).collect(),
        domains: relationships.declarations(&Names::new()),
        defaults: relationships.defaults(),
        globals: configuration_value(&(&topology.kernels, &topology.prefs))?,
    })
}

fn lifecycle(old: &Topology, new: &Topology, running: &Names) -> Result<SeedPlan> {
    // Serializing the complete values makes equality part of the verified decision,
    // rather than supplying unchecked changed/eligible flags. serde_json's default
    // ordered maps and the typed BTreeMaps provide stable field ordering.
    let universe: Names = old
        .domains
        .keys()
        .chain(new.domains.keys())
        .cloned()
        .collect();
    let rows = universe
        .iter()
        .map(|name| {
            Ok(Change {
                name: name.to_string(),
                before: old.domains.get(name).map(configuration_value).transpose()?,
                after: new.domains.get(name).map(configuration_value).transpose()?,
                autostart: new.domains.get(name).and_then(|d| d.prefs.autostart()),
                reconnect: old
                    .domains
                    .get(name)
                    .and_then(|d| d.features.reconnect())
                    .map(str::to_owned),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    SeedPlan::new(
        configuration(old)?,
        configuration(new)?,
        strings(&universe),
        &rows,
        strings(running),
    )
    .map_err(|error| anyhow::anyhow!("invalid deployment planning inputs: {error:?}"))
}

fn effects(old: &Topology, new: &Topology, planner: &SeedPlan) -> Result<Plan> {
    let changed: Names = guests(planner.changed().to_vec())?.into_iter().collect();
    let affected: Names = guests(planner.affected().to_vec())?.into_iter().collect();

    let mut result = Plan {
        configure: new.domains.keys().cloned().collect(),
        stage: changed
            .iter()
            .filter(|n| old.domains.get(*n).map(|d| &d.backend) != Some(&new.domains[*n].backend))
            .cloned()
            .collect(),
        stop: guests(planner.stop().context("VM dependency cycle")?)?,
        start: guests(planner.start().context("VM dependency cycle")?)?,
        changed: changed.into_iter().collect(),
        affected: affected.iter().cloned().collect(),
        retire: guests(planner.removed().to_vec())?,
        retained_undeclared: guests(planner.removed().to_vec())?,
        ..Plan::default()
    };

    let reconnect = guests(planner.reconnect())?;
    if !reconnect.is_empty() {
        result.gui_reconnect.insert("sys-gui".parse()?, reconnect);
    }

    if let (Some(a), Some(b)) = (pci_owner(old)?, pci_owner(new)?)
        && a != b
    {
        result.pci_handoff = Some(PciHandoff { from: a, to: b });
    }

    Ok(result)
}

fn declared_limits(domain: Option<&Domain>) -> Result<Option<airlock_firewall_parameters::Limits>> {
    match domain {
        Some(d)
            if d.features
                .contains_key(airlock_firewall_parameters::FEATURE) =>
        {
            d.firewall_limits()
        }
        _ => Ok(None),
    }
}

fn record_firewall_changes(
    old: &Topology,
    new: &Topology,
    running: &Names,
    result: &mut Plan,
) -> Result<()> {
    for (name, domain) in &new.domains {
        let after = declared_limits(Some(domain))?;
        let before = declared_limits(old.domains.get(name))?;
        if after != before {
            result.firewall_parameters.insert(
                name.clone(),
                FirewallParameterChange {
                    before,
                    after,
                    activation: FirewallParameterActivation::NextVmStart,
                    restart_required: running.contains(name),
                    executable_unchanged: old.domains.get(name).map(|domain| &domain.backend)
                        == Some(&domain.backend),
                    executable: domain
                        .backend
                        .hermit()
                        .map(|artifact| artifact.executable.clone()),
                },
            );
        }
    }

    Ok(())
}

/// Include domain declarations, dependency edges, defaults and RPC policy when protecting recovery data.
pub fn references_domain(topology: &Topology, name: &GuestName) -> Result<bool> {
    Ok(topology.domains.contains_key(name)
        || surviving_reference(topology, &dependencies(topology, false)?, |reference| {
            reference == name.as_str()
        })
        .is_some())
}
