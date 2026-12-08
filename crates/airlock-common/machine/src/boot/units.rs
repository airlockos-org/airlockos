//! Validate the installed systemd transaction for the selected host or guest policy.
//! Systemd resolves aliases, drop-ins, implicit dependencies and template instances.
//! The verified graph kernel checks the resulting job order and all required policy edges.

mod systemd;

pub use airlock_machine_planning::boot_units::policy::Policy;
use airlock_machine_planning::boot_units::policy::{LOGIN, Requirements};
use airlock_machine_planning::{boot_units, graph::Edge};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, path::Path};

/// Inspect the default boot and, when enabled, the separate input-to-login transaction.
pub fn check(policy: &Policy, analyzer: &Path, directory: &Path) -> Result<()> {
    let boot = systemd::transaction(analyzer, directory, "default.target")?;
    validate(&boot, &policy.startup())?;
    if let Some(name) = policy.forwarding_unit() {
        let unit = boot
            .get(name)
            .or_else(|| {
                boot.values()
                    .find(|unit| unit.aliases.iter().any(|alias| alias == name))
            })
            .with_context(|| format!("missing boot job {name}"))?;
        unit.check_forwarding_marker()
            .with_context(|| format!("{name} forwarding condition"))?;
    }
    if let Some(required) = policy.login_handoff() {
        ensure!(
            !boot.contains_key(LOGIN)
                && !boot
                    .values()
                    .any(|unit| unit.aliases.iter().any(|name| name == LOGIN)),
            "graphical login starts before the input-initialized handoff"
        );
        let login = systemd::transaction(analyzer, directory, "airlock-input-initialized.target")?;
        validate(&login, &required)?;
    }
    Ok(())
}

/// Only jobs selected together can impose ordering on each other.
fn validate(jobs: &BTreeMap<String, systemd::Unit>, policy: &Requirements) -> Result<()> {
    let mut indices = BTreeMap::new();
    for (i, (name, unit)) in jobs.iter().enumerate() {
        for identity in std::iter::once(name).chain(&unit.aliases) {
            if let Some(previous) = indices.insert(identity.as_str(), i) {
                ensure!(previous == i, "ambiguous systemd unit alias {identity}");
            }
        }
    }
    let index = |name: &str| {
        indices
            .get(name)
            .copied()
            .with_context(|| format!("missing boot job {name}"))
    };
    let mut after = Vec::new();
    let mut hard = Vec::new();
    for (dependent, (name, unit)) in jobs.iter().enumerate() {
        for provider in &unit.after {
            if let Some(&dependency) = indices.get(provider.as_str()) {
                after.push(Edge {
                    dependent,
                    dependency,
                });
            }
        }
        for provider in &unit.hard {
            let dependency =
                index(provider).with_context(|| format!("{name} requires {provider}"))?;
            hard.push(Edge {
                dependent,
                dependency,
            });
        }
    }
    for name in policy.units() {
        index(name)?;
    }
    let gates = policy
        .gates()
        .iter()
        .map(|(unit, prerequisite)| {
            Ok(Edge {
                dependent: index(unit)?,
                dependency: index(prerequisite)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    match boot_units::check(jobs.len(), after, &hard, &gates) {
        Ok(_) => Ok(()),
        Err(boot_units::Denial::Gate(i)) => {
            let (unit, prerequisite) = policy.gates()[i];
            bail!("{unit} must require and start after {prerequisite}")
        }
        Err(denial) => bail!("invalid systemd startup order: {denial:?}"),
    }
}
