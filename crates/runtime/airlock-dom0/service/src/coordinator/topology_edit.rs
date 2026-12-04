//! Apply constrained edits to the lossless topology used for release fingerprints.

use crate::model::{Domain, GenerationInfo, Topology};
use airlock_firewall_parameters::Document;
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::BTreeSet;

fn domain<'a>(raw: &'a mut Value, name: &GuestName) -> Result<&'a mut Value> {
    raw.get_mut("domains")
        .and_then(|domains| domains.get_mut(name.as_str()))
        .filter(|domain| domain.is_object())
        .context("validated guest is missing from the topology document")
}

/// Update only the selected Linux guest's immutable source coordinates.
pub(super) fn guest_sources(
    raw: &Value,
    name: &GuestName,
    before: &Domain,
    info: &GenerationInfo,
) -> Result<Value> {
    let mut raw = raw.clone();
    let domain = domain(&mut raw, name)?;
    domain["backend"]["system"]["source"] = serde_json::to_value(&info.system)?;
    domain["backend"]["root"]["source"] = serde_json::to_value(&info.root_source)?;
    domain["backend"]["store"]["source"] = serde_json::to_value(&info.closure_source)?;
    if let Some(opts) = before.prefs.kernel_options()? {
        let mut tokens: Vec<_> = opts.split_whitespace().map(str::to_owned).collect();
        let matches: Vec<_> = tokens
            .iter()
            .filter_map(|s| s.strip_prefix("airlock.system="))
            .collect();
        ensure!(
            matches.is_empty() || matches == [before.backend.system.source.as_str()],
            "baseline guest boot system differs from topology"
        );
        for token in &mut tokens {
            if token.starts_with("airlock.system=") {
                *token = format!("airlock.system={system}", system = info.system);
            }
        }
        domain["prefs"]["kernelopts"] = Value::from(tokens.join(" "));
    }
    Ok(raw)
}

/// Replace the reviewed native firewall's settings and preserve the other features.
pub(super) fn firewall_settings(
    raw: &Value,
    name: &GuestName,
    settings: Document,
) -> Result<Value> {
    let encoded = airlock_firewall_parameters::encode(settings)
        .map_err(|error| anyhow::anyhow!("invalid firewall settings: {error:?}"))?;
    let mut raw = raw.clone();
    domain(&mut raw, name)?["features"][airlock_firewall_parameters::FEATURE] =
        Value::from(encoded);
    Ok(raw)
}

/// Declared resources that belong to a single setup invocation.
struct BootScope {
    /// Guests requested by the foreground or background boot selection.
    domains: BTreeSet<GuestName>,
    /// Preferences pointing to declared providers outside this invocation.
    excluded_providers: BTreeSet<&'static str>,
    /// Kernel bundles referenced by a guest or the host default.
    kernels: BTreeSet<String>,
    /// Templates referenced by the selected guests.
    templates: BTreeSet<String>,
}

impl BootScope {
    fn select(topology: &Topology, names: &[GuestName]) -> Result<Self> {
        let domains: BTreeSet<_> = names.iter().cloned().collect();
        let excluded_providers = topology
            .prefs
            .references
            .declarations()
            .into_iter()
            .filter_map(|(field, reference)| {
                let target = reference.string_claim().ok().flatten()?;
                topology
                    .domains
                    .keys()
                    .any(|name| name.as_str() == target && !domains.contains(name))
                    .then_some(field)
            })
            .collect();
        let mut kernels = BTreeSet::new();
        let mut templates = BTreeSet::new();
        for name in &domains {
            let guest = topology
                .domains
                .get(name)
                .context("boot scope names an undeclared guest")?;
            if let Ok(linux) = guest.backend.nixos() {
                kernels.insert(linux.kernel.name.clone());
            }
            if let Some(kernel) = guest.prefs.kernel_name() {
                kernels.insert(kernel.into());
            }
            if let Some(template) = guest.template.as_deref() {
                templates.insert(template.to_owned());
            }
        }
        if let Some(kernel) = topology.prefs.default_kernel_name() {
            kernels.insert(kernel.into());
        }
        Ok(Self {
            domains,
            excluded_providers,
            kernels,
            templates,
        })
    }

    fn apply(self, raw: &Value) -> Result<Value> {
        let mut raw = raw.clone();
        raw["domains"]
            .as_object_mut()
            .context("invalid topology domains")?
            .retain(|name, _| self.domains.iter().any(|guest| guest.as_str() == name));
        if let Some(prefs) = raw.get_mut("prefs").and_then(Value::as_object_mut) {
            for field in self.excluded_providers {
                prefs.remove(field);
            }
        }
        if let Some(catalog) = raw.get_mut("kernels").and_then(Value::as_object_mut) {
            catalog.retain(|name, _| self.kernels.contains(name));
        }
        if let Some(catalog) = raw.get_mut("templates").and_then(Value::as_object_mut) {
            catalog.retain(|name, _| self.templates.contains(name));
        }
        Ok(raw)
    }
}

/// Project only the selected scope while preserving settings the coordinator does not interpret.
pub(super) fn scoped_boot(raw: &Value, topology: &Topology, names: &[GuestName]) -> Result<Value> {
    BootScope::select(topology, names)?.apply(raw)
}
