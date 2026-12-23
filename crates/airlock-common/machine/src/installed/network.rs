//! Compare each authored route to dom0's installed NetVM settings and guest artifacts.

use super::{System, read};
use crate::model::{GuestPreferences, VmReference};
use airlock_machine_planning::network_routes::{self, Failure, Node};
use airlock_machine_planning::network_services::Role;
use airlock_nix_core::{hermit_artifact::Descriptor, identity::GuestName, store_path::StorePath};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{collections::BTreeMap, fs, path::Path};

/// Compare each installed NetVM edge and provider with the authored contract.
pub fn routes(topology: &Path, contract: &Path) -> Result<()> {
    check(&read(topology)?, &read(contract)?)
}

/// Inspect a guest independently of the full machine topology.
pub fn services(etc: &Path, contract: &Path) -> Result<()> {
    linux_services(etc, &read(contract)?)
}

#[derive(Deserialize)]
struct Required {
    // Capability selected by the author, independent of the installed guest's claims.
    role: Role,
    // Explicit upstream or a deliberately disconnected interface.
    netvm: Option<GuestName>,
    // Logical store object passed with its Nix derivation dependency intact.
    system: Option<StorePath>,
}

#[derive(Default, Deserialize)]
struct Defaults {
    // Host provider inherited by guests without an explicit override.
    #[serde(default)]
    default_netvm: VmReference,
}

#[derive(Deserialize)]
struct Topology {
    // Complete installed inventory, including extra clients of a native provider.
    domains: BTreeMap<GuestName, Domain>,
    // Qubes host property defaults.
    #[serde(default)]
    prefs: Defaults,
}

#[derive(Default, Deserialize)]
struct Preferences {
    // Dom0 applies guest preferences before the explicit top-level netvm.
    #[serde(default)]
    netvm: VmReference,
    // Shared decoder for provider capability and native boot limits.
    #[serde(flatten)]
    guest: GuestPreferences,
}

#[derive(Deserialize)]
struct Domain {
    // An omitted field inherits while explicit null disconnects the VM.
    #[serde(default)]
    netvm: VmReference,
    // Installed Qubes properties.
    #[serde(default)]
    prefs: Preferences,
    // Qubes service flags delivered to the guest at boot.
    #[serde(default)]
    services: BTreeMap<String, bool>,
    // Only required providers need a concrete system.
    backend: Option<Backend>,
    // Qubes VM class determines whether the Hermit loader runs.
    #[serde(rename = "class")]
    class_name: Option<String>,
}

#[derive(Deserialize)]
struct Backend {
    // Installed boot implementation.
    #[serde(rename = "type")]
    kind: String,
    // Selected immutable system, optional for external guests.
    system: Option<System>,
    // Native boot metadata passed to the loader.
    artifact: Option<Descriptor>,
}

impl Domain {
    fn upstream<'a>(&'a self, defaults: &'a Defaults) -> Option<&'a str> {
        [&self.netvm, &self.prefs.netvm, &defaults.default_netvm]
            .into_iter()
            .find(|reference| !reference.is_inherited())
            .and_then(VmReference::as_deref)
            .filter(|name| !matches!(*name, "" | "none" | "None" | "null"))
    }

    fn service(&self, name: &str) -> Result<()> {
        ensure!(
            self.services.get(name) == Some(&true),
            "{name} service flag is disabled or absent"
        );
        Ok(())
    }
}

/// Inspect the same final /etc layout in standalone guest and full-machine builds.
fn linux_services(etc: &Path, required: &Required) -> Result<()> {
    ensure!(
        required.role != Role::HermitFirewall,
        "expected a Linux network role"
    );
    let units = etc.join("systemd/system");
    for service in required.role.services(required.netvm.is_some()) {
        let (name, target) = service.installation();
        let unit = format!("{name}.service");
        let meta = units
            .join(&unit)
            .metadata()
            .with_context(|| format!("missing {unit}"))?;
        ensure!(meta.is_file() && meta.len() > 0, "{unit} is masked");
        if let Some(target) = target {
            let enabled = ["wants", "requires"].iter().any(|kind| {
                units
                    .join(format!("{target}.target.{kind}"))
                    .join(&unit)
                    .is_file()
            });
            ensure!(enabled, "{unit} is disabled for {target}.target");
        }
    }
    Ok(())
}

fn guest_system(required: &Required, domain: &Domain, clients: usize) -> Result<()> {
    if required.role != Role::Guest {
        ensure!(
            domain.prefs.guest.provides_network(),
            "provides_network is disabled"
        );
    }
    let system = required
        .system
        .as_ref()
        .context("guest system is missing")?;
    let backend = domain
        .backend
        .as_ref()
        .context("guest backend is missing")?;
    ensure!(
        backend.system.as_ref().and_then(|s| s.source.as_ref()) == Some(system),
        "installed guest system differs from the selected system"
    );
    let root = Path::new(system.as_str());
    if required.role == Role::HermitFirewall {
        ensure!(
            backend.kind == "hermit" && domain.class_name.as_deref() == Some("HermitVM"),
            "expected a HermitVM firewall"
        );
        let artifact = backend
            .artifact
            .as_ref()
            .context("missing native firewall descriptor")?;
        let compiled: Descriptor = read(&root.join("artifact.json"))?;
        ensure!(
            artifact == &compiled
                && Path::new(artifact.executable.as_str()) == root.join("kernel.elf"),
            "installed native descriptor differs from the selected executable"
        );
        ensure!(
            artifact.application.networking()
                && artifact.application.valid_links(
                    matches!(domain.netvm, VmReference::Named(_)),
                    true,
                    clients
                ),
            "native firewall requires an explicit upstream and supports at most four clients (found {clients})"
        );
        let memory = domain.prefs.guest.hermit_boot()?.memory_mib();
        ensure!(
            artifact.application.valid_memory(memory),
            "unsupported native firewall memory"
        );
        artifact.verify(
            &fs::read(root.join("kernel.elf"))?,
            memory * 1024 * 1024,
            false,
        )?;
    } else {
        ensure!(
            backend.kind == "nix-closure" && domain.class_name.as_deref() == Some("StandaloneVM"),
            "expected a Linux StandaloneVM"
        );
        let boot_systems: Vec<_> = domain
            .prefs
            .guest
            .kernel_options()?
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|arg| arg.strip_prefix("airlock.system="))
            .collect();
        ensure!(
            boot_systems == [system.as_str()],
            "guest kernel does not select the installed system"
        );
        if required.role != Role::Guest {
            for flag in [network_routes::FORWARDING_FLAG, "qubes-firewall"] {
                domain.service(flag)?;
            }
        }
        if required.role == Role::Driver {
            domain.service("network-manager")?;
        }
        linux_services(&root.join("etc"), required)?;
    }
    Ok(())
}

fn check(topology: &Topology, required: &BTreeMap<GuestName, Required>) -> Result<()> {
    let names: Vec<_> = topology.domains.keys().map(GuestName::as_str).collect();
    let index = |name: &str| names.binary_search(&name).ok();
    for name in required.keys() {
        ensure!(
            index(name.as_str()).is_some(),
            "declared VM {name} is missing from the installed topology"
        );
    }
    let upstreams: Vec<_> = topology
        .domains
        .values()
        .map(|d| d.upstream(&topology.prefs))
        .collect();
    let mut clients = BTreeMap::new();
    for provider in upstreams.iter().flatten() {
        *clients.entry(*provider).or_insert(0usize) += 1;
    }
    let mut nodes = Vec::with_capacity(names.len());
    let mut failures = BTreeMap::new();
    for ((name, domain), &actual) in topology.domains.iter().zip(&upstreams) {
        let declaration = required.get(name);
        let role = declaration.map_or(Role::Guest, |r| r.role);
        let intended = declaration.map_or(actual, |r| r.netvm.as_ref().map(GuestName::as_str));
        let resolve = |provider: &str| {
            index(provider)
                .with_context(|| format!("{name} requires missing network provider {provider}"))
        };
        let mut forwarding = false;
        if let Some(r) = declaration.filter(|r| r.role != Role::Guest || r.netvm.is_some()) {
            let clients = clients.get(name.as_str()).copied().unwrap_or_default();
            match guest_system(r, domain, clients) {
                Ok(()) => forwarding = role != Role::Guest,
                Err(error) => {
                    failures.insert(name.as_str(), error);
                }
            }
        }
        nodes.push(Node {
            installed: actual.map(resolve).transpose()?,
            intended: intended.map(resolve).transpose()?,
            driver: role == Role::Driver,
            forwarding,
        });
    }

    // Start at consumers first so a broken provider names the downstream dependency.
    let (consumers, providers): (Vec<_>, Vec<_>) = topology
        .domains
        .keys()
        .enumerate()
        .partition(|(_, name)| required.get(*name).is_none_or(|r| r.role == Role::Guest));
    for (i, _) in consumers.into_iter().chain(providers) {
        check_route(i, &nodes, &names, &failures)?;
    }
    Ok(())
}

/// Preserve the failing provider's evidence in downstream diagnostics.
fn check_route(
    i: usize,
    nodes: &[Node],
    names: &[&str],
    failures: &BTreeMap<&str, anyhow::Error>,
) -> Result<()> {
    let node = &nodes[i];
    let name = names[i];
    if node.intended.is_none() && !node.driver {
        ensure!(
            node.installed.is_none(),
            "{name} should be disconnected, installed netvm is {actual}",
            actual = node.installed.map_or("none", |n| names[n])
        );
        return Ok(());
    }
    if let Err(error) = network_routes::check(nodes, i) {
        match error {
            Failure::Forwarding(client, p) => {
                let cause = failures.get(names[p]).map_or_else(
                    || "VM is not a declared network provider".into(),
                    |e| format!("{e:#}"),
                );
                bail!(
                    "{consumer} requires network provider {provider}: {cause}",
                    consumer = names[client],
                    provider = names[p]
                );
            }
            Failure::Terminal(p) => bail!(
                "{name} has an unusable network uplink {provider}: {cause}",
                provider = names[p],
                cause = failures
                    .get(names[p])
                    .map_or_else(|| "expected a network driver".into(), |e| format!("{e:#}"))
            ),
            Failure::Edge(p) => bail!(
                "{guest} requires netvm {intended}, installed netvm is {actual}",
                guest = names[p],
                intended = nodes[p].intended.map_or("none", |n| names[n]),
                actual = nodes[p].installed.map_or("none", |n| names[n])
            ),
            Failure::Cycle => bail!("{name} has a cycle in its network provider chain"),
            Failure::Missing => bail!("{name} has a missing network provider"),
        }
    }
    // Check this VM’s own configuration even when it has no downstream clients.
    if let Some(error) = failures.get(name) {
        bail!("{name}: {error:#}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
