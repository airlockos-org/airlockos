//! Compare each authored route to dom0's installed NetVM settings and guest artifacts.

use airlock_machine_core::model::{GuestPreferences, VmReference};
use airlock_machine_planning::network_routes::{self, Failure, Node};
use airlock_nix_core::{hermit_artifact::Descriptor, identity::GuestName, store_path::StorePath};
use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use serde::{Deserialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
struct Request {
    /// The topology installed for dom0's setup service.
    topology: PathBuf,
    /// Authored routes and the provider systems retained by the machine build.
    contract: PathBuf,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Role {
    Guest,
    Driver,
    LinuxFirewall,
    HermitFirewall,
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

#[derive(Deserialize)]
struct System {
    // Guest system source after resolving the release.
    source: Option<StorePath>,
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_slice(&fs::read(path).with_context(|| format!("reading {}", path.display()))?)
        .with_context(|| format!("decoding {}", path.display()))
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

/// Check the actual unit and its activation link. A mask resolves to /dev/null or an empty file.
fn installed_unit(system: &Path, unit: &str) -> Result<()> {
    let units = system.join("etc/systemd/system");
    let unit = format!("{unit}.service");
    let installed = units.join(&unit);
    let meta = installed
        .metadata()
        .with_context(|| format!("missing {unit}"))?;
    ensure!(meta.is_file() && meta.len() > 0, "{unit} is masked");
    Ok(())
}

fn boot_unit(system: &Path, target: &str, unit: &str) -> Result<()> {
    installed_unit(system, unit)?;
    let units = system.join("etc/systemd/system");
    let unit = format!("{unit}.service");
    let enabled = ["wants", "requires"].iter().any(|kind| {
        units
            .join(format!("{target}.target.{kind}"))
            .join(&unit)
            .is_file()
    });
    ensure!(enabled, "{unit} is disabled for {target}.target");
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
        let compiled: Descriptor = read_json(&root.join("artifact.json"))?;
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
        if required.netvm.is_some() {
            installed_unit(root, "qubes-network-uplink@")?;
            boot_unit(root, "multi-user", "qubes-network-uplink")?;
        }
        if required.role == Role::Guest {
            return Ok(());
        }
        for (target, unit) in [
            ("multi-user", "xendriverdomain"),
            ("multi-user", "qubes-network"),
            ("multi-user", "qubes-firewall"),
            ("network-pre", "qubes-iptables"),
            ("network-pre", "qubes-antispoof"),
            ("sysinit", "qubes-sysinit"),
        ] {
            boot_unit(root, target, unit)?;
        }
        if required.role == Role::Driver {
            domain.service("network-manager")?;
            boot_unit(root, "multi-user", "NetworkManager")?;
        }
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
    let mut nodes = Vec::new();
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
            let clients = upstreams
                .iter()
                .filter(|p| **p == Some(name.as_str()))
                .count();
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
        let node = &nodes[i];
        if node.intended.is_none() && !node.driver {
            ensure!(
                node.installed.is_none(),
                "{} should be disconnected, installed netvm is {}",
                names[i],
                upstreams[i].unwrap_or("none")
            );
            continue;
        }
        if let Err(error) = network_routes::check(&nodes, i) {
            match error {
                Failure::Forwarding(client, p) => {
                    let cause = failures.get(names[p]).map_or_else(
                        || "VM is not a declared network provider".into(),
                        |e| format!("{e:#}"),
                    );
                    bail!(
                        "{} requires network provider {}: {cause}",
                        names[client],
                        names[p]
                    );
                }
                Failure::Terminal(p) => bail!(
                    "{} has an unusable network uplink {}: {}",
                    names[i],
                    names[p],
                    failures
                        .get(names[p])
                        .map_or_else(|| "expected a network driver".into(), |e| format!("{e:#}"))
                ),
                Failure::Edge(p) => bail!(
                    "{} requires netvm {}, installed netvm is {}",
                    names[p],
                    nodes[p].intended.map_or("none", |n| names[n]),
                    upstreams[p].unwrap_or("none")
                ),
                Failure::Cycle => bail!("{} has a cycle in its network provider chain", names[i]),
                Failure::Missing => bail!("{} has a missing network provider", names[i]),
            }
        }
        // Check this VM’s own configuration even when it has no downstream clients.
        if let Some(error) = failures.get(names[i]) {
            bail!("{}: {error:#}", names[i]);
        }
    }
    Ok(())
}

pub(super) fn main_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = Request::parse_from(args);
    let result = (|| {
        check(
            &read_json(&request.topology)?,
            &read_json(&request.contract)?,
        )
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("network route check failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A client still points through its firewall after forwarding is turned off.
    #[test]
    fn disabled_forwarding_names_the_broken_hop() -> Result<()> {
        let system = "/nix/store/00000000000000000000000000000000-guest";
        let topology = serde_json::from_value(json!({
            "prefs":{"default_netvm":"sys-firewall-old"},
            "domains":{
                "sys-ctrl":{},
                "sys-firewall-old":{"netvm":"sys-net","class":"StandaloneVM","prefs":{"provides_network":true, "kernelopts":format!("airlock.system={system}")},
                    "services":{"qubes-network":false,"qubes-firewall":true},
                    "backend":{"type":"nix-closure","system":{"source":system}}},
                "sys-net":{"netvm":null}
            }
        }))?;
        let required = serde_json::from_value(json!({
            "sys-ctrl":{"netvm":"sys-firewall-old","role":"guest"},
            "sys-firewall-old":{"netvm":"sys-net","role":"linux-firewall","system":system},
            "sys-net":{"role":"driver"}
        }))?;
        let failure = check(&topology, &required).unwrap_err().to_string();
        assert!(
            failure.contains("sys-ctrl requires network provider sys-firewall-old: qubes-network"),
            "{failure}"
        );
        let mut topology = topology;
        topology
            .domains
            .get_mut(&"sys-ctrl".parse()?)
            .unwrap()
            .netvm = VmReference::Disabled;
        assert!(
            check(&topology, &required)
                .unwrap_err()
                .to_string()
                .contains("sys-ctrl requires netvm sys-firewall-old, installed netvm is none")
        );
        Ok(())
    }

    /// A leftover target link cannot activate a masked unit.
    #[test]
    fn installed_mask_overrides_enablement() -> Result<()> {
        let system = tempfile::tempdir()?;
        let units = system.path().join("etc/systemd/system");
        let wants = units.join("multi-user.target.wants");
        fs::create_dir_all(&wants)?;
        let name = "qubes-network.service";
        fs::write(units.join(name), "[Service]\nExecStart=/bin/true\n")?;
        assert!(boot_unit(system.path(), "multi-user", "qubes-network").is_err());
        std::os::unix::fs::symlink(Path::new("..").join(name), wants.join(name))?;
        boot_unit(system.path(), "multi-user", "qubes-network")?;
        fs::remove_file(units.join(name))?;
        std::os::unix::fs::symlink("/dev/null", units.join(name))?;
        assert!(
            boot_unit(system.path(), "multi-user", "qubes-network")
                .unwrap_err()
                .to_string()
                .contains("masked")
        );
        Ok(())
    }
}
