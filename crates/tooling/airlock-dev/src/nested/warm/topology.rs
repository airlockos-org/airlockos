//! Evaluate typed topology roots and their explicitly selected guest builds.

use super::*;
use airlock_machine_core::model::TOPOLOGY_SCHEMA;

/// Collect immutable store object roots from structured configuration, never grep command text.
fn roots(value: &Value, output: &mut BTreeSet<StorePath>) -> Result<()> {
    match value {
        Value::String(value) if value.starts_with("/nix/store/") => {
            output.insert(value.parse::<StoreArtifact>()?.object());
        }
        Value::Array(values) => {
            for value in values {
                roots(value, output)?;
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                roots(value, output)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Check the topology's wire version before collecting its open closure inventory.
fn topology_roots(topology: &Value, output: &mut BTreeSet<StorePath>) -> Result<()> {
    #[derive(Deserialize)]
    struct Header<'a> {
        /// Wire version governing the store roots in the evaluated document.
        schema: &'a str,
    }

    let header = Header::deserialize(topology)?;
    ensure!(header.schema == TOPOLOGY_SCHEMA, "invalid topology schema");
    roots(topology, output)
}

#[derive(Serialize)]
struct DomainOutputs {
    /// Configured domain whose artifacts were built for the warm topology.
    domain: String,
    /// Built NixOS system.
    system: StorePath,
    /// Built root disk image output.
    root: StorePath,
    /// Built store closure output.
    store: StorePath,
}

#[derive(Serialize)]
pub(super) struct TopologySync {
    /// Whether evaluated topology and guest outputs were transferred.
    synced: bool,
    /// Guest path for the full evaluated topology.
    remote_path: String,
    /// Store roots discovered in the open topology plus built guest and kernel outputs.
    pub(super) sources: BTreeSet<StorePath>,
    /// Explicitly built guest outputs available in the warm VM.
    domains: Vec<DomainOutputs>,
}

impl TopologySync {
    pub(super) fn prepare(context: &Context, topology_enabled: bool) -> Result<Self> {
        let mut topology_sources = BTreeSet::new();
        let mut domains = Vec::new();
        if topology_enabled {
            let topology = evaluate(
                context,
                "nixosConfigurations.vm-gui-config-dev.config.airlock.qubes.topology",
                "vm-gui-current-qubes-topology.json",
            )?;
            topology_roots(&topology, &mut topology_sources)?;
            topology_sources
                .insert(context.build("packages.x86_64-linux.airlock-qubes-vm-kernel", None)?);
            for domain in super::domains()? {
                let system = context.build(
                    &format!(
                        "nixosConfigurations.airlock-domain-{domain}.config.system.build.toplevel"
                    ),
                    None,
                )?;
                let root = context.build(
                    &format!("packages.x86_64-linux.airlock-domain-{domain}-root-image"),
                    None,
                )?;
                let store = context.build(
                    &format!("packages.x86_64-linux.airlock-domain-{domain}-store-closure"),
                    None,
                )?;
                topology_sources.extend([system.clone(), root.clone(), store.clone()]);
                domains.push(DomainOutputs {
                    domain: domain.to_string(),
                    system,
                    root,
                    store,
                });
            }
        }
        let remote_topology = setting(
            "AIRLOCK_NESTED_WARM_TOPOLOGY_PATH",
            "/run/airlock-warm/current-qubes-topology.json",
        );

        Ok(Self {
            synced: topology_enabled,
            remote_path: remote_topology,
            sources: topology_sources,
            domains,
        })
    }

    pub(super) fn install(&self, context: &Context) -> Result<()> {
        let remote_topology = &self.remote_path;
        if self.synced {
            context.remote(&[
                "sudo",
                "-n",
                "mkdir",
                "-p",
                Path::new(remote_topology)
                    .parent()
                    .context("remote topology parent")?
                    .to_str()
                    .context("remote path")?,
            ])?;
            install(
                context,
                &context.logs.join("vm-gui-current-qubes-topology.json"),
                remote_topology,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opaque topology extensions may supply Nix roots, but another schema cannot.
    #[test]
    fn topology_roots_include_open_extensions_after_schema_check() -> Result<()> {
        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-tool";
        let mut evaluated = serde_json::json!({
            "schema": TOPOLOGY_SCHEMA,
            "extensions": [{"arbitrary": format!("{root}/bin/tool")}, root, "local text"]
        });
        let mut output = BTreeSet::new();
        topology_roots(&evaluated, &mut output)?;
        assert_eq!(output, BTreeSet::from([root.parse()?]));

        evaluated["extensions"] = serde_json::json!([format!("{root}/../outside")]);
        assert!(topology_roots(&evaluated, &mut output).is_err());
        evaluated["schema"] = serde_json::json!("unrecognized");
        output.clear();
        assert!(topology_roots(&evaluated, &mut output).is_err());
        assert!(output.is_empty());
        Ok(())
    }
}
