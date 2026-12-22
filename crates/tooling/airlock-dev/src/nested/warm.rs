//! Explicit development-only warm tool import through the existing loopback SSH connection.

use super::*;
use airlock_machine_core::model::TOPOLOGY_SCHEMA;
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{ConfigurationInputs, EvaluatedInputs},
    store_path::StoreArtifact,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Collect immutable store object roots from structured configuration, never grep command text.
fn roots(value: &Value, output: &mut BTreeSet<String>) {
    match value {
        Value::String(value) => {
            if let Some(relative) = value.strip_prefix("/nix/store/")
                && let Some(name) = relative.split('/').next().filter(|name| !name.is_empty())
            {
                output.insert(format!("/nix/store/{name}"));
            }
        }
        Value::Array(values) => {
            for value in values {
                roots(value, output);
            }
        }
        Value::Object(values) => {
            for value in values.values() {
                roots(value, output);
            }
        }
        _ => {}
    }
}

/// Check the topology's wire version before collecting its open closure inventory.
fn topology_roots(topology: &Value, output: &mut BTreeSet<String>) -> Result<()> {
    #[derive(Deserialize)]
    struct Header<'a> {
        /// Wire version governing the store roots in the evaluated document.
        schema: &'a str,
    }

    let header = Header::deserialize(topology)?;
    ensure!(header.schema == TOPOLOGY_SCHEMA, "invalid topology schema");
    roots(topology, output);
    Ok(())
}

/// Find one regular package directory without traversing symlinked subtrees.
fn site_packages(directory: &Path) -> Result<Option<PathBuf>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if entry.file_name() == "site-packages" {
                return Ok(Some(entry.path()));
            }
            if let Some(path) = site_packages(&entry.path())? {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

/// Decode a declared Nix attribute and retain the evaluated bytes for diagnostics.
fn evaluate<T: serde::de::DeserializeOwned>(
    context: &Context,
    attribute: &str,
    output: &str,
) -> Result<T> {
    let stdout = support::text(&mut context.nix(&[
        "eval",
        "--impure",
        "--json",
        &format!("{root}#{attribute}", root = context.root.display()),
    ])?)?;
    let document = serde_json::from_str(&stdout)?;
    support::atomic(&context.logs.join(output), stdout.as_bytes())?;
    Ok(document)
}

/// Install one file with a separate data transfer; remote shells only parse quoted argv.
fn install(context: &Context, source: &Path, destination: &str) -> Result<()> {
    let temporary = format!(
        "/tmp/airlock-warm-{nonce}",
        nonce = crate::transport::nonce()?
    );
    context.send(source, &temporary)?;
    let result = context.remote(&[
        "sudo",
        "-n",
        "install",
        "-m",
        "0644",
        &temporary,
        destination,
    ]);
    let _ = context.remote(&["rm", "-f", &temporary]);
    result?;
    Ok(())
}

/// Program outputs used both for linking executables and for the sync receipt.
#[derive(Serialize)]
struct Programs {
    /// Configuration setup commands.
    setup_config: StorePath,
    /// Guest configuration input importer.
    config_inputs_import: StorePath,
    /// Configuration service smoke commands.
    config_vms_smoke: StorePath,
    /// Nix closure storage smoke commands.
    nix_closure_smoke: StorePath,
    /// Native dom0 storage helper.
    storage: StorePath,
}

impl Programs {
    fn links(&self) -> [(&'static str, &StorePath); 5] {
        [
            ("airlock-setup-config", &self.setup_config),
            ("airlock-config-inputs-import", &self.config_inputs_import),
            ("airlock-config-vms-smoke", &self.config_vms_smoke),
            ("airlock-nix-closure-domain-smoke", &self.nix_closure_smoke),
            ("airlock-dom0-service", &self.storage),
        ]
    }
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
struct TopologySync {
    /// Whether evaluated topology and guest outputs were transferred.
    synced: bool,
    /// Guest path for the full evaluated topology.
    remote_path: String,
    /// Store roots discovered in the open topology plus built guest and kernel outputs.
    sources: BTreeSet<String>,
    /// Explicitly built guest outputs available in the warm VM.
    domains: Vec<DomainOutputs>,
}

#[derive(Serialize)]
struct InputSync {
    /// Whether configuration inputs were made available to the warm VM.
    synced: bool,
    /// Runtime destination of the normalized manifest and input mounts.
    remote_path: String,
    /// System configuration destination for the same inputs.
    system_path: String,
    /// Whole store objects owning the input source paths.
    sources: BTreeSet<StorePath>,
    /// Exact evaluated source artifacts used as mount sources.
    inputs: BTreeMap<String, StoreArtifact>,
}

#[derive(Serialize)]
struct QubesdOverride {
    /// Effective search path for the storage adapter.
    pythonpath: String,
    /// Executable search path installed in the service override.
    path: String,
    /// Whether the command also restarted qubesd.
    restarted: bool,
}

#[derive(Serialize)]
struct SyncReport {
    /// Version of the warm tool sync receipt.
    schema: &'static str,
    /// Completed addressable sync operation.
    status: CheckStatus,
    /// Store outputs linked into the warm VM.
    #[serde(flatten)]
    programs: Programs,
    /// Evaluated topology and guest artifacts transferred.
    topology: TopologySync,
    /// Input manifest and mounts installed.
    config_inputs: InputSync,
    /// Guest-relative store path of the Qubes adapter's Python directory.
    storage_site: String,
    /// Guest directory containing links for warmed executables.
    remote_bin_dir: String,
    /// Installed runtime service override.
    qubesd: QubesdOverride,
    /// Total paths in the selected Nix closure.
    closure_paths_total: usize,
    /// Paths imported because they were absent in the warm VM.
    imported_paths: usize,
}

impl TopologySync {
    fn prepare(context: &Context, topology_enabled: bool) -> Result<Self> {
        let mut topology_sources = BTreeSet::new();
        let mut domains = Vec::new();
        if topology_enabled {
            let topology = evaluate(
                context,
                "nixosConfigurations.vm-gui-config-dev.config.airlock.qubes.topology",
                "vm-gui-current-qubes-topology.json",
            )?;
            topology_roots(&topology, &mut topology_sources)?;
            topology_sources.insert(
                context
                    .build("packages.x86_64-linux.airlock-qubes-vm-kernel", None)?
                    .to_string(),
            );
            for domain in setting(
                "AIRLOCK_NESTED_WARM_NIX_DOMAINS",
                "sys-config-staging sys-config-validator sys-config-vault",
            )
            .split_whitespace()
            {
                ensure!(
                    domain
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
                    "invalid warm domain"
                );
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
                topology_sources.extend([&system, &root, &store].map(ToString::to_string));
                domains.push(DomainOutputs {
                    domain: domain.into(),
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
    fn install(&self, context: &Context) -> Result<()> {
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

impl InputSync {
    fn prepare(context: &Context, inputs_enabled: bool) -> Result<Self> {
        let mut input_sources = BTreeSet::new();
        let inputs = if inputs_enabled {
            let evaluated: EvaluatedInputs = evaluate(
                context,
                "airlock.configInputs",
                "vm-gui-current-config-inputs.json",
            )?;
            let inputs = ConfigurationInputs::from(evaluated);
            input_sources.extend(inputs.inputs.values().map(|path| path.object().clone()));
            context.save("vm-gui-current-config-inputs-manifest.json", &inputs)?;
            inputs.inputs
        } else {
            BTreeMap::new()
        };
        let remote_inputs = setting(
            "AIRLOCK_NESTED_WARM_CONFIG_INPUTS_PATH",
            "/run/airlock-warm/config-inputs",
        );
        let system_inputs = setting(
            "AIRLOCK_NESTED_WARM_CONFIG_INPUTS_SYSTEM_PATH",
            "/etc/airlock/config-inputs",
        );

        Ok(Self {
            synced: inputs_enabled,
            remote_path: remote_inputs,
            system_path: system_inputs,
            sources: input_sources,
            inputs,
        })
    }

    fn install(&self, context: &Context) -> Result<()> {
        if self.synced {
            for directory in [&self.remote_path, &self.system_path] {
                context.remote(&["sudo", "-n", "mkdir", "-p", directory])?;
                install(
                    context,
                    &context
                        .logs
                        .join("vm-gui-current-config-inputs-manifest.json"),
                    &format!("{directory}/manifest.json"),
                )?;
                for (name, source) in &self.inputs {
                    let destination = format!("{directory}/{name}");
                    if context.remote(&["mountpoint", "-q", &destination]).is_ok() {
                        context.remote(&["sudo", "-n", "umount", &destination])?;
                    }
                    if context.remote(&["test", "-L", &destination]).is_ok()
                        || (context.remote(&["test", "-e", &destination]).is_ok()
                            && context.remote(&["test", "-d", &destination]).is_err())
                    {
                        context.remote(&["sudo", "-n", "rm", "-f", &destination])?;
                    }
                    context.remote(&["sudo", "-n", "mkdir", "-p", &destination])?;
                    context.remote(&[
                        "sudo",
                        "-n",
                        "mount",
                        "--bind",
                        source.as_str(),
                        &destination,
                    ])?;
                }
            }
        }
        Ok(())
    }
}

/// Only accept missing objects from the requested batch. A remote failure must
/// stop the import instead of being interpreted as an empty destination store.
fn missing_paths(batch: &[&StorePath], reply: &str) -> Result<BTreeSet<StorePath>> {
    let mut missing = BTreeSet::new();
    for line in reply.lines() {
        let path = line.parse::<StorePath>()?;
        ensure!(
            batch.contains(&&path) && missing.insert(path),
            "unexpected missing store path"
        );
    }
    Ok(missing)
}

fn query_missing(context: &Context, closure: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
    let paths = closure.iter().collect::<Vec<_>>();
    let mut missing = BTreeSet::new();
    // Bound SSH command length even with maximum-sized Nix object names.
    for batch in paths.chunks(128) {
        let mut command = vec![
            "sudo",
            "-n",
            "nix-store",
            "--check-validity",
            "--print-invalid",
        ];
        command.extend(batch.iter().map(|path| path.as_str()));
        missing.extend(missing_paths(batch, &context.remote(&command)?)?);
    }
    Ok(missing)
}

fn import_missing(context: &Context, closure: &BTreeSet<StorePath>) -> Result<usize> {
    let missing = query_missing(context, closure)?;
    if !missing.is_empty() {
        let export = context.logs.join("vm-gui-warm-export.nar");
        files(
            Command::new("nix-store")
                .arg("--export")
                .args(missing.iter().map(|path| path.as_str())),
            None,
            &export,
        )?;
        let mut import = context.connection(false)?;
        import.arg("sudo -n nix-store --import");
        files(
            &mut import,
            Some(&export),
            &context.logs.join("vm-gui-warm-import.log"),
        )?;
        ensure!(
            query_missing(context, closure)?.is_empty(),
            "warm import left unregistered store objects"
        );
        fs::remove_file(export)?;
    }

    Ok(missing.len())
}

/// Import the selected tool/artifact closure and install transient guest overrides.
pub(super) fn execute(context: &Context) -> Result<()> {
    let topology_enabled = toggle("AIRLOCK_NESTED_WARM_SYNC_TOPOLOGY", true)?;
    let inputs_enabled = toggle("AIRLOCK_NESTED_WARM_SYNC_CONFIG_INPUTS", true)?;
    let restart = toggle("AIRLOCK_NESTED_WARM_RESTART_QUBESD", true)?;
    let package = |name| context.build(&format!("packages.x86_64-linux.{name}"), None);
    let programs = Programs {
        setup_config: package("airlock-setup-config")?,
        config_inputs_import: package("airlock-config-inputs-import")?,
        config_vms_smoke: package("airlock-config-vms-smoke")?,
        nix_closure_smoke: package("airlock-nix-closure-domain-smoke")?,
        storage: package("airlock-dom0-service")?,
    };
    let adapter = package("airlock-qubes-storage-adapter")?;
    let topology = TopologySync::prepare(context, topology_enabled)?;
    let config_inputs = InputSync::prepare(context, inputs_enabled)?;
    let sources = programs
        .links()
        .into_iter()
        .map(|(_, source)| source.as_str())
        .chain(std::iter::once(adapter.as_str()))
        .chain(topology.sources.iter().map(String::as_str))
        .chain(config_inputs.sources.iter().map(StorePath::as_str))
        .collect::<BTreeSet<_>>();
    let closure = support::text(Command::new("nix-store").arg("-qR").args(&sources))?;
    let closure = closure
        .lines()
        .map(str::parse::<StorePath>)
        .collect::<airlock_nix_core::Result<BTreeSet<_>>>()
        .context("invalid closure root")?;
    let physical = environment::physical(Path::new(adapter.as_str()));
    let site = site_packages(&physical.join("lib"))?
        .context("storage adapter has no Python site-packages")?;
    let site = PathBuf::from(adapter.as_str())
        .join(site.strip_prefix(&physical)?)
        .to_string_lossy()
        .into_owned();
    let mut bins = Vec::new();
    for program in ["dmsetup", "losetup", "mkfs.erofs"] {
        let source = closure
            .iter()
            .find(|source| {
                environment::physical(Path::new(source.as_str()))
                    .join("bin")
                    .join(program)
                    .is_file()
            })
            .context(format!("closure omits {program}"))?;
        bins.push(format!("{source}/bin"));
    }
    let imported_paths = import_missing(context, &closure)?;
    let old = context
        .remote(&[
            "systemctl",
            "show",
            "-p",
            "Environment",
            "--value",
            "qubesd.service",
        ])
        .unwrap_or_default();
    let old = old
        .split_whitespace()
        .find_map(|value| value.strip_prefix("PYTHONPATH="))
        .unwrap_or("");
    let python = if old.is_empty() {
        site.clone()
    } else {
        format!("{site}:{old}")
    };
    let program_path = format!(
        "{bins}:/run/wrappers/bin:/run/current-system/sw/bin",
        bins = bins.join(":")
    );
    ensure!(
        !python.contains(['\n', '\r', '"']) && !program_path.contains(['\n', '\r', '"']),
        "invalid systemd environment override"
    );
    let dropin = context.logs.join("vm-gui-sync-dom0-tools-qubesd.conf");
    fs::write(
        &dropin,
        format!("[Service]\nEnvironment=PYTHONPATH={python}\nEnvironment=PATH={program_path}\n"),
    )?;
    let bin = setting("AIRLOCK_NESTED_WARM_BIN_DIR", "/run/airlock-warm/bin");
    context.remote(&[
        "sudo",
        "-n",
        "mkdir",
        "-p",
        &bin,
        "/run/systemd/system/qubesd.service.d",
    ])?;
    for (program, source) in programs.links() {
        context.remote(&[
            "sudo",
            "-n",
            "ln",
            "-sfn",
            &format!("{source}/bin/{program}"),
            &format!("{bin}/{program}"),
        ])?;
    }
    context.remote(&[
        "sudo",
        "-n",
        "rm",
        "-f",
        "/run/systemd/system/qubesd.service.d/90-airlock-warm-tools.conf",
    ])?;
    install(
        context,
        &dropin,
        "/run/systemd/system/qubesd.service.d/zz-airlock-warm-tools.conf",
    )?;
    context.remote(&["sudo", "-n", "systemctl", "daemon-reload"])?;
    topology.install(context)?;
    config_inputs.install(context)?;
    if restart {
        let _ = context.remote(&["sudo", "-n", "systemctl", "reset-failed", "qubesd.service"]);
        context.remote(&["sudo", "-n", "systemctl", "restart", "qubesd.service"])?;
    }
    let record = serde_json::to_value(SyncReport {
        schema: "airlock.nested-dom0-tool-sync.v1",
        status: CheckStatus::Passed,
        programs,
        topology,
        config_inputs,
        storage_site: site,
        remote_bin_dir: bin,
        qubesd: QubesdOverride {
            pythonpath: python,
            path: program_path,
            restarted: restart,
        },
        closure_paths_total: closure.len(),
        imported_paths,
    })?;
    context.save("vm-gui-sync-dom0-tools.json", &record)?;
    println!("{record}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_store_reply_cannot_expand_the_export() -> Result<()> {
        let path: StorePath = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-item".parse()?;
        let batch = [&path];
        assert!(missing_paths(&batch, "")?.is_empty());
        assert!(missing_paths(&batch, path.as_str())?.contains(&path));
        assert!(missing_paths(&batch, &format!("{path}\n{path}")).is_err());
        assert!(missing_paths(&batch, &format!("{path}-other")).is_err());
        assert!(missing_paths(&batch, "unavailable").is_err());
        Ok(())
    }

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
        assert_eq!(output, BTreeSet::from([root.to_string()]));

        evaluated["schema"] = serde_json::json!("unrecognized");
        output.clear();
        assert!(topology_roots(&evaluated, &mut output).is_err());
        assert!(output.is_empty());
        Ok(())
    }
}
