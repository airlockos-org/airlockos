//! Explicit development-only warm tool import through the existing loopback SSH connection.

mod closure;
mod inputs;
mod qubesd;
mod topology;
use qubesd::QubesdOverride;

use super::*;
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{ConfigurationInputs, EvaluatedInputs},
    store_path::StoreArtifact,
};
use inputs::InputSync;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use topology::TopologySync;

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
    let path = context.logs.join(output);
    let document = airlock_nix_core::state::parse_json(stdout.as_bytes(), &path)?;
    support::atomic(&path, stdout.as_bytes())?;
    Ok(document)
}

/// Install one file with a separate data transfer; remote shells only parse quoted argv.
fn install(context: &Context, source: &Path, destination: &str) -> Result<()> {
    let temporary = format!(
        "/tmp/airlock-warm-{nonce}",
        nonce = crate::transport::nonce()?
    );
    let parent = Path::new(destination)
        .parent()
        .and_then(Path::to_str)
        .context("missing guest destination parent")?;
    let staged = format!("{destination}.pending-{}", crate::transport::nonce()?);
    let expected = support::hash(source)?;
    let result = (|| {
        context.send(source, &temporary)?;
        context.remote(&[
            "sudo", "-n", "install", "-T", "-m", "0644", "--", &temporary, &staged,
        ])?;
        let digest = context.remote(&["sudo", "-n", "sha256sum", "--", &staged])?;
        ensure!(
            digest.split_whitespace().next() == Some(expected.as_str()),
            "warm installation digest mismatch"
        );
        context.remote(&["sudo", "-n", "sync", "--", &staged])?;
        context.remote(&["sudo", "-n", "mv", "-Tf", "--", &staged, destination])?;
        context.remote(&["sudo", "-n", "sync", "--", parent])?;
        Ok(())
    })();
    let _ = context.remote(&["rm", "-f", "--", &temporary]);
    if result.is_err() {
        let _ = context.remote(&["sudo", "-n", "rm", "-f", "--", &staged]);
    }
    result
}

pub(super) fn domains() -> Result<Vec<airlock_nix_core::identity::GuestName>> {
    setting(
        "AIRLOCK_NESTED_WARM_NIX_DOMAINS",
        "sys-config-staging sys-config-validator sys-config-vault",
    )
    .split_whitespace()
    .map(|name| Ok(name.parse()?))
    .collect()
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
    fn install(&self, context: &Context) -> Result<String> {
        let bin = setting("AIRLOCK_NESTED_WARM_BIN_DIR", "/run/airlock-warm/bin");
        context.remote(&["sudo", "-n", "mkdir", "-p", "--", &bin])?;
        for (program, source) in self.links() {
            let executable = format!("{source}/bin/{program}");
            let link = format!("{bin}/{program}");
            context.remote(&["test", "-x", &executable])?;
            context.remote(&["sudo", "-n", "ln", "-sfT", "--", &executable, &link])?;
            ensure!(
                context.remote(&["readlink", "--", &link])? == executable,
                "warm program link changed"
            );
        }
        Ok(bin)
    }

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

/// Import the selected tool/artifact closure and install transient guest overrides.
pub(super) fn execute(context: &Context) -> Result<()> {
    invalidate(&context.logs.join("vm-gui-sync-dom0-tools.json"))?;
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
        .map(|(_, source)| source)
        .chain(std::iter::once(&adapter))
        .chain(&topology.sources)
        .chain(&config_inputs.sources)
        .collect();
    let closure = closure::resolve(sources)?;
    let (site, qubesd) = QubesdOverride::prepare(context, &adapter, &closure, restart)?;
    let imported_paths = closure::import_missing(context, &closure)?;
    let bin = programs.install(context)?;
    topology.install(context)?;
    config_inputs.install(context)?;
    qubesd.apply(context)?;

    let record = serde_json::to_value(SyncReport {
        schema: "airlock.nested-dom0-tool-sync.v1",
        status: CheckStatus::Passed,
        programs,
        topology,
        config_inputs,
        storage_site: site,
        remote_bin_dir: bin,
        qubesd,
        closure_paths_total: closure.len(),
        imported_paths,
    })?;
    context.save("vm-gui-sync-dom0-tools.json", &record)?;
    println!("{record}");
    Ok(())
}
