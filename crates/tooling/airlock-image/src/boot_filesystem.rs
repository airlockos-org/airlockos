//! Prepare reproducible VM boot filesystems and closure manifests inside the image builder.

mod root;

use crate::support::run;

use airlock_machine_core::model::guest_store_layout;
use airlock_nix_core::{
    builder_seed::{BuilderSeed, BuilderSeedInputs, BuilderSeedSchema},
    hermit_artifact::{Application, AuthorityMode, Descriptor, Schema},
    identity::{GitRevision, LockHash},
    store_path::StoreFile,
};
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use std::{
    fs::{self, File, Permissions},
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Parser)]
struct Args {
    /// Explicit build artifact operation; no block-device provisioning is provided here.
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Inspect installed entry points against the exact guest store view without executing them.
    Preflight(crate::preflight::Request),
    /// Build the fixed empty-store boot filesystem and its descriptor.
    Root(root::Request),
    /// Bind a built Hermit executable to its typed boot provenance.
    HermitArtifact {
        /// Final executable after stripping and removing build references.
        #[arg(long)]
        executable: PathBuf,
        /// Typed source identities supplied by the Nix derivation.
        #[arg(long)]
        identity: PathBuf,
        /// Destination artifact descriptor.
        #[arg(long)]
        output: PathBuf,
    },
    /// Describe the admitted builder's precomputed closure and its registration.
    BuilderSeed {
        /// Source inputs and their custom diagnostics from the Nix evaluation.
        #[arg(long)]
        inputs: PathBuf,
        /// Registration copied into the seed output.
        #[arg(long)]
        registration: PathBuf,
        /// Upstream NAR accounting for the whole builder closure.
        #[arg(long)]
        builder_size: PathBuf,
        /// Upstream NAR accounting for the runtime subset.
        #[arg(long)]
        runtime_size: PathBuf,
        /// Destination of the seed metadata.
        #[arg(long)]
        output: PathBuf,
    },
    /// Record an already computed Nix closure without copying its store objects.
    Manifest {
        /// New output directory for the closure inventory and metadata.
        #[arg(long)]
        out: PathBuf,
        /// Input store-path inventory from upstream closureInfo.
        #[arg(long)]
        paths: PathBuf,
        /// Serialized settings with name, device, mountpoint, and root_paths.
        #[arg(long)]
        settings: PathBuf,
        /// Reference native launcher; supplying it enables mandatory boot preflight before publication.
        #[arg(long)]
        launcher: Option<PathBuf>,
        /// ELF metadata inspector selected by the image recipe.
        #[arg(long, default_value = "readelf")]
        readelf: PathBuf,
    },
}

/// Write structured metadata only after every preceding artifact operation succeeded.
#[derive(serde::Deserialize)]
struct ClosureSettings {
    // Logical name written to the closure manifest.
    name: Option<String>,
    // System roots that must pass boot preflight.
    root_paths: Option<Vec<PathBuf>>,
    // Guest device exposing the store.
    device: Option<String>,
    // Guest path where the store is mounted.
    mountpoint: Option<PathBuf>,
}

/// Hermit build inputs whose identities remain distinct from the executable bytes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HermitIdentity {
    /// Reviewed application profile selected by the machine.
    application: Application,
    /// Authority mode selected by the machine.
    authority: AuthorityMode,
    /// Git commit containing the application source.
    source_revision: GitRevision,
    /// Git commit of the pinned Hermit integration.
    integration_revision: GitRevision,
    /// Digest of the integration dependency lock.
    build_lock: LockHash,
}

#[derive(Serialize)]
struct ClosureManifest {
    /// Version of the generated closure inventory.
    schema: &'static str,
    /// Optional logical label of the closure.
    name: Option<String>,
    /// System roots supplied to boot preflight.
    root_paths: Option<Vec<PathBuf>>,
    /// Relative inventory file within the published closure.
    store_paths_file: &'static str,
    /// Number of newline-terminated objects in the upstream inventory.
    object_count: usize,
    /// Guest mountpoint for the store, when configured.
    mountpoint: Option<PathBuf>,
    /// Guest device used to expose the immutable store.
    device: Option<String>,
    /// Access policy of the generated closure.
    read_only: bool,
}

/// Keep the existing compact, canonical JSON spelling for closure inventories.
fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    fs::write(path, bytes)?;
    Ok(())
}

/// Bind the inspected file bytes to the logical executable path used by Nix.
fn hermit_descriptor(
    executable: StoreFile,
    file: &Path,
    identity: HermitIdentity,
) -> Result<Descriptor> {
    let descriptor = Descriptor {
        schema: Schema::V1,
        executable,
        sha256: crate::support::file_digest(file)?.parse()?,
        bytes: fs::metadata(file)?.len(),
        source_revision: identity.source_revision,
        integration_revision: identity.integration_revision,
        build_lock: identity.build_lock,
        authority: identity.authority,
        application: identity.application,
    };
    descriptor.validate(false)?;
    Ok(descriptor)
}

/// Bind builder inputs to the exact registration and checked NAR accounting.
fn builder_seed(
    inputs: BuilderSeedInputs,
    registration: &Path,
    builder_nar_bytes: u64,
    runtime_nar_bytes: u64,
) -> Result<BuilderSeed> {
    Ok(BuilderSeed {
        schema: BuilderSeedSchema::V1,
        inputs,
        registration_sha256: crate::support::file_digest(registration)?.parse()?,
        builder_nar_bytes,
        runtime_nar_bytes,
        build_only_nar_bytes: builder_nar_bytes
            .checked_sub(runtime_nar_bytes)
            .context("builder closure is smaller than its runtime subset")?,
        details: Default::default(),
    })
}

/// Capture once so all selected systems are checked against the exact inventory published.
fn manifest(
    out: &Path,
    paths: &Path,
    settings: &Path,
    launcher: Option<&Path>,
    readelf: &Path,
) -> Result<()> {
    let settings: ClosureSettings = airlock_nix_core::state::read_json(settings, 16 * 1024 * 1024)?;
    fs::create_dir_all(out)?;
    let bytes = fs::read(paths)?;
    if let Some(launcher) = launcher {
        let roots = settings
            .root_paths
            .as_deref()
            .filter(|roots| !roots.is_empty())
            .context("boot preflight requires at least one system root")?;
        let inputs = crate::preflight::Inputs::new(&bytes, launcher)?;
        let reports: Vec<_> = roots
            .iter()
            .map(|system| inputs.check(system, Path::new("/nix/store"), readelf))
            .collect();
        write_json(
            &out.join("boot-preflight.json"),
            &serde_json::to_value(&reports)?,
        )?;
        for report in reports {
            report.require_success()?;
        }
    }
    let count = bytes.split_inclusive(|byte| *byte == b'\n').count();
    fs::write(out.join("store-paths"), bytes)?;
    write_json(
        &out.join("manifest.json"),
        &serde_json::to_value(ClosureManifest {
            schema: "airlock.store-closure-manifest.v1",
            name: settings.name,
            root_paths: settings.root_paths,
            store_paths_file: "store-paths",
            object_count: count,
            mountpoint: settings.mountpoint,
            device: settings.device,
            read_only: true,
        })?,
    )
}

pub(crate) fn main() -> Result<()> {
    match Args::parse().operation {
        Operation::Preflight(request) => crate::preflight::run(request),
        Operation::Root(request) => request.build(),
        Operation::HermitArtifact {
            executable,
            identity,
            output,
        } => {
            let identity: HermitIdentity =
                airlock_nix_core::state::read_json(&identity, 64 * 1024)?;
            let logical = executable
                .to_str()
                .context("non-UTF-8 Hermit executable")?
                .parse()?;
            let descriptor = hermit_descriptor(logical, &executable, identity)?;
            crate::support::atomic_json(&output, &descriptor)
        }
        Operation::BuilderSeed {
            inputs,
            registration,
            builder_size,
            runtime_size,
            output,
        } => {
            let inputs: BuilderSeedInputs =
                airlock_nix_core::state::read_json(&inputs, 16 * 1024 * 1024)?;
            let builder_nar_bytes: u64 = fs::read_to_string(builder_size)?.trim().parse()?;
            let runtime_nar_bytes: u64 = fs::read_to_string(runtime_size)?.trim().parse()?;
            let seed = builder_seed(inputs, &registration, builder_nar_bytes, runtime_nar_bytes)?;
            crate::support::atomic_json(&output, &seed)
        }
        Operation::Manifest {
            out,
            paths,
            settings,
            launcher,
            readelf,
        } => manifest(&out, &paths, &settings, launcher.as_deref(), &readelf),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Preserve the captured bytes and count an unterminated last inventory entry.
    #[test]
    fn closure_manifest_counts_every_record() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let paths = tmp.path().join("paths");
        let settings = tmp.path().join("settings");
        let out = tmp.path().join("out");
        let bytes = b"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-one\n/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-two";
        fs::write(&paths, bytes)?;
        fs::write(&settings, "{}")?;
        manifest(&out, &paths, &settings, None, Path::new("unused"))?;
        assert_eq!(fs::read(out.join("store-paths"))?, bytes);
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("manifest.json"))?)?;
        assert_eq!(record["object_count"], 2);
        Ok(())
    }

    /// Hermit build evidence hashes the final executable and binds the supplied source identities.
    #[test]
    fn generated_hermit_descriptor_matches_runtime_schema() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let bytes = [42u8; 4096];
        let file = temp.path().join("kernel.elf");
        fs::write(&file, bytes)?;
        let logical = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hermit/kernel.elf";
        let mut provenance = json!({
            "source_revision": "b".repeat(40),
            "integration_revision": "c".repeat(40),
            "build_lock": "d".repeat(64),
            "application": "firewall",
            "authority": "disconnected",
        });
        let descriptor = hermit_descriptor(
            logical.parse()?,
            &file,
            HermitIdentity::deserialize(&provenance)?,
        )?;
        provenance["schema"] = json!("airlock.hermit-pvh.v1");
        provenance["executable"] = json!(logical);
        provenance["sha256"] = json!(crate::support::digest(&bytes));
        provenance["bytes"] = json!(bytes.len());
        assert_eq!(serde_json::to_value(descriptor)?, provenance);
        Ok(())
    }

    /// Builder seed accounting retains exact roots and diagnostics and rejects an invalid subset.
    #[test]
    fn generated_builder_seed_preserves_extensions_and_registration() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("registration");
        let bytes = b"registration\n";
        fs::write(&file, bytes)?;
        let inputs = json!({
            "roots": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source"],
            "offline_inputs": null,
            "custom_diagnostic": {"preserved": true},
        });
        let seed = builder_seed(BuilderSeedInputs::deserialize(&inputs)?, &file, 80, 30)?;
        assert_eq!(
            serde_json::to_value(seed)?,
            json!({
                "schema": "airlock.build-seed.v1",
                "inputs": inputs,
                "registration_sha256": crate::support::digest(bytes),
                "builder_nar_bytes": 80,
                "runtime_nar_bytes": 30,
                "build_only_nar_bytes": 50,
            })
        );
        assert!(builder_seed(BuilderSeedInputs::deserialize(&inputs)?, &file, 30, 80).is_err());

        // The image and worker must agree on which immutable output belongs
        // to this input set after the native seed writer round-trips it.
        let evaluation = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-evaluation.json";
        let inputs = json!({
            "roots": [evaluation],
            "offline_inputs": {
                "schema": "airlock.sys-agent-offline-inputs.v1",
                "lock_hash": "a".repeat(64),
                "inputs": {"nixpkgs": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source"},
                "evaluation_seed": evaluation,
            },
        });
        let seed = builder_seed(BuilderSeedInputs::deserialize(&inputs)?, &file, 80, 30)?;
        assert_eq!(serde_json::to_value(seed.inputs)?, inputs);
        Ok(())
    }
}
