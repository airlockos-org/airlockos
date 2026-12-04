//! Prepare reproducible VM boot filesystems and closure manifests inside the image builder.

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
    Root {
        /// New derivation output holding the filesystem and manifest.
        #[arg(long)]
        out: PathBuf,
        /// Separate metadata output consumed without copying the filesystem.
        #[arg(long)]
        metadata: PathBuf,
        /// Requested logical filesystem capacity in MiB.
        #[arg(long)]
        size_mib: u64,
        /// Statically linked upstream BusyBox.
        #[arg(long)]
        busybox: PathBuf,
        /// Native early boot initializer.
        #[arg(long)]
        init: PathBuf,
        /// Native storage descriptor writer supplied as a build dependency.
        #[arg(long)]
        dom0: PathBuf,
    },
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

/// Execute one upstream image tool, propagating failure before metadata publication.
fn run(command: &mut Command) -> Result<()> {
    ensure!(
        command.status()?.success(),
        "image preparation helper failed: {program}",
        program = command.get_program().to_string_lossy()
    );
    Ok(())
}

/// Enumerate tree entries without following symlinks; return deterministic relative names.
fn inventory(root: &Path, directory: &Path, entries: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        entries.push(entry.path().strip_prefix(root)?.to_owned());
        if entry.file_type()?.is_dir() {
            inventory(root, &entry.path(), entries)?;
        }
    }
    Ok(())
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

pub(crate) fn main() -> Result<()> {
    match Args::parse().operation {
        Operation::Preflight(request) => crate::preflight::run(request),
        Operation::Root {
            out,
            metadata,
            size_mib,
            busybox,
            init,
            dom0,
        } => {
            ensure!(size_mib > 0, "root filesystem capacity must be positive");
            let size = size_mib
                .checked_mul(1024 * 1024)
                .context("root filesystem capacity overflow")?;
            let temporary = tempfile::tempdir_in(std::env::current_dir()?)?;
            let root = temporary.path().join("root");
            for directory in [
                "bin",
                "dev",
                "etc",
                "home",
                "lib/modules",
                "nix/store",
                "nix/var/nix/profiles",
                "proc",
                "run/qubes",
                "rw",
                "sbin",
                "sys",
                "tmp",
                "usr/local",
                "var/log/qubes",
            ] {
                fs::create_dir_all(root.join(directory))?;
            }
            fs::create_dir_all(&out)?;
            symlink("/run", root.join("var/run"))?;
            fs::copy(busybox, root.join("bin/busybox"))?;
            fs::set_permissions(root.join("bin/busybox"), Permissions::from_mode(0o555))?;
            symlink("/bin/busybox", root.join("sbin/modprobe"))?;
            fs::set_permissions(root.join("nix/store"), Permissions::from_mode(0o555))?;
            fs::copy(init, root.join("sbin/init"))?;
            fs::set_permissions(root.join("sbin/init"), Permissions::from_mode(0o555))?;
            fs::write(
                out.join("MANAGED_BY_AIRLOCK"),
                format!(
                    r#"schema=airlock.nix-closure-root.v1
contains_store=false
init=/sbin/init
store_mountpoint={mountpoint}
store_device_default={device}
store_blob_device_default={blob_device}
store_formats={filesystem}
"#,
                    mountpoint = guest_store_layout::MOUNTPOINT,
                    device = guest_store_layout::DEVICE,
                    blob_device = guest_store_layout::BLOB_DEVICE,
                    filesystem = guest_store_layout::FILESYSTEM,
                ),
            )?;
            let mut paths = Vec::new();
            inventory(&root, &root, &mut paths)?;
            paths.sort();
            let mut listing = File::create(out.join("root-files.txt"))?;
            for path in &paths {
                writeln!(listing, "./{path}", path = path.display())?;
            }
            // touch -h retains symlink identity; fakeroot retains root ownership in mkfs -d.
            for path in
                std::iter::once(root.clone()).chain(paths.iter().map(|path| root.join(path)))
            {
                run(Command::new("touch")
                    .args(["-h", "-d", "@1", "--"])
                    .arg(path))?;
            }
            let image = out.join("root.img");
            File::create(&image)?.set_len(size)?;
            run(Command::new("fakeroot")
                .args([
                    "mkfs.ext4",
                    "-q",
                    "-F",
                    "-L",
                    "nixroot",
                    "-U",
                    "00000000-0000-4000-8000-000000000001",
                    "-O",
                    "^has_journal",
                    "-E",
                    "hash_seed=00000000-0000-4000-8000-000000000001,lazy_itable_init=0",
                    "-d",
                ])
                .arg(&root)
                .arg(&image)
                .env("E2FSPROGS_FAKE_TIME", "1")
                .env("SOURCE_DATE_EPOCH", "1"))?;
            let times = temporary.path().join("root-times.debugfs");
            let mut script = File::create(&times)?;
            for path in [PathBuf::from("/"), PathBuf::from("/lost+found")]
                .into_iter()
                .chain(paths.iter().map(|path| Path::new("/").join(path)))
            {
                for field in ["atime", "ctime", "mtime", "crtime"] {
                    writeln!(
                        script,
                        "set_inode_field \"{path}\" {field} 1",
                        path = path.display()
                    )?;
                }
            }
            drop(script);
            run(Command::new("debugfs")
                .args(["-w", "-f"])
                .arg(times)
                .arg(&image)
                .env("E2FSPROGS_FAKE_TIME", "1")
                .env("SOURCE_DATE_EPOCH", "1"))?;
            fs::create_dir_all(&metadata)?;
            run(Command::new(dom0)
                .args(["storage", "image", "root-descriptor"])
                .arg(&image)
                .arg("--output")
                .arg(metadata.join("root.json")))?;
            #[derive(Serialize)]
            struct ClosureRootLayout {
                /// Format version of the reproducible root image manifest.
                schema: &'static str,
                /// Image filename relative to the output directory.
                image: &'static str,
                /// Whether the guest filesystem already contains a Nix store.
                contains_store: bool,
                /// Init entry point inside the guest filesystem.
                init: &'static str,
                /// Mountpoint for the externally supplied store.
                store_mountpoint: &'static str,
                /// Default guest device for the store metadata image.
                store_device_default: &'static str,
                /// Default guest device for the store's external file data.
                store_blob_device_default: &'static str,
                /// Filesystem formats accepted by this guest image.
                store_formats: [&'static str; 1],
            }

            write_json(
                &out.join("manifest.json"),
                &serde_json::to_value(ClosureRootLayout {
                    schema: "airlock.nix-closure-root-image.v1",
                    image: "root.img",
                    contains_store: false,
                    init: "/sbin/init",
                    store_mountpoint: guest_store_layout::MOUNTPOINT,
                    store_device_default: guest_store_layout::DEVICE,
                    store_blob_device_default: guest_store_layout::BLOB_DEVICE,
                    store_formats: [guest_store_layout::FILESYSTEM],
                })?,
            )
        }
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
        } => {
            let settings: ClosureSettings =
                airlock_nix_core::state::read_json(&settings, 16 * 1024 * 1024)?;
            fs::create_dir_all(&out)?;
            if let Some(launcher) = launcher {
                let roots = settings
                    .root_paths
                    .as_deref()
                    .filter(|roots| !roots.is_empty())
                    .context("boot preflight requires at least one system root")?;
                let mut reports = Vec::new();
                for system in roots {
                    let report = crate::preflight::check(
                        system,
                        &paths,
                        Path::new("/nix/store"),
                        &launcher,
                        &readelf,
                    )?;
                    reports.push(report);
                }
                write_json(
                    &out.join("boot-preflight.json"),
                    &serde_json::to_value(&reports)?,
                )?;
                for report in reports {
                    report.require_success()?;
                }
            }
            let bytes = fs::read(paths)?;
            let count = bytes.iter().filter(|byte| **byte == b'\n').count();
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        Ok(())
    }
}
