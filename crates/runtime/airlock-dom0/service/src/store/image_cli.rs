//! Native image-store preparation and verification, independent of Qubes object creation.
//! Runtime adoption checks prebuilt identities without rebuilding or admitting source packages.

use super::{fs::*, generations, prepared, root};
use airlock_machine_core::model::PreparedImageInspection;
use airlock_nix_core::admission::CheckStatus;
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    ffi::OsString,
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

/// Explicit boot policy decoded only at the image command boundary.
#[derive(Clone, Copy, ValueEnum)]
enum Profile {
    /// Normal VM and graphical startup.
    Normal,
    /// Independent text recovery.
    Recovery,
}

#[derive(Args)]
struct Selection {
    // Profile whose complete topology is being packaged, with no implicit default.
    #[arg(long, value_enum)]
    profile: Profile,
    // Exact host generation selected by this profile.
    #[arg(long)]
    host: crate::model::StorePath,
}

impl Selection {
    /// Bind the command's explicit profile and host to the complete validated topology.
    fn decode(
        self,
        topology: &Path,
    ) -> Result<airlock_machine_core::boot::artifacts::SelectedBoot> {
        use airlock_deployment_core::boot::artifacts::Profile as Checked;
        let profile = match self.profile {
            Profile::Normal => Checked::Normal,
            Profile::Recovery => Checked::Recovery,
        };
        let inputs =
            airlock_machine_core::boot::BootInputs::new(crate::state::configuration(topology)?)?;
        Ok(airlock_machine_core::boot::artifacts::SelectedBoot::new(
            profile, self.host, inputs,
        ))
    }
}

/// Parsed store request, validated by the application's single command parser.
#[derive(Args)]
pub(crate) struct Request {
    // Build-time preparation or read-only validation operation.
    #[command(subcommand)]
    operation: Operation,
}

#[derive(Subcommand)]
enum Operation {
    BootRequirements {
        // Exact generated topology whose complete native requirements are emitted.
        topology: PathBuf,
    },
    PlanSegments {
        // Logical package roots mapped to their independent Nix fragment directories.
        fragments: PathBuf,
        // Ordered guest closures followed by the builder union.
        closures: PathBuf,
        // Reference graph of the complete builder union.
        registration: PathBuf,
    },
    PreparePool {
        // Fresh directory receiving immutable guest and builder data.
        root: PathBuf,
        // Fresh closure-descriptor output directory.
        descriptors: PathBuf,
        // JSON array naming the selected guest and builder closures.
        specs: PathBuf,
        // Installed location embedded in the prepared pool metadata.
        runtime_root: PathBuf,
        // Nix-built package fragments and common indexes for this image only.
        #[arg(long)]
        cache: Option<PathBuf>,
    },
    VerifyOutputs {
        // Physical prepared pool to validate without mutation.
        root: PathBuf,
        // Descriptors binding the selected seed files.
        descriptors: PathBuf,
    },
    VerifyHandoff {
        // Exact generated topology consumed by first boot.
        topology: PathBuf,
        // Physical prepared pool; committed records retain runtime paths.
        pool: PathBuf,
        // Runtime pool identity embedded in descriptors and manifests.
        #[arg(long, default_value = "/var/lib/airlock/closure-store")]
        runtime_root: PathBuf,
    },
    VerifyTopology {
        // Generated boot configuration decoded with the runtime's typed model.
        topology: PathBuf,
    },
    PrepareHost {
        // Prepared guest seed copied into the unified host image.
        seed: PathBuf,
        // Fresh unified seed output directory.
        output: PathBuf,
        // Complete host closure registration in Nix dump/load format.
        registration: PathBuf,
        // Primary host system included in this image.
        system: String,
        // JSON mapping specialised boot paths to their actual host systems.
        choices: PathBuf,
        // Nix-built fragments for the host and refreshed builder closures.
        #[arg(long)]
        cache: Option<PathBuf>,
        // Complete selected builder registration and source-bound seed metadata.
        #[arg(long)]
        builder_closure: Option<PathBuf>,
    },
    InstallHost {
        // Mounted image whose conventional bootstrap store is being discarded.
        root: PathBuf,
        // Complete closure reserved for independent recovery.
        recovery_paths: PathBuf,
        // Recovery system whose boot entry must already be installed.
        recovery_system: String,
    },
    VerifyHost {
        // Unified prepared image store, checked without assembling mounts.
        seed: PathBuf,
        // Exact guest topology whose Hermit executables must be retained by dom0.
        topology: PathBuf,
        // Explicit profile and host bound to the integrity check.
        #[command(flatten)]
        selection: Selection,
    },
    AssembleHost {
        // Immutable seed whose integrity and completeness authorize this invocation.
        seed: PathBuf,
        // Complete selected topology, rather than a list of prefiltered requirements.
        topology: PathBuf,
        // Profile and host that the upstream builder will assemble.
        #[command(flatten)]
        selection: Selection,
        // Logical capacity of the raw image staged under the Nix output.
        #[arg(long)]
        disk_size_mib: NonZeroU64,
        // Original upstream Nix builder and its unchanged arguments.
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    VerifyPrepared {
        // JSON request binding the selected descriptor to the configured VM.
        #[arg(long)]
        request: PathBuf,
    },
    InspectPrepared {
        // JSON request naming one selected image VM and its physical seed pool.
        #[arg(long)]
        request: PathBuf,
    },
    RootDescriptor {
        // Regular ext4 image to hash in canonical sparse form.
        source: PathBuf,
        // Optional output file for build scripts; stdout always carries the descriptor.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    FormatBootEntry {
        // Loader entry whose hardware directives are preserved.
        entry: PathBuf,
        // Explicit normal or recovery boot role.
        #[arg(long)]
        role: String,
        // Logical host system recorded in this entry.
        #[arg(long)]
        system: String,
        // NixOS boot-menu generation used for descending sort order.
        #[arg(long)]
        generation: u64,
    },
}

fn request<T: DeserializeOwned>(path: &Path) -> Result<T> {
    if path == Path::new("-") {
        Ok(serde_json::from_reader(std::io::stdin().lock())?)
    } else {
        read(path)
    }
}

pub(super) fn run(command: Request) -> Result<String> {
    let label = match &command.operation {
        Operation::PreparePool { .. } => "Guest store",
        Operation::PrepareHost { .. } => "Unified store",
        Operation::VerifyOutputs { .. } => "Verify guest store",
        Operation::VerifyHost { .. } => "Verify unified store",
        Operation::AssembleHost { .. } => "Verify and assemble image",
        Operation::InstallHost { .. } => "Install host store",
        _ => return execute(command),
    };
    super::progress::run(label, || execute(command))
}

/// Native boot requirements consumed by the image builder.
#[derive(Serialize)]
struct BootRequirementsReport<'a> {
    /// Version of the boot requirement output.
    schema: &'static str,
    /// Host paths retained separately from the detached topology.
    host_roots: Vec<&'a str>,
    /// Boot-volume requirements of the declared guests.
    guests: Vec<GuestRequirements<'a>>,
}

#[derive(Serialize)]
struct GuestRequirements<'a> {
    /// Guest name in the validated topology.
    domain: &'a str,
    /// Volume slots required by the guest's backend.
    volumes: Vec<String>,
}

/// Structured Nix builders receive NIX_STORE before the output directory exists.
/// Budget for the full raw disk even when some of the image will be sparse.
fn check_image_space(disk_size_mib: NonZeroU64) -> Result<()> {
    let store = PathBuf::from(std::env::var_os("NIX_STORE").context("missing NIX_STORE")?);
    let space = rustix::fs::statvfs(&store)
        .with_context(|| format!("check free space on {path}", path = store.display()))?;
    let available_mib = space
        .f_bavail
        .checked_mul(space.f_frsize)
        .context("image filesystem free space overflow")?
        / (1024 * 1024);
    ensure!(
        available_mib >= disk_size_mib.get(),
        "Insufficient space for the USB image on {path}. Need {disk_size_mib} MiB free, \
         have {available_mib} MiB. Free at least {shortfall} MiB on the Nix store filesystem before retrying.",
        path = store.display(),
        shortfall = disk_size_mib.get() - available_mib,
    );
    Ok(())
}

fn execute(command: Request) -> Result<String> {
    match command.operation {
        Operation::BootRequirements { topology } => {
            let inputs = airlock_machine_core::boot::BootInputs::new(crate::state::configuration(
                &topology,
            )?)?;
            let requirements = inputs.requirements()?;
            let guests = requirements
                .guests()
                .iter()
                .map(|guest| GuestRequirements {
                    domain: guest.name(),
                    volumes: guest
                        .volumes()
                        .into_iter()
                        .map(|volume| volume.name().to_owned())
                        .collect(),
                })
                .collect();
            super::cli::reply(BootRequirementsReport {
                schema: "airlock.boot-requirements.v1",
                host_roots: requirements.host_roots(),
                guests,
            })
        }
        Operation::PlanSegments {
            fragments,
            closures,
            registration,
        } => super::cli::reply(super::image_cache::plan(
            &fragments,
            &closures,
            &registration,
        )?),
        Operation::PreparePool {
            root,
            descriptors,
            specs,
            runtime_root,
            cache,
        } => super::cli::reply(super::image_cache::with(cache.as_deref(), || {
            let specs: Vec<prepared::PreparedSpec> = read(&specs)?;
            ensure!(
                !descriptors.try_exists()?,
                "prepared descriptors must not already exist"
            );
            with_image_build(&root, || {
                prepared::prepare_pool(&root, &descriptors, &specs, &runtime_root)
            })
        })?),
        Operation::VerifyOutputs { root, descriptors } => {
            super::cli::reply(prepared::verify_outputs(&root, &descriptors)?)
        }
        Operation::VerifyHandoff {
            topology,
            pool,
            runtime_root,
        } => {
            let inputs = airlock_machine_core::boot::BootInputs::new(crate::state::configuration(
                &topology,
            )?)?;
            super::cli::reply(super::handoff::image(inputs, &pool, &runtime_root)?)
        }
        Operation::VerifyTopology { topology } => {
            let inputs = airlock_machine_core::boot::BootInputs::new(crate::state::configuration(
                &topology,
            )?)?;
            #[derive(Serialize)]
            struct TopologyCheck {
                /// Outcome of validating image boot inputs.
                status: CheckStatus,
                /// Number of domains declared by the validated topology.
                domains: usize,
            }

            super::cli::reply(TopologyCheck {
                status: CheckStatus::Passed,
                domains: inputs.topology().domains.len(),
            })
        }
        Operation::PrepareHost {
            seed,
            output,
            registration,
            system,
            choices,
            cache,
            builder_closure,
        } => super::cli::reply(super::image_cache::with(cache.as_deref(), || {
            let choices = read(&choices)?;
            with_image_build(&output, || {
                prepared::prepare_host(
                    &seed,
                    &output,
                    &registration,
                    &system,
                    &choices,
                    builder_closure.as_deref(),
                )
            })
        })?),
        Operation::InstallHost {
            root,
            recovery_paths,
            recovery_system,
        } => super::progress::phase("Installing recovery and sealing host boot", || {
            super::cli::reply(prepared::install_host(
                &root,
                &recovery_paths,
                &recovery_system,
            )?)
        }),
        Operation::VerifyHost {
            seed,
            topology,
            selection,
        } => super::cli::reply(
            super::VerifiedImageSeed::verify(&seed, selection.decode(&topology)?)?.report(),
        ),
        Operation::AssembleHost {
            seed,
            topology,
            selection,
            disk_size_mib,
            command,
        } => {
            check_image_space(disk_size_mib)?;
            let evidence = super::VerifiedImageSeed::verify(&seed, selection.decode(&topology)?)?;
            super::cli::reply(evidence.assemble(&command[0], &command[1..])?)
        }
        Operation::VerifyPrepared { request: path } => {
            #[derive(Deserialize)]
            struct ArtifactLocation {
                /// Directory where prepared storage evidence may be present.
                artifact: PathBuf,
            }

            let value: Box<serde_json::value::RawValue> = request(&path)?;
            let location: ArtifactLocation = serde_json::from_str(value.get())?;
            if !location.artifact.join("prepared.json").try_exists()? {
                return super::cli::reply(());
            }
            let input: prepared::Verification = serde_json::from_str(value.get())?;
            super::cli::reply(prepared::verify_prepared(&input)?.map(|g| g.number()))
        }
        Operation::InspectPrepared { request: path } => {
            let request: PreparedImageInspection = request(&path)?;
            let descriptor: prepared::PreparedBinding = read(&request.descriptor)?;
            let namespace = super::runtime_namespace(request.domain.as_str());
            ensure!(
                descriptor.identity.domain == namespace
                    && descriptor.pool_root.as_os_str() == request.pool_root.as_os_str()
                    && descriptor.system == request.system
                    && descriptor.root_source == request.root_source
                    && descriptor.kernel_name == request.kernel_name,
                "prepared descriptor differs from inspection request"
            );
            let result = generations::observe_generation(
                &request.physical_pool,
                &request.pool_root,
                &namespace,
                descriptor.identity.generation.get(),
            )?;
            request.check(&result.receipt)?;
            ensure!(
                descriptor.closure_hash.as_str() == result.receipt.closure_hash,
                "prepared closure differs from committed generation"
            );
            super::cli::reply(result)
        }
        Operation::RootDescriptor { source, output } => {
            let descriptor = root::encode(&source, None)?;
            if let Some(output) = output {
                write(&output, &descriptor, 0o644)?;
            }
            super::cli::reply(descriptor)
        }
        Operation::FormatBootEntry {
            entry,
            role,
            system,
            generation,
        } => {
            let formatted = super::presentation::format(
                &fs::read_to_string(&entry)?,
                generation,
                &role,
                &system,
                super::presentation::source(Path::new(&system))?.as_ref(),
            )?;
            atomic(&entry, formatted.as_bytes(), 0o644)?;
            #[derive(Serialize)]
            struct FormattedEntry {
                /// EFI boot entry file written by the command.
                formatted: PathBuf,
            }

            super::cli::reply(FormattedEntry { formatted: entry })
        }
    }
}
