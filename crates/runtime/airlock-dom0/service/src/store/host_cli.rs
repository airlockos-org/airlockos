//! Native host-store entry points used during deployment, recovery and early boot.
//! Boot installation runs in a private mount namespace; approval never implies an immediate reboot.

use super::{HostReceipt, boot_artifacts, fs::*, host, host_boot, host_install, host_machine};
use crate::model::{GenerationId, StorePath};
use airlock_nix_core::identity::LockHash;
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Shape of simple host-store command acknowledgments.
#[derive(Serialize)]
#[serde(untagged)]
enum HostReply {
    Labeled {
        /// Whether host partition labeling finished.
        labeled: bool,
    },
    BootSystem {
        /// System referenced by the running kernel command line.
        system: String,
    },
    Mounted {
        /// Whether the selected writable overlay was attached.
        mounted: bool,
    },
    Installed {
        /// System for which the boot entry was installed.
        installed: String,
    },
    Sealed {
        /// Whether the boot selection was sealed.
        sealed: bool,
    },
    Bound {
        /// Running host whose baseline checkpoint was saved.
        bound: String,
    },
    Checkpoint {
        /// Outcome when the existing binding remains in place.
        checkpoint: &'static str,
        /// Current host store system.
        system: StorePath,
    },
}

#[derive(Serialize)]
struct CapacityReport {
    /// Host-store status protocol.
    schema: &'static str,
    /// Total allocated bytes under the pool.
    pool_allocated_bytes: u64,
    /// Bytes allocated in the writable overlay.
    upper_allocated_bytes: u64,
    /// Bytes retained with per-generation host state.
    generation_state_allocated_bytes: u64,
    /// Bytes allocated to the independent recovery store.
    recovery_allocated_bytes: u64,
}

/// Parsed store request, validated by the application's single command parser.
#[derive(Args)]
pub(crate) struct Request {
    // Selected pool for offline inspection or recovery; live publication uses the installed pool.
    #[arg(long, global = true, default_value = "/var/lib/airlock/closure-store")]
    pool_root: PathBuf,
    // EFI partition containing the entries being inspected or selected.
    #[arg(long = "efi-directory", global = true, default_value = "/boot")]
    efi_directory: PathBuf,
    // Avoid firmware-variable access when editing an offline image.
    #[arg(long, global = true)]
    offline: bool,
    /// Optional checked identity, mandatory together on deployment-issued requests.
    #[command(flatten)]
    expected: Expected,
    // Host store operation; no command implicitly reboots the machine.
    #[command(subcommand)]
    operation: Operation,
}

/// Explicit administrative calls may omit identity; deployment requests carry all three values.
#[derive(Args)]
struct Expected {
    // Candidate system carried by the verified request, including commands without a positional target.
    #[arg(long, global = true, requires_all = ["expected_generation", "expected_record"])]
    expected_system: Option<StorePath>,
    // Positive host generation checked by the coordinator.
    #[arg(long, global = true, requires_all = ["expected_system", "expected_record"])]
    expected_generation: Option<GenerationId>,
    // Complete host-record digest, not merely its software path.
    #[arg(long, global = true, requires_all = ["expected_system", "expected_generation"])]
    expected_record: Option<LockHash>,
}

impl Expected {
    /// Revalidate under the pool lock before the first requested mutation.
    fn check(&self, pool: &Path, system: Option<&str>) -> Result<()> {
        if let Some(expected) = &self.expected_system {
            self.target(pool, system.unwrap_or(expected.as_str()))?;
        }
        Ok(())
    }

    /// Return the authenticated target under the pool lock and preserve it through the write.
    fn target(&self, pool: &Path, system: &str) -> Result<host::ValidatedHost> {
        let expected = self.observation()?;
        ensure!(
            expected
                .as_ref()
                .is_none_or(|expected| expected.system == system),
            "expected host target differs"
        );
        let target = host::validate(pool, pool, system, false)?;
        if let Some(expected) = expected {
            ensure!(
                airlock_deployment_core::host::same_observation(&expected, &target.observation()?),
                "host generation changed after validation"
            );
        }
        Ok(target)
    }

    /// Decode the complete checked handoff or retain explicit administrative absence.
    fn observation(&self) -> Result<Option<airlock_deployment_core::host::Observation>> {
        self.expected_system
            .as_ref()
            .map(|system| {
                Ok(airlock_deployment_core::host::Observation {
                    system: system.as_str().into(),
                    generation: self
                        .expected_generation
                        .context("missing expected generation")?
                        .to_string(),
                    record: self
                        .expected_record
                        .as_ref()
                        .context("missing expected record")?
                        .to_string(),
                })
            })
            .transpose()
    }
}

#[derive(Subcommand)]
enum Operation {
    Validate {
        // Exact admitted system to authenticate.
        system: String,
    },
    Publish {
        // Built host system whose live closure and writable additions are frozen.
        system: String,
    },
    Select {
        // Installed and verified boot choice to select without rebooting.
        system: String,
        /// Promote only this checked deployment binding before switching the loader.
        #[arg(long, requires = "expected_system")]
        binding: Option<LockHash>,
    },
    Retire {
        // Inactive host boot choice whose retention may be released.
        system: String,
    },
    BootSystem {
        // Kernel command line to inspect; defaults to the currently booted machine.
        #[arg(long)]
        cmdline: Option<String>,
    },
    ProtectBoot,
    SealBoot {
        // Preserve the already selected loader default during preparation.
        #[arg(long)]
        keep_default: bool,
    },
    Recover {
        // Previously retained boot choice to select from independent recovery.
        system: String,
    },
    CheckpointMachine,
    BindMachine {
        // Host system to bind to the current committed machine selection.
        system: String,
        /// Leave the active boot binding intact until the coordinator acknowledges this snapshot.
        #[arg(long, requires = "expected_system")]
        pending: bool,
    },
    InstallBoot {
        // Host system whose upstream boot installation must be isolated.
        system: String,
    },
    InstallBootIsolated {
        // Host system to install after entering a private mount namespace.
        system: String,
        // Only the explicit administrative parent may omit checked generation evidence.
        #[arg(long, conflicts_with = "expected_system")]
        administrative: bool,
    },
    Assemble {
        // Real root mounted by initramfs before stage two starts.
        #[arg(long, default_value = "/sysroot")]
        sysroot: PathBuf,
    },
    MountOverlay {
        // Root used by this dedicated chrooted mount child.
        #[arg(long, default_value = "/sysroot")]
        sysroot: PathBuf,
    },
    BootLabels {
        /// EFI filesystem containing upstream loader entries.
        #[arg(long)]
        esp: PathBuf,
        /// Optional already configured native boot-menu command.
        #[arg(long)]
        menu: Option<PathBuf>,
    },
    BootMenu {
        // Validate menu identity and report intended choices without modifying files or profiles.
        #[arg(long)]
        dry_run: bool,
        // EFI system partition containing native and retained loader entries.
        #[arg(long)]
        esp: PathBuf,
        // Physical store used to read the currently available source markers.
        #[arg(long, default_value = "/nix/store")]
        store_root: PathBuf,
        // Optional profile pin protecting the current independent recovery system.
        #[arg(long)]
        recovery_profile: Option<PathBuf>,
        // Nix profile tool supplied by the configured host package set.
        #[arg(long, default_value = "nix-env")]
        nix_env: String,
    },
    Status,
}

pub(super) fn run(command: Request) -> Result<String> {
    let pool = command.pool_root.as_path();
    let firmware = !command.offline;
    let storage = Path::new(host::HOST);
    let machine = Path::new(host::MACHINE);
    let esp = command.efi_directory.as_path();
    if command.expected.expected_system.is_some() {
        ensure!(
            matches!(
                command.operation,
                Operation::Select { .. }
                    | Operation::BindMachine { .. }
                    | Operation::InstallBoot { .. }
                    | Operation::InstallBootIsolated { .. }
                    | Operation::SealBoot { .. }
            ),
            "host operation does not consume an expected generation"
        );
    }
    match command.operation {
        Operation::BootLabels { esp, menu } => {
            label_entries(&esp)?;
            if let Some(menu) = menu {
                ensure!(
                    std::process::Command::new(menu).status()?.success(),
                    "boot menu publication failed"
                );
            }
            super::cli::reply(HostReply::Labeled { labeled: true })
        }
        Operation::BootSystem { cmdline } => {
            let cmdline = match cmdline {
                Some(cmdline) => cmdline,
                None => fs::read_to_string("/proc/cmdline")?,
            };
            super::cli::reply(HostReply::BootSystem {
                system: host_boot::boot_system(&cmdline)?,
            })
        }
        Operation::BootMenu {
            dry_run,
            esp,
            store_root,
            recovery_profile,
            nix_env,
        } => super::cli::reply(super::presentation::configure_menu(
            &esp,
            &store_root,
            recovery_profile.as_deref(),
            &nix_env,
            firmware,
            dry_run,
        )?),
        Operation::Assemble { sysroot } => {
            let result = host_boot::assemble(&sysroot, &fs::read_to_string("/proc/cmdline")?);
            if let Err(error) = &result {
                host_boot::report_failure(&sysroot, error);
            }
            super::cli::reply(result?)
        }
        Operation::MountOverlay { sysroot } => {
            host_boot::mount_overlay(&sysroot)?;
            super::cli::reply(HostReply::Mounted { mounted: true })
        }
        Operation::InstallBoot { system } => {
            entry(&system)?;
            command_process(&system, &command.expected, pool, esp, command.offline)?;
            super::cli::reply(HostReply::Installed {
                installed: system.to_string(),
            })
        }
        Operation::InstallBootIsolated {
            system,
            administrative,
        } => {
            ensure!(
                command.expected.expected_system.is_some() || administrative,
                "isolated boot installation requires a checked generation or explicit administration"
            );
            // The child owns the pool lock throughout validation and boot installation.
            // The parent must not hold it while waiting for this isolated process.
            let _lock = if command.expected.expected_system.is_some() {
                ensure_pool(pool)?;
                Some(PoolLock::acquire(&pool.join("admission.lock"))?)
            } else {
                None
            };
            command.expected.check(pool, Some(&system))?;
            host_install::install(
                &system,
                Path::new("/nix/var/nix/profiles"),
                &esp.join("loader"),
                pool,
            )?;
            super::cli::reply(HostReply::Installed {
                installed: system.to_string(),
            })
        }
        Operation::Publish { system } => {
            ensure!(
                pool == Path::new(host::POOL),
                "live publication requires the installed pool"
            );
            super::cli::reply(host::publish_live(&system)?)
        }
        Operation::Status => super::cli::reply(CapacityReport {
            schema: "airlock.host-store.status.v1",
            pool_allocated_bytes: host::allocated(pool)?,
            upper_allocated_bytes: host::allocated(&storage.join("active/upper"))?,
            generation_state_allocated_bytes: host::allocated(&storage.join("generations"))?,
            recovery_allocated_bytes: host::allocated(Path::new(
                "/var/lib/airlock/recovery-store",
            ))?,
        }),
        operation => {
            ensure_pool(pool)?;
            let _lock = PoolLock::acquire(&pool.join("admission.lock"))?;
            match operation {
                Operation::Validate { system } => {
                    super::cli::reply(host::validate(pool, pool, &system, false)?)
                }
                Operation::Select { system, binding } => {
                    let record = command.expected.target(pool, &system)?;
                    super::cli::reply(host::select_record(
                        pool,
                        esp,
                        record,
                        firmware,
                        |record| {
                            if let Some(digest) = binding {
                                let target = host_machine::promote(
                                    storage,
                                    machine,
                                    record.receipt(),
                                    &digest,
                                )?;
                                ensure!(
                                    target == record.receipt().system.as_str(),
                                    "published boot target differs"
                                );
                            }
                            Ok(())
                        },
                    )?)
                }
                Operation::Retire { system } => {
                    super::cli::reply(host::retire(pool, esp, &system)?)
                }
                Operation::Recover { system } => {
                    ensure!(
                        Path::new("/etc/airlock/pool-recovery").is_file(),
                        "recover is available only in independent recovery"
                    );
                    super::cli::reply(host::select(pool, esp, &system, firmware)?)
                }
                Operation::ProtectBoot => {
                    let running: HostReceipt = read(&pool.join("host/running.json"))?;
                    super::cli::reply(host::select(pool, esp, running.system.as_str(), firmware)?)
                }
                Operation::SealBoot { keep_default } => {
                    command.expected.check(pool, None)?;
                    boot_artifacts::seal(pool, esp, keep_default, firmware)?;
                    super::cli::reply(HostReply::Sealed { sealed: true })
                }
                Operation::BindMachine { system, pending } => {
                    let record = command.expected.target(pool, &system)?;
                    super::cli::reply(host_machine::save(
                        pool, storage, machine, &record, pending,
                    )?)
                }
                Operation::CheckpointMachine => {
                    let raw: HostReceipt = read(&pool.join("host/running.json"))?;
                    let checked = host::validate(pool, pool, raw.system.as_str(), false)?;
                    let record = checked.receipt();
                    let selection = crate::state::optional::<crate::model::Selection>(
                        &machine.join("selection.json"),
                    )?;
                    let same_host = if let Some(selection) = selection {
                        let manifest: crate::model::Manifest =
                            read(&selection.release.as_path().join("release.json"))?;
                        manifest.host == record.system
                    } else {
                        true
                    };
                    if !same_host || !host_machine::checkpoint(pool, storage, machine, &checked)? {
                        host_machine::require_baseline(storage, machine, record)?;
                        return super::cli::reply(HostReply::Checkpoint {
                            checkpoint: "unchanged",
                            system: record.system.clone(),
                        });
                    }
                    super::cli::reply(HostReply::Bound {
                        bound: record.system.to_string(),
                    })
                }
                _ => unreachable!("handled before acquiring pool lock"),
            }
        }
    }
}

fn command_process(
    system: &str,
    expected: &Expected,
    pool: &Path,
    esp: &Path,
    offline: bool,
) -> Result<()> {
    let service = std::env::current_exe()?;
    let observation = expected.observation()?;
    let arguments = airlock_deployment_core::host::isolated_arguments(
        system,
        service.to_str().context("invalid service path")?,
        pool.to_str().context("invalid pool path")?,
        esp.to_str().context("invalid EFI path")?,
        offline,
        observation.as_ref(),
    )
    .context("isolated host target differs from checked generation")?;
    command(
        "unshare",
        &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    Ok(())
}

/// Preserve Xen titles and mark independent NixOS recovery entries during boot installation.
fn label_entries(esp: &Path) -> Result<()> {
    let directory = esp.join("loader/entries");
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut matched = false;
    let mut published = false;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".conf")
            || !(name.starts_with("xen-") || name.starts_with("nixos-"))
            || !entry.file_type()?.is_file()
        {
            continue;
        }
        matched = true;
        let path = entry.path();
        let original = fs::read_to_string(&path)?;
        let mut changed = String::new();
        for line in original.split_inclusive('\n') {
            if let Some(title) = line.strip_prefix("title ") {
                let newline = title.ends_with('\n');
                let title = title
                    .trim_end_matches('\n')
                    .replace(" (Recovery: without Xen)", "");
                changed.push_str("title ");
                changed.push_str(&title);
                if name.starts_with("nixos-") {
                    changed.push_str(" (Recovery: without Xen)");
                }
                if newline {
                    changed.push('\n');
                }
            } else {
                changed.push_str(line);
            }
        }
        if changed != original {
            let mode = entry.metadata()?.permissions().mode() & 0o777;
            atomic(&path, changed.as_bytes(), mode)?;
            published = true;
        }
    }

    // A retry can see an earlier rename whose directory sync failed. Any successful
    // replacement in this pass already synced the shared entries directory.
    if matched && !published {
        sync_dir(&directory)
            .context("boot labels are visible but directory durability is unconfirmed")?;
    }
    Ok(())
}
