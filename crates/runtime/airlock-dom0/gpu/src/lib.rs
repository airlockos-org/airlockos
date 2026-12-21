//! A passed-through GPU belongs to a VM while dom0 validates its assignment and firmware.
//! These operations preserve Qubes lifecycle control and never reset or reassign PCI devices.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

use airlock_dom0_state as state;
use airlock_machine_core::model;

mod assignment;

mod firmware;

mod framebuffer;

mod xml;

mod preflight;

pub use firmware::{Manifest as FirmwareEvidence, Prepared as PreparedFirmware};

use airlock_machine_core::gpu::{FirmwareVm, Inventory, PciAddress as Bdf};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

pub use assignment::{CheckReport, GuiTopology, Selection, check as check_assignment};

/// Stage at which the physical GPU assignment is checked.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, ValueEnum, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Check the inputs before requiring a persisted assignment.
    Bootstrap,
    /// Require the persisted assignment before allowing startup.
    Start,
}

/// Host GPU command selected by the service CLI.
#[derive(Args)]
pub struct Request {
    // Host-side GPU operation selected by Nix units or the Qubes extension.
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Inspect the lab AMD GPU without changing driver ownership or reset state.
    Preflight,
    /// Validate and optionally extract one GPU's firmware without PCI writes.
    Firmware(firmware::Args),
    /// Check physical ownership against declarative topology without changing it.
    #[cfg(feature = "qubes")]
    Check {
        // Reviewed GPU selection installed by Nix.
        #[arg(long, default_value = "/etc/airlock/gui-gpu.json")]
        config: PathBuf,
        // Whole-machine topology whose sys-gui assignment must match.
        #[arg(long, default_value = "/etc/airlock/qubes-topology.json")]
        topology: PathBuf,
        // Startup requires the persistent assignment created during bootstrap.
        #[arg(long, value_enum, default_value = "bootstrap")]
        phase: Phase,
    },
    /// Release only the selected sole GPU's firmware framebuffer before VM startup.
    Framebuffer {
        // Exact segment-zero display device selected by Nix.
        #[arg(long)]
        gpu: Bdf,
        // Durable handoff evidence, also printed on stdout.
        #[arg(long)]
        report: PathBuf,
    },
    #[command(hide = true)]
    Qubes,
}

fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| default.into())
}

fn pci_root() -> PathBuf {
    path("AIRLOCK_GPU_PCI", "/sys/bus/pci/devices")
}

fn hex(text: &str) -> Result<u32> {
    let text = text.trim();
    let text = text.strip_prefix("0x").unwrap_or(text);
    ensure!(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid hexadecimal hardware identifier"
    );
    Ok(u32::from_str_radix(text, 16)?)
}

fn attribute(path: &Path) -> Result<u32> {
    hex(&fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
}

fn driver(path: &Path) -> Result<String> {
    // sysfs driver links may disappear concurrently; canonicalization must not
    // accept an unavailable or invented target as evidence of driver ownership.
    Ok(fs::canonicalize(path)?
        .file_name()
        .context("driver has no name")?
        .to_str()
        .context("non-UTF-8 driver")?
        .into())
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Hook {
    Settings {
        // VM whose reviewed firmware configuration is being resolved by Rust.
        name: GuestName,
    },
    Hotplug {
        // Qubes VM receiving an upstream PCI pre-attach or pre-detach event.
        name: GuestName,
        // Runtime state observed through Qubes at the lifecycle boundary.
        running: bool,
    },
    Validate {
        // Live Qubes properties collected without side effects by the extension.
        vm: assignment::Vm,
        // Explicit bus-zero PCI slot from the Nix configuration.
        slot: u8,
    },
    Prepare {
        // Current assignment, revalidated before creating machine-local firmware.
        vm: assignment::Vm,
        // Destination slot shared by VFCT and libvirt XML.
        slot: u8,
    },
    Render {
        // Fresh Qubes snapshot to reject assignment changes after preparation.
        vm: assignment::Vm,
        // Current configured destination slot.
        slot: u8,
        // Exact artifact produced for this startup attempt.
        report: Option<firmware::Prepared>,
        // Existing upstream XML whose security flags and devices are preserved.
        xml: String,
    },
    Verify {
        // Fresh Qubes properties at the last gate before native VM creation.
        vm: assignment::Vm,
        // Current configured destination slot, checked again after XML conversion.
        slot: u8,
        // Exact prepared artifact whose address/path must survive conversion.
        report: firmware::Prepared,
        // libvirt's xen-xl output, checked before VM creation proceeds.
        native: String,
    },
    Check {
        // Declarative hardware identity; it does not authorize changing ownership.
        selection: assignment::Selection,
        // Topology containing the sole required sys-gui GPU assignment.
        topology: Option<GuiTopology>,
        // Read-only Qubes inventory from the adapter.
        inventory: Inventory,
        // Required persistence differs before and after initial setup.
        phase: Phase,
    },
}

/// Results of typed Qubes GPU lifecycle requests.
#[derive(Serialize)]
#[serde(untagged)]
enum HookReply {
    /// Current optional firmware configuration.
    Settings(Option<FirmwareSettings>),
    /// Selected hardware has been checked.
    Selected(assignment::Selected),
    /// Firmware files prepared for one start.
    Prepared(Box<PreparedFirmware>),
    /// Native XML with its firmware reference.
    Rendered(String),
    /// Result of checking physical assignment.
    Checked(CheckReport),
    /// A request that succeeds without returning a payload.
    Done,
}

fn execute_hook(request: Hook) -> Result<HookReply> {
    match request {
        Hook::Settings { name } => Ok(HookReply::Settings(firmware_settings(&name)?)),
        Hook::Hotplug { name, running } => {
            check_hotplug(&name, running)?;
            Ok(HookReply::Done)
        }
        Hook::Validate { vm, slot } => Ok(HookReply::Selected(assignment::selected(&vm, slot)?)),
        Hook::Prepare { vm, slot } => {
            Ok(HookReply::Prepared(Box::new(prepare_firmware(&vm, slot)?)))
        }
        Hook::Render {
            vm,
            slot,
            report,
            xml,
        } => {
            let report = report.context("AMD VFCT is not prepared; start the VM through Qubes")?;
            Ok(HookReply::Rendered(render_firmware(
                &vm, slot, &report, &xml,
            )?))
        }
        Hook::Verify {
            vm,
            slot,
            report,
            native,
        } => {
            verify_firmware(&vm, slot, &report, &native)?;
            Ok(HookReply::Done)
        }
        Hook::Check {
            selection,
            topology,
            inventory,
            phase,
        } => Ok(HookReply::Checked(check_assignment(
            &selection,
            topology.as_ref(),
            &inventory,
            phase,
        )?)),
    }
}

/// Firmware slot selected by the installed configuration for one Qubes VM.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareSettings {
    // Bus-zero slot shared by the filtered firmware and libvirt XML.
    #[serde(rename = "guestSlot", deserialize_with = "firmware_slot")]
    slot: u8,
}

impl FirmwareSettings {
    /// Borrow the configured slot number already checked by the settings reader.
    pub fn slot(&self) -> u8 {
        self.slot
    }
}

fn firmware_slot<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<u8, D::Error> {
    let slot = u8::deserialize(decoder)?;
    if (8..=31).contains(&slot) {
        Ok(slot)
    } else {
        Err(serde::de::Error::custom(
            "AMD VFCT VM slot must be between 8 and 31",
        ))
    }
}

/// Resolve optional firmware configuration and reject malformed configured slots.
pub fn firmware_settings(name: &GuestName) -> Result<Option<FirmwareSettings>> {
    let path = path("AIRLOCK_AMD_VBIOS_CONFIG", "/etc/airlock/amd-vbios.json");
    if !path.try_exists()? {
        return Ok(None);
    }

    let bytes = bounded(&path, 1024 * 1024)?;
    #[derive(Deserialize)]
    struct Configuration {
        // Per-VM configured slots emitted by NixOS hardware configuration.
        domains: BTreeMap<GuestName, FirmwareSettings>,
    }

    let mut config: Configuration = airlock_nix_core::state::parse_json(&bytes, &path)?;
    Ok(config.domains.remove(name))
}

/// Refuse live changes to firmware-bound GPU assignments.
pub fn check_hotplug(name: &GuestName, running: bool) -> Result<()> {
    ensure!(
        !running || firmware_settings(name)?.is_none(),
        "AMD VFCT GPU hotplug is unsupported; firmware is prepared at VM startup"
    );
    Ok(())
}

/// Check startup eligibility using the current template-aware Qubes observation.
pub fn validate_startup(vm: &FirmwareVm, slot: u8) -> Result<()> {
    assignment::selected(vm, slot)?;
    Ok(())
}

/// Prepare the firmware wrapper for this assignment and startup slot.
pub fn prepare_firmware(vm: &FirmwareVm, slot: u8) -> Result<PreparedFirmware> {
    firmware::prepare_start(vm, slot)
}

/// Revalidate the prepared artifact and write its reference into upstream XML.
pub fn render_firmware(
    vm: &FirmwareVm,
    slot: u8,
    report: &PreparedFirmware,
    xml: &str,
) -> Result<String> {
    report.current(vm, slot)?;
    self::xml::inject(xml, report)
}

/// Check that the native launch configuration preserves the verified firmware binding.
pub fn verify_firmware(
    vm: &FirmwareVm,
    slot: u8,
    report: &PreparedFirmware,
    native: &str,
) -> Result<()> {
    report.current(vm, slot)?;
    xml::verify(native, report)
}

/// Run one checked GPU operation and emit its result.
pub fn execute(request: Request) -> Result<()> {
    let reply = match request.action {
        Action::Preflight => {
            let report = preflight::inspect()?;
            println!("{}", serde_json::to_string(&report)?);
            ensure!(
                report.assignment_gate_passed,
                "GPU preflight refused assignment"
            );
            return Ok(());
        }
        Action::Firmware(args) => serde_json::to_string(&firmware::execute(args)?)?,
        Action::Qubes => serde_json::to_string(&execute_hook(state::read_request(
            std::io::stdin().lock(),
        )?)?)?,
        #[cfg(feature = "qubes")]
        Action::Check {
            config,
            topology,
            phase,
        } => {
            let result = (|| -> Result<CheckReport> {
                let selection: assignment::Selection = crate::state::configuration(&config)?;
                let topology = if selection.enable {
                    Some(crate::state::configuration(&topology)?)
                } else {
                    let _: serde::de::IgnoredAny = crate::state::configuration(&topology)?;
                    None
                };
                let port = selection
                    .port
                    .as_deref()
                    .filter(|_| selection.enable)
                    .unwrap_or("");
                let inventory = airlock_qubes::gpu::inventory(port)?;
                check_assignment(&selection, topology.as_ref(), &inventory, phase)
            })();
            if let Err(error) = &result {
                println!(
                    "{}",
                    serde_json::to_string(&CheckReport::failed(phase, format!("{error:#}")))?
                );
            }
            serde_json::to_string(&result?)?
        }
        Action::Framebuffer { gpu, report } => {
            let lock_root = path("AIRLOCK_GPU_RUNTIME", "/run/airlock/gpu");
            crate::state::directory(&lock_root)?;
            let locks = airlock_nix_core::state::StateStore::initialize(&lock_root)?;
            let _lock = locks.try_operation(
                &"framebuffer".parse()?,
                airlock_nix_core::state::OperationOwner::new(
                    "airlock-dom0-service GPU handoff".into(),
                    format!("release the firmware framebuffer for {gpu} before VM startup"),
                    airlock_nix_core::state::OperationKind::Maintenance,
                )?,
            )?;

            crate::model::absolute(
                report
                    .to_str()
                    .context("non-UTF-8 framebuffer report path")?,
            )?;
            crate::state::directory(report.parent().context("report needs a parent directory")?)?;
            let address = gpu.to_string();
            crate::state::save(&report, &framebuffer::Outcome::Preparing { gpu }.report())?;

            let result = framebuffer::release(&path("AIRLOCK_GPU_SYSFS", "/sys"), &address);
            let failure;
            let outcome = match &result {
                Ok(outcome) => outcome,
                Err(error) => {
                    failure = framebuffer::Outcome::Failed {
                        error: format!("{error:#}"),
                    };
                    &failure
                }
            };
            let document = outcome.report();
            crate::state::save(&report, &document)?;
            println!("{}", serde_json::to_string(&document)?);
            result?;
            return Ok(());
        }
    };
    println!("{reply}");
    Ok(())
}

fn bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = fs::File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    ensure!(
        file.metadata()?.is_file(),
        "GPU firmware input must be a regular file"
    );
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "GPU input exceeds size limit");
    Ok(bytes)
}
