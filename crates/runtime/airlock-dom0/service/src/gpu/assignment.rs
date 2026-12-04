//! Observe Qubes-resolved PCI identity before firmware generation or declared startup.
//! A successful check never attaches devices or overrides Xen's isolation decisions.

use super::{Bdf, Phase, attribute, driver, hex, pci_root};
use crate::setup_config::devices::PciAssignment;
pub(super) use airlock_machine_core::gpu::FirmwareVm as Vm;
use airlock_machine_core::gpu::Inventory;
use airlock_machine_core::model::{BootFlag, GuestPreferences};
use airlock_nix_core::admission::CheckStatus;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Serialize)]
pub(super) struct Selected {
    /// Validated segment-zero PCI address of the assigned AMD display device.
    pub host_bdf: Bdf,
    /// PCI vendor read from this host's current sysfs state.
    pub vendor: u16,
    /// PCI device identifier used to select the firmware image.
    pub device: u16,
    /// Qubes port whose identity must remain unchanged through XML rendering.
    pub port_id: String,
}

pub(super) fn selected(vm: &Vm, slot: u8) -> Result<Selected> {
    ensure!(
        (8..=31).contains(&slot),
        "AMD VFCT guest slot must be between 8 and 31"
    );
    ensure!(
        vm.uuid.len() == 36
            && vm
                .uuid
                .bytes()
                .enumerate()
                .all(|(i, b)| if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }),
        "invalid VM UUID"
    );
    ensure!(vm.virt_mode == "hvm", "AMD VFCT requires an HVM VM");
    ensure!(
        vm.features.video_model == "none",
        "AMD VFCT requires video-model=none"
    );
    ensure!(
        !vm.features.uefi && vm.features.linux_stubdom,
        "AMD VFCT supports SeaBIOS with Linux stubdom only"
    );
    ensure!(
        vm.features.qemu_extra_args.is_empty(),
        "AMD VFCT does not support custom QEMU device arguments"
    );
    ensure!(
        vm.assignments.len() == 1,
        "AMD VFCT requires exactly one required PCI assignment"
    );
    let assignment = &vm.assignments[0];
    ensure!(
        assignment.required && assignment.backend_qid == 0 && assignment.devices.len() == 1,
        "AMD VFCT requires exactly one required PCI device supplied by dom0"
    );
    let device = &assignment.devices[0];
    ensure!(
        !device.port_id.is_empty()
            && device.port_id.len() <= 256
            && !device.port_id.chars().any(char::is_control),
        "invalid Qubes PCI port"
    );

    let path = pci_root().join(device.host_bdf.to_string());
    let vendor = attribute(&path.join("vendor"))?;
    let id = attribute(&path.join("device"))?;
    ensure!(
        vendor == 0x1002 && attribute(&path.join("class"))? >> 16 == 3,
        "assigned device is not an AMD display controller"
    );
    ensure!(
        driver(&path.join("driver"))? == "pciback",
        "AMD GPU must already be reserved to pciback at host boot"
    );
    Ok(Selected {
        host_bdf: device.host_bdf,
        vendor: vendor.try_into()?,
        device: id.try_into()?,
        port_id: device.port_id.clone(),
    })
}

/// Declared PCI selection for the physical GUI profile.
#[derive(Clone, Deserialize)]
pub struct Selection {
    /// A disabled physical-GPU profile must not inherit a stale assignment.
    #[serde(default = "enabled")]
    pub enable: bool,
    /// Selected physical address; absent only for a disabled profile.
    pub bdf: Option<Bdf>,
    /// Qubes' topology port; distinct from a PCI bus/device/function address.
    pub port: Option<String>,
    /// Configured PCI vendor identifier, expressed in hexadecimal.
    pub vendor: Option<String>,
    /// Configured PCI device identifier, expressed in hexadecimal.
    device: Option<String>,
}

fn enabled() -> bool {
    true
}

/// Only the declared GUI settings are relevant to this physical assignment check.
#[derive(Deserialize)]
struct GuiTopology {
    // Select the GUI VM without interpreting unrelated guests' topology.
    domains: GuiDomainSelection,
}

#[derive(Deserialize)]
struct GuiDomainSelection {
    // The only guest authorized to hold the selected GPU.
    #[serde(rename = "sys-gui")]
    gui: GuiDomain,
}

#[derive(Deserialize)]
struct GuiDomain {
    // Explicit PCI declarations shared with setup reconciliation.
    devices: GuiDevices,
    // Qubes properties that determine boot mode and startup timing.
    prefs: GuiPreferences,
    // Effective display-model intent before the VM starts.
    features: GuiFeatures,
}

#[derive(Deserialize)]
struct GuiDevices {
    // The hardware gate requires exactly one declared device.
    pci: Vec<PciAssignment>,
}

#[derive(Deserialize)]
struct GuiPreferences {
    // The shared boot preference preserves absent and explicitly reset settings.
    #[serde(flatten)]
    boot: GuestPreferences,
    // VM virtualization mode required by the physical GPU profile.
    virt_mode: String,
}

#[derive(Deserialize)]
struct GuiFeatures {
    // Upstream emulated display setting. A passthrough profile uses none.
    #[serde(rename = "video-model")]
    video_model: String,
}

/// Result of checking the selected GPU against the physical and Qubes observations.
#[derive(Serialize)]
pub struct CheckReport {
    /// Version of the GPU assignment check reply.
    schema: &'static str,
    /// Lifecycle phase checked by the policy.
    phase: Phase,
    /// Whether the observed assignment satisfied the requested phase.
    status: CheckStatus,
    /// Observations specific to the check outcome.
    #[serde(flatten)]
    outcome: CheckOutcome,
}

#[derive(Serialize)]
#[serde(untagged)]
enum CheckOutcome {
    Disabled {
        /// Physical ownership is disabled for the selected profile.
        enabled: bool,
    },
    Enabled {
        /// Hardware identity resolved by Qubes and verified against sysfs.
        bdf: Bdf,
        /// Qubes port resolving to the selected hardware.
        port: String,
        /// Whether bootstrap already persisted the required assignment.
        persistent_assignment: bool,
        /// Whether sys-gui was observed running.
        running: bool,
    },
    #[cfg(feature = "qubes")]
    Failed {
        /// Diagnostic for the failed check.
        error: String,
    },
}

impl CheckReport {
    fn passed(phase: Phase, outcome: CheckOutcome) -> Self {
        Self {
            schema: "airlock.gui-gpu-check.v1",
            phase,
            status: CheckStatus::Passed,
            outcome,
        }
    }

    #[cfg(feature = "qubes")]
    pub(super) fn failed(phase: Phase, error: String) -> Self {
        Self {
            schema: "airlock.gui-gpu-check.v1",
            phase,
            status: CheckStatus::Failed,
            outcome: CheckOutcome::Failed { error },
        }
    }
}

/// Check whether the observed physical assignment satisfies the requested lifecycle phase.
pub fn check(
    selection: &Selection,
    topology: &Value,
    inventory: &Inventory,
    phase: Phase,
) -> Result<CheckReport> {
    if !selection.enable {
        ensure!(
            phase != Phase::Start,
            "physical sys-gui GPU ownership is disabled in this profile"
        );
        ensure!(inventory.domains.iter().all(|d| d.name!="sys-gui" || (d.assignments.is_empty() && d.attached.is_empty())),"physical sys-gui PCI state remains from another profile");
        return Ok(CheckReport::passed(
            phase,
            CheckOutcome::Disabled { enabled: false },
        ));
    }
    let bdf = selection.bdf.context("missing selected GPU address")?;
    let port = selection.port.as_ref().context("missing Qubes GPU port")?;
    ensure!(
        !port.is_empty() && port.len() <= 256 && !port.chars().any(char::is_control),
        "invalid Qubes GPU port"
    );
    let path = pci_root().join(bdf.to_string());
    ensure!(
        path.is_dir(),
        "selected GPU {bdf} is missing; review machine configuration"
    );
    for (field, expected) in [("vendor", &selection.vendor), ("device", &selection.device)] {
        ensure!(
            attribute(&path.join(field))?
                == hex(expected
                    .as_ref()
                    .context("missing selected hardware identifier")?)?,
            "GPU {bdf} {field} mismatch"
        );
    }
    ensure!(
        attribute(&path.join("class"))? >> 16 == 3,
        "selected PCI device is not a display controller"
    );
    ensure!(
        driver(&path.join("driver"))? == "pciback",
        "GPU {bdf} is not reserved to pciback"
    );
    ensure!(
        inventory.resolved == Some(bdf),
        "Qubes port dom0:{port} does not resolve to selected GPU {bdf}"
    );

    let domain = GuiTopology::deserialize(topology)?.domains.gui;
    ensure!(
        matches!(domain.devices.pci.as_slice(), [assignment] if assignment.is_required_dom0_port(port)),
        "sys-gui topology does not contain exactly the selected required GPU assignment"
    );
    ensure!(
        matches!(
            domain.prefs.boot.autostart,
            None | Some(BootFlag::Boolean(false))
        ) && domain.prefs.virt_mode == "hvm"
            && domain.features.video_model == "none",
        "sys-gui topology must use HVM, video-model=none and autostart=false"
    );

    let mut assigned = false;
    let mut running = false;
    let mut names = std::collections::BTreeSet::new();
    for vm in &inventory.domains {
        ensure!(names.insert(&vm.name), "duplicate domain in GPU inventory");
        if vm.name != "sys-gui" {
            ensure!(
                !vm.assignments
                    .iter()
                    .chain(&vm.attached)
                    .any(|item| item.backend == "dom0" && (item.port == *port || item.port == "*")),
                "selected GPU already assigned/attached to {}",
                vm.name
            );
            continue;
        }
        running = vm.running;
        ensure!(
            vm.attached.iter().all(|i| i.backend == "dom0"
                && i.port == *port
                && i.options.as_object().is_some_and(serde_json::Map::is_empty)),
            "sys-gui has conflicting attached PCI devices/options"
        );
        ensure!(
            vm.assignments.iter().all(|i| i.backend == "dom0"
                && i.port == *port
                && i.mode.as_deref() == Some("required")
                && i.device_id.as_deref() == Some("*")
                && i.options.as_object().is_some_and(serde_json::Map::is_empty)),
            "sys-gui has a conflicting PCI assignment; refusing to replace it automatically"
        );
        ensure!(
            vm.assignments.len() <= 1,
            "sys-gui has multiple PCI assignments"
        );
        assigned = vm.assignments.len() == 1;
        ensure!(
            !running || assigned,
            "sys-gui is running without the declared persistent assignment"
        );
    }
    ensure!(
        phase != Phase::Start || assigned,
        "bootstrap has not persisted the required sys-gui GPU assignment"
    );
    Ok(CheckReport::passed(
        phase,
        CheckOutcome::Enabled {
            bdf,
            port: port.clone(),
            persistent_assignment: assigned,
            running,
        },
    ))
}
