//! Observations shared by the Qubes GPU adapter and firmware policy.
//! A decoded record supplies device identity, while the receiver checks assignment authority.

use airlock_nix_core::identity::GuestName;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fmt, str::FromStr};

/// Segment-zero PCI address; parsing excludes traversal and unsupported device numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PciAddress {
    // PCI bus within segment zero.
    bus: u8,
    // Device number within a bus, at most 31.
    device: u8,
    // Function number within a device, at most seven.
    function: u8,
}

impl PciAddress {
    /// Construct a segment-zero address from checked bus, device and function numbers.
    pub fn new(bus: u8, device: u8, function: u8) -> Result<Self> {
        ensure!(
            device <= 31 && function <= 7,
            "PCI device/function outside supported bounds"
        );
        Ok(Self {
            bus,
            device,
            function,
        })
    }

    /// Return bus, device and function in the order used by Xen and ACPI tables.
    pub fn components(self) -> (u8, u8, u8) {
        (self.bus, self.device, self.function)
    }
}

impl FromStr for PciAddress {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let b = text.as_bytes();
        ensure!(
            b.len() == 12 && &b[..5] == b"0000:" && b[7] == b':' && b[10] == b'.',
            "BDF must be a segment-zero address such as 0000:04:00.0"
        );
        ensure!(
            [5, 6, 8, 9, 11].iter().all(|i| b[*i].is_ascii_hexdigit()),
            "invalid PCI address"
        );
        Self::new(
            u8::from_str_radix(&text[5..7], 16)?,
            u8::from_str_radix(&text[8..10], 16)?,
            u8::from_str_radix(&text[11..12], 16)?,
        )
    }
}

impl TryFrom<String> for PciAddress {
    type Error = anyhow::Error;

    fn try_from(value: String) -> Result<Self> {
        value.parse()
    }
}

impl From<PciAddress> for String {
    fn from(value: PciAddress) -> Self {
        value.to_string()
    }
}

impl fmt::Display for PciAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "0000:{bus:02x}:{device:02x}.{function:x}",
            bus = self.bus,
            device = self.device,
            function = self.function
        )
    }
}

/// Current Qubes VM features and assignments checked before preparing firmware.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareVm {
    /// Non-administrative VM receiving the prepared firmware.
    pub name: GuestName,
    /// Qubes UUID binding the artifact to one VM rather than a reusable name.
    pub uuid: String,
    /// Firmware delivery supports HVM only.
    pub virt_mode: String,
    /// Effective inherited features, read through Qubes' template-aware API.
    pub features: FirmwareFeatures,
    /// Complete persistent PCI assignments, including optional assignments.
    pub assignments: Vec<FirmwareAssignment>,
}

/// Effective Qubes settings that constrain firmware delivery.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareFeatures {
    /// Virtual display emulation must be disabled for this firmware path.
    pub video_model: String,
    /// UEFI is outside the supported SeaBIOS path.
    pub uefi: bool,
    /// The supported firmware transport requires a Linux stub domain.
    pub linux_stubdom: bool,
    /// Custom device arguments could invalidate the checked PCI address.
    pub qemu_extra_args: String,
}

/// Persistent PCI assignment as Qubes currently resolves it.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwareAssignment {
    /// Optional PCI devices cannot establish a stable firmware identity.
    pub required: bool,
    /// Only devices provided by administrative domain zero are supported.
    pub backend_qid: u32,
    /// Qubes-resolved devices; wildcard or unavailable assignments must fail closed.
    pub devices: Vec<AssignedPciDevice>,
}

/// PCI device and Qubes port observed within an assignment.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssignedPciDevice {
    /// Address supplied by Qubes rather than reconstructed from a topology port.
    pub host_bdf: PciAddress,
    /// Upstream port identity retained for a fresh-assignment comparison at render time.
    pub port_id: String,
}

/// Read-only Admin API observation for one requested PCI port.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    /// Qubes-resolved host address for the requested topology port, when enabled.
    pub resolved: Option<PciAddress>,
    /// Every domain's assigned and attached PCI devices, including dom0.
    pub domains: Vec<InventoryDomain>,
}

/// Assigned and attached PCI devices observed on one Qubes domain.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryDomain {
    /// Qubes domain name; dom0 is valid here because the inventory includes it.
    pub name: String,
    /// Upstream activity predicate, including paused or starting VMs.
    pub running: bool,
    /// Persistent assignment records, without mutation or automatic replacement.
    pub assignments: Vec<InventoryAssignment>,
    /// Live attachments that may conflict with the declared exclusive owner.
    pub attached: Vec<InventoryAssignment>,
}

/// One upstream PCI assignment or live attachment.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryAssignment {
    /// Backend domain that supplies this PCI port.
    pub backend: String,
    /// Qubes port identity, possibly a wildcard assignment.
    pub port: String,
    /// Upstream assignment mode; absent for attachment-only records.
    pub mode: Option<String>,
    /// Wildcard matching is required for the declared persistent port assignment.
    pub device_id: Option<String>,
    /// Any custom option is a conflict, not something to silently erase.
    pub options: AssignmentOptions,
}

/// Upstream PCI options classified by whether the exclusive assignment may use them.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum AssignmentOptions {
    /// Qubes reported the empty options object required for an exclusive assignment.
    Empty(
        /// Structural check for the empty object.
        EmptyOptions,
    ),
    /// Upstream supplied a custom or malformed option value.
    Other(
        /// Original upstream observation, preserved in diagnostics.
        Value,
    ),
}

impl AssignmentOptions {
    /// Report whether Qubes supplied the exact empty options object.
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Empty(_))
    }
}

/// Required shape of an assignment with no custom options.
#[derive(Serialize)]
pub struct EmptyOptions {}

impl<'de> Deserialize<'de> for EmptyOptions {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct EmptyObject;

        impl<'de> serde::de::Visitor<'de> for EmptyObject {
            type Value = EmptyOptions;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an empty PCI options object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("custom PCI options"));
                }

                Ok(EmptyOptions {})
            }
        }

        decoder.deserialize_map(EmptyObject)
    }
}
