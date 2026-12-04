//! Typed device assignments shared by machine planning and Qubes reconciliation.

use super::ProviderClaim;
use airlock_nix_core::identity::VmName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Exact PCI declaration consumed by both manual and reviewed reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PciAssignment {
    /// Qubes backend naming the PCI bus.
    pub backend: VmName,
    /// Qubes PCI port and optional device identity.
    pub id: String,
    /// Requested attachment policy.
    pub mode: AttachMode,
    /// Match rule for device and port identity.
    #[serde(rename = "match")]
    pub matching: MatchRule,
    /// Upstream options with the scalar types exposed by machine authoring.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub options: Option<Option<BTreeMap<String, PciOption>>>,
    /// Extensions retained so strict authorizations can distinguish an exact declaration.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// Qubes assignment options use strings, booleans or numbers.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum PciOption {
    /// A textual PCI option.
    Text(
        /// Upstream argument passed without JSON quoting.
        String,
    ),
    /// An enabled or disabled PCI option.
    Flag(
        /// Boolean rendered with the upstream JSON spelling.
        bool,
    ),
    /// A numeric PCI option.
    Number(
        /// Numeric option rendered without changing its JSON number type.
        serde_json::Number,
    ),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
/// Upstream PCI attachment policy.
pub enum AttachMode {
    /// Attach when the device is available.
    AutoAttach,
    /// Ask before attaching the device.
    AskToAttach,
    /// Require the device for startup.
    Required,
}

impl AttachMode {
    /// Upstream spelling used in the assignment protocol and observations.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoAttach => "auto-attach",
            Self::AskToAttach => "ask-to-attach",
            Self::Required => "required",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
/// Upstream PCI device matching policy.
pub enum MatchRule {
    /// Match the declared port and identity.
    PortAndDevice,
    /// Match only the declared port.
    Port,
    /// Match the declared device independently of its port.
    Device,
}

impl MatchRule {
    /// Upstream spelling included in live-action diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PortAndDevice => "port-and-device",
            Self::Port => "port",
            Self::Device => "device",
        }
    }
}

impl PciAssignment {
    /// Require the exact explicit wildcard assignment accepted for the physical GUI GPU.
    pub fn is_required_dom0_port(&self, port: &str) -> bool {
        self.backend.as_str() == "dom0"
            && self.id == port
            && matches!(self.mode, AttachMode::Required)
            && matches!(self.matching, MatchRule::Port)
            && self
                .options
                .as_ref()
                .and_then(Option::as_ref)
                .is_some_and(BTreeMap::is_empty)
            && self.extensions.is_empty()
    }

    /// Render upstream assignment options using Qubes argument spelling.
    pub fn options(&self) -> impl Iterator<Item = (&str, String)> {
        self.options.iter().flatten().flatten().map(|(key, value)| {
            let value = match value {
                PciOption::Text(value) => value.clone(),
                PciOption::Flag(value) => value.to_string(),
                PciOption::Number(value) => value.to_string(),
            };
            (key.as_str(), value)
        })
    }
}

/// Classes published by Qubes, including the full typed PCI request.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DeviceClasses {
    /// PCI rows in declaration order. Missing, null and empty remain distinct.
    #[serde(
        default,
        deserialize_with = "super::journal::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pci: Option<Option<Vec<PciAssignment>>>,
    /// Other upstream buses and their ordered provider assignments.
    #[serde(flatten)]
    pub other: BTreeMap<String, BusAssignments>,
}

/// Declared device assignments, retaining an unsupported container for legacy comparisons.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum DeviceAssignments {
    /// Recognized device classes.
    Classes(DeviceClasses),
    /// Named device classes whose declarations failed the typed decoder.
    MalformedClasses(
        /// Original rows for exact comparison and rejection by dependency planning.
        BTreeMap<String, Value>,
    ),
    /// Older non-object declaration that contributes no device dependencies.
    Unsupported(
        /// Original container retained for equality and diagnostics.
        Value,
    ),
}

impl DeviceAssignments {
    /// Require every declared class to contain an empty assignment list.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Classes(classes)
            if classes.pci.as_ref().is_none_or(|rows| rows.as_ref().is_some_and(Vec::is_empty))
                && classes.other.values().all(|bus| matches!(bus, BusAssignments::Rows(rows) if rows.is_empty())))
    }

    /// Return whether the topology declares explicit PCI rows.
    pub fn has_pci_assignments(&self) -> bool {
        matches!(self, Self::Classes(classes)
            if classes.pci.as_ref().and_then(Option::as_ref).is_some_and(|rows| !rows.is_empty()))
    }
}

/// Assignments on an upstream device bus whose additional properties depend on the bus.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BusAssignments {
    /// Ordered rows with typed provider identities.
    Rows(Vec<BusAssignment>),
    /// Malformed list retained for exact diagnostics and rejection by dependency planning.
    Invalid(Value),
}

/// One non-PCI assignment row, including old rows without an explicit provider.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BusAssignment {
    /// A device assignment with bus-specific options.
    Device {
        /// Backend before dependency checks. Missing and explicit null have distinct wire forms.
        #[serde(
            default,
            deserialize_with = "super::journal::present",
            skip_serializing_if = "Option::is_none"
        )]
        backend: Option<ProviderClaim>,
        /// Extra properties owned by the upstream device bus.
        #[serde(flatten)]
        properties: BTreeMap<String, Value>,
    },
    /// A legacy row that contributes no dependency.
    Legacy(Value),
}
