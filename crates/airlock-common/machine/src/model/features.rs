//! Decode the feature declarations used by boot and readiness decisions.

use super::journal::present;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Guest feature declarations carried from the topology into boot policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct GuestFeatures {
    // Guest role claim, checked against the domain before selecting worker probes.
    #[serde(
        rename = "airlock-role",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    role: Option<Feature<String>>,
    // Whether the VM must be ready before desktop startup completes.
    #[serde(
        rename = "airlock-boot-foreground",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    foreground: Option<Feature<String>>,
    // Explicit marker for guests whose application launchers are hidden.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    internal: Option<Feature<bool>>,
    // Marker declaring that the GUI client supports reconnect after a provider restart.
    #[serde(
        rename = "airlock-gui-reconnect",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    reconnect: Option<Feature<String>>,
    // Source declaration for the Hermit firewall parameter file.
    #[serde(
        rename = "airlock-hermit-firewall-settings-source",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    firewall_settings_source: Option<Feature<String>>,
    // GUI VM authorized to use the clipboard service.
    #[serde(
        rename = "airlock-clipboard-authority",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    clipboard_authority: Option<ProviderClaim>,
    // Clipboard service VM required by a client.
    #[serde(
        rename = "airlock-clipboard-service",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    clipboard_service: Option<ProviderClaim>,
    // Opt-in to automatic assignment of network PCI devices.
    #[serde(
        rename = "airlock-auto-network-pci",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    auto_network_pci: Option<Feature<String>>,
    // Upstream enablement marker. Hermit requires an explicit empty string.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    qrexec: Option<Feature<String>>,
    // Upstream GUI marker. Hermit requires an explicit empty string.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    gui: Option<Feature<String>>,
    // Serialized native firewall parameters, validated only for a native firewall.
    #[serde(
        rename = "airlock-hermit-firewall-params",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    firewall_parameters: Option<Feature<String>>,
    // Other feature values belong to Qubes or separate Airlock protocols.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
enum Feature<T> {
    /// Concrete setting with the expected wire shape.
    Declared(T),
    /// Explicit feature reset.
    Reset,
    /// Legacy or invalid shapes preserved for comparison and rejected where required.
    Other(Value),
}

/// Explicit provider spelling carried by a service or device declaration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ProviderClaim {
    /// Provider name before graph validation.
    Named(
        /// Exact string supplied in the declaration.
        String,
    ),
    /// Explicit null means no provider is required.
    Disabled,
    /// Unsupported representation retained for topology comparison.
    Invalid(
        /// Original unsupported value.
        Value,
    ),
}

impl GuestFeatures {
    pub(super) fn check_boot_account(&self, bootmode: Option<&str>, user: &str) -> Result<()> {
        use airlock_nix_core::configuration::topology::QubesScalar;
        let scalar = |key: &str| -> Result<Option<String>> {
            Ok(self
                .other
                .get(key)
                .map(QubesScalar::deserialize)
                .transpose()?
                .map(|v| v.render()))
        };
        let active = scalar("boot-mode.active")?;
        let mode = bootmode.or_else(|| {
            active.as_deref().filter(|m| {
                self.other
                    .contains_key(&format!("boot-mode.kernelopts.{m}"))
            })
        });
        if let Some(mode) = mode.filter(|m| *m != "default")
            && let Some(account) = scalar(&format!("boot-mode.default-user.{mode}"))?
        {
            ensure!(
                account == user,
                "Qubes boot mode {mode} overrides default_user {user}"
            );
        }
        Ok(())
    }

    /// Return the declared role string. Non-string values do not claim a role.
    pub fn role(&self) -> Option<&str> {
        match self.role.as_ref() {
            Some(Feature::Declared(role)) => Some(role),
            _ => None,
        }
    }

    /// Reject malformed role claims. Standalone startup accepts legacy null as absence.
    pub fn check_role(&self, nullable: bool) -> Result<()> {
        ensure!(
            self.role.is_none()
                || self.role().is_some()
                || (nullable && self.role == Some(Feature::Reset)),
            "invalid boot worker role"
        );
        Ok(())
    }

    /// Select an explicitly foreground guest, rejecting malformed overrides.
    pub fn foreground(&self) -> Result<bool> {
        match self.foreground.as_ref() {
            None => Ok(false),
            Some(Feature::Declared(value)) if value == "0" => Ok(false),
            Some(Feature::Declared(value)) if value == "1" => Ok(true),
            Some(_) => bail!("invalid foreground boot preference"),
        }
    }

    /// Only a boolean true marks a guest as internal for desktop startup.
    pub fn internal(&self) -> bool {
        self.internal == Some(Feature::Declared(true))
    }

    /// Return the declared GUI reconnect marker, when it is a string.
    pub fn reconnect(&self) -> Option<&str> {
        match self.reconnect.as_ref() {
            Some(Feature::Declared(value)) => Some(value),
            _ => None,
        }
    }

    /// Return the declared firewall settings source, when it is a string.
    pub fn firewall_settings_source(&self) -> Option<&str> {
        match self.firewall_settings_source.as_ref() {
            Some(Feature::Declared(value)) => Some(value),
            _ => None,
        }
    }

    /// Read the declared clipboard GUI authority.
    pub fn clipboard_authority(&self) -> Option<&str> {
        match self.clipboard_authority.as_ref() {
            Some(ProviderClaim::Named(name)) => Some(name),
            _ => None,
        }
    }

    /// Observe both explicit clipboard relationships, retaining malformed claims.
    pub fn clipboard_providers(&self) -> impl Iterator<Item = &ProviderClaim> {
        self.clipboard_authority
            .iter()
            .chain(self.clipboard_service.iter())
    }

    /// Whether this domain explicitly opts into automatic network PCI assignment.
    pub fn auto_network_pci(&self) -> bool {
        matches!(&self.auto_network_pci, Some(Feature::Declared(value)) if value == "1")
    }

    /// Check the explicit Qubes markers required for a guest without Linux agents.
    pub(super) fn linux_agents_disabled(&self) -> bool {
        matches!(&self.qrexec, Some(Feature::Declared(value)) if value.is_empty())
            && matches!(&self.gui, Some(Feature::Declared(value)) if value.is_empty())
    }

    /// Check whether the topology supplies the firewall parameter feature at all.
    pub(super) fn has_firewall_parameters(&self) -> bool {
        self.firewall_parameters.is_some()
    }

    /// Borrow the encoded document, rejecting other supplied feature shapes.
    pub(super) fn firewall_parameter_bytes(&self) -> Result<Option<&[u8]>> {
        match &self.firewall_parameters {
            None => Ok(None),
            Some(Feature::Declared(encoded)) => Ok(Some(encoded.as_bytes())),
            Some(_) => bail!("firewall parameters must be a JSON string"),
        }
    }

    /// Check whether a feature is present, including explicit legacy values and resets.
    pub fn contains_key(&self, key: &str) -> bool {
        match key {
            "airlock-role" => self.role.is_some(),
            "airlock-boot-foreground" => self.foreground.is_some(),
            "airlock-gui-reconnect" => self.reconnect.is_some(),
            "airlock-hermit-firewall-settings-source" => self.firewall_settings_source.is_some(),
            "airlock-clipboard-authority" => self.clipboard_authority.is_some(),
            "airlock-clipboard-service" => self.clipboard_service.is_some(),
            "airlock-auto-network-pci" => self.auto_network_pci.is_some(),
            "internal" => self.internal.is_some(),
            airlock_firewall_parameters::FEATURE => self.has_firewall_parameters(),
            "qrexec" => self.qrexec.is_some(),
            "gui" => self.gui.is_some(),
            _ => self.other.contains_key(key),
        }
    }

    /// Detect an omitted feature so planning cannot mistake removal for a reset.
    pub(crate) fn retains(&self, prior: &Self) -> bool {
        (prior.role.is_none() || self.role.is_some())
            && (prior.foreground.is_none() || self.foreground.is_some())
            && (prior.internal.is_none() || self.internal.is_some())
            && (prior.reconnect.is_none() || self.reconnect.is_some())
            && (prior.firewall_settings_source.is_none() || self.firewall_settings_source.is_some())
            && (prior.clipboard_authority.is_none() || self.clipboard_authority.is_some())
            && (prior.clipboard_service.is_none() || self.clipboard_service.is_some())
            && (prior.auto_network_pci.is_none() || self.auto_network_pci.is_some())
            && (prior.qrexec.is_none() || self.qrexec.is_some())
            && (prior.gui.is_none() || self.gui.is_some())
            && (!prior.has_firewall_parameters() || self.has_firewall_parameters())
            && prior.other.keys().all(|key| self.other.contains_key(key))
    }
}
