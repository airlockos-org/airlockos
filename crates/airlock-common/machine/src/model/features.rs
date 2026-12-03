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
    // Other feature values belong to Qubes or separate Airlock protocols.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
enum Feature<T> {
    /// Concrete setting with the expected wire shape.
    Declared(T),
    /// Legacy or invalid shapes preserved for comparison and rejected where required.
    Other(Value),
}

impl GuestFeatures {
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
                || (nullable && self.role == Some(Feature::Other(Value::Null))),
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

    /// Borrow features interpreted by Qubes or another protocol adapter.
    pub fn other(&self) -> &BTreeMap<String, Value> {
        &self.other
    }

    /// Check whether a feature is present, including explicit legacy values and resets.
    pub fn contains_key(&self, key: &str) -> bool {
        match key {
            "airlock-role" => self.role.is_some(),
            "airlock-boot-foreground" => self.foreground.is_some(),
            "airlock-gui-reconnect" => self.reconnect.is_some(),
            "airlock-hermit-firewall-settings-source" => self.firewall_settings_source.is_some(),
            "internal" => self.internal.is_some(),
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
            && prior.other.keys().all(|key| self.other.contains_key(key))
    }
}
