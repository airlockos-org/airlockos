//! Preserve Qubes property overrides while decoding the flags Airlock uses for boot.

use super::journal::present;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Guest property overrides shared by setup, readiness, and deployment planning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub struct GuestPreferences {
    /// Explicit autostart setting. A present null is a Qubes property reset.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub autostart: Option<BootFlag>,
    /// Explicit network-provider setting. A present null is a Qubes property reset.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub provides_network: Option<BootFlag>,
    /// Other Qubes properties forwarded to their owning adapters without losing values.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

/// One stored boot flag. Preserve older declarations for planning and comparison.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BootFlag {
    /// Concrete preference used by boot and planning.
    Boolean(bool),
    /// Explicit Qubes reset.
    Reset,
    /// Legacy values retained for exact comparison, without enabling the flag.
    Legacy(Value),
}

impl BootFlag {
    fn boolean(&self) -> Option<bool> {
        match self {
            Self::Boolean(value) => Some(*value),
            Self::Reset | Self::Legacy(_) => None,
        }
    }
}

impl GuestPreferences {
    /// Select a declared boolean for planning. A reset supplies no autostart decision.
    pub fn autostart(&self) -> Option<bool> {
        self.autostart.as_ref().and_then(BootFlag::boolean)
    }

    /// Check whether the declaration explicitly enables network-provider behavior.
    pub fn provides_network(&self) -> bool {
        self.provides_network.as_ref().and_then(BootFlag::boolean) == Some(true)
    }

    /// Borrow properties passed through to Qubes or interpreted by another adapter.
    pub fn other(&self) -> &BTreeMap<String, Value> {
        &self.other
    }

    /// Decode an optional setup declaration and reject non-boolean legacy overrides.
    /// Setup accepts a null property reset or an omitted preference map.
    pub fn for_setup<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Option<Self>, D::Error> {
        let prefs = Option::<Self>::deserialize(deserializer)?;
        if let Some(prefs) = &prefs {
            for (name, setting) in prefs.flags() {
                if matches!(setting, Some(BootFlag::Legacy(_))) {
                    return Err(serde::de::Error::custom(format!(
                        "invalid boot preference: {name}"
                    )));
                }
            }
        }
        Ok(prefs)
    }

    /// Require concrete boot flags wherever they are used to verify completed startup.
    pub fn check_readiness(&self) -> Result<()> {
        for (name, setting) in self.flags() {
            ensure!(
                setting.is_none_or(|value| value.boolean().is_some()),
                "invalid boot preference: {name}"
            );
        }
        Ok(())
    }

    fn flags(&self) -> [(&'static str, Option<&BootFlag>); 2] {
        [
            ("autostart", self.autostart.as_ref()),
            ("provides_network", self.provides_network.as_ref()),
        ]
    }

    /// Detect removal of a previous override. An explicit reset retains its field.
    pub(crate) fn retains(&self, prior: &Self) -> bool {
        (prior.autostart.is_none() || self.autostart.is_some())
            && (prior.provides_network.is_none() || self.provides_network.is_some())
            && prior.other.keys().all(|key| self.other.contains_key(key))
    }
}
