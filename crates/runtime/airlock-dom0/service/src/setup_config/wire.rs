//! Decode the topology namespace and identify backend protocols for setup adapters.

use airlock_nix_core::identity::GuestName;
use serde::Deserialize;
use std::collections::BTreeMap;

/// Read declared guest identities together with the fields relevant to an adapter.
#[derive(Deserialize)]
pub(super) struct TopologyDomains<T> {
    /// Guest definitions from the effective topology.
    pub(super) domains: BTreeMap<GuestName, T>,
}

/// Boot selection fields shared by setup scoping and provider startup.
#[derive(Deserialize)]
pub(crate) struct BootDomain {
    /// Explicit provider reference. Missing or disabled references create no local dependency.
    #[serde(default)]
    netvm: crate::model::VmReference,
    /// Only preferences that affect whether and when setup starts the domain.
    prefs: Option<BootPreferences>,
}

impl BootDomain {
    /// Return a named guest provider when the configuration selects one explicitly.
    pub(crate) fn provider(&self) -> Option<GuestName> {
        let crate::model::VmReference::Named(name) = &self.netvm else {
            return None;
        };
        GuestName::try_from(name.clone())
            .ok()
            .filter(|name| !name.as_str().eq_ignore_ascii_case("none"))
    }

    /// Return whether the topology explicitly requests autostart.
    pub(crate) fn autostart(&self) -> bool {
        self.prefs.as_ref().and_then(|prefs| prefs.autostart) == Some(true)
    }

    /// Return whether the topology explicitly declares this domain as a network provider.
    pub(crate) fn provides_network(&self) -> bool {
        self.prefs.as_ref().and_then(|prefs| prefs.provides_network) == Some(true)
    }
}

#[derive(Deserialize)]
struct BootPreferences {
    /// Whether setup should start the VM automatically.
    autostart: Option<bool>,
    /// Whether this VM requires network-provider readiness checks.
    provides_network: Option<bool>,
}

/// Values accepted by upstream Qubes for preferences, properties and features.
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum QubesScalar {
    /// Explicit request to clear the setting.
    Clear,
    /// Boolean rendered using Qubes spelling.
    Flag(bool),
    /// Native string value supplied to Qubes.
    Text(String),
    /// Numeric setting rendered as its JSON number.
    Number(serde_json::Number),
}

impl QubesScalar {
    /// Convert the decoded value to an upstream command argument.
    pub(super) fn render(&self) -> String {
        match self {
            Self::Clear => "none".into(),
            Self::Flag(true) => "True".into(),
            Self::Flag(false) => "False".into(),
            Self::Text(text) => text.clone(),
            Self::Number(number) => number.to_string(),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct BackendMarker {
    /// Topology backend discriminator, if specified by this declaration.
    #[serde(rename = "type")]
    pub(super) kind: Option<BackendTag>,
}

#[derive(Deserialize)]
pub(crate) enum BackendTag {
    /// Native Linux configuration.
    #[serde(rename = "nix-closure")]
    Nix,
    /// Native Xen executable.
    #[serde(rename = "hermit")]
    Hermit,
    /// External or legacy Qubes backend.
    #[serde(other)]
    Other,
}
