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
pub(super) enum BackendTag {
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
