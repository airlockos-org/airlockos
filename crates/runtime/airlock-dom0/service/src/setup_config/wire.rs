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
    #[serde(
        default,
        deserialize_with = "crate::model::GuestPreferences::for_setup"
    )]
    prefs: Option<crate::model::GuestPreferences>,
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
        self.prefs.as_ref().and_then(|prefs| prefs.autostart()) == Some(true)
    }

    /// Return whether the topology explicitly declares this domain as a network provider.
    pub(crate) fn provides_network(&self) -> bool {
        self.prefs
            .as_ref()
            .is_some_and(|prefs| prefs.provides_network())
    }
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

/// Decode the ABI while reading the setup declaration, including legacy external VMs.
#[derive(Deserialize)]
#[serde(tag = "type")]
pub(super) enum SetupBackend<Linux> {
    /// Linux system with a native closure-store backend.
    #[serde(rename = "nix-closure")]
    Native(Box<Linux>),
    /// Hermit executable with no Linux storage requirements.
    #[serde(rename = "hermit")]
    Hermit(Box<HermitDeclaration>),
    /// A declaration with no native backend, including an omitted discriminator.
    #[serde(untagged)]
    External {
        /// Accept absence, null or an unrecognized tag, but never an invalid known backend.
        #[serde(rename = "type", default, deserialize_with = "external_backend")]
        _marker: (),
    },
}

/// Preserve externally managed VMs without allowing an invalid native declaration to fall back.
fn external_backend<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<(), D::Error> {
    match Option::<String>::deserialize(decoder)?.as_deref() {
        Some("nix-closure" | "hermit") => Err(serde::de::Error::custom("invalid native backend")),
        _ => Ok(()),
    }
}

#[derive(Deserialize)]
pub(super) struct HermitDeclaration {
    /// Installed system identity associated with this executable.
    pub(super) system: crate::model::Source<crate::model::StorePath>,
    /// Shared Hermit launch and scratch disk fields.
    #[serde(flatten)]
    pub(super) guest: crate::model::HermitBackend,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Linux {
        /// Required declaration used to distinguish incomplete native input.
        system: String,
    }

    /// Accept external VMs without treating a malformed native declaration as external.
    #[test]
    fn setup_backend_preserves_external_and_native_boundaries() -> serde_json::Result<()> {
        for input in ["{}", r#"{"type":null}"#, r#"{"type":"external"}"#] {
            assert!(matches!(
                serde_json::from_str::<SetupBackend<Linux>>(input)?,
                SetupBackend::External { .. }
            ));
        }
        for input in [r#"{"type":"hermit"}"#, r#"{"type":"nix-closure"}"#] {
            assert!(serde_json::from_str::<SetupBackend<Linux>>(input).is_err());
        }
        let input = r#"{"type":"nix-closure","system":"example"}"#;
        assert!(matches!(
            serde_json::from_str::<SetupBackend<Linux>>(input)?,
            SetupBackend::Native(linux) if linux.system == "example"
        ));
        Ok(())
    }
}
