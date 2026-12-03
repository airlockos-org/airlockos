//! Identify the backend before decoding fields specific to its protocol.

use serde::Deserialize;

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
