//! A builder base binds its packages and Nix registrations to one immutable generation.
//! Only an explicitly listed predecessor may carry private build output into a successor.

use crate::{
    Error, Result,
    identity::{ClosureHash, FileHash, GenerationId, GuestName},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    // Positive generation whose registrations and packages form this base.
    generation: GenerationId,
    // Digest of the complete immutable software closure.
    closure_hash: ClosureHash,
    // Digest of the exact Nix database registration bytes.
    registration_sha256: FileHash,
}

/// One immutable generation supplies all authorized builder attachments.
pub const DOMAIN: &str = "shared-build-store";

/// Persistent guests own independent writable layers over the same immutable data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Controller importing the results of disposable workers.
    SysCtrl,
    /// Development environment with private build output.
    UsrAssistant,
}

impl Role {
    /// The two installed consumers. A disposable uses a separate ephemeral pin.
    pub const ALL: [Self; 2] = [Self::SysCtrl, Self::UsrAssistant];

    /// Name used by Qubes and the local overlay owner record.
    pub fn name(self) -> &'static str {
        match self {
            Self::SysCtrl => "sys-ctrl",
            Self::UsrAssistant => "usr-assistant",
        }
    }

    /// Reject unrelated guests before issuing an attachment.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.name() == name)
    }

    /// A stopped consumer retains its predecessor until its own configuration is updated.
    pub fn pin(self) -> &'static str {
        match self {
            Self::SysCtrl => "builder-persistent-sys-ctrl",
            Self::UsrAssistant => "builder-persistent-usr-assistant",
        }
    }

    /// Distinct attachment namespaces keep Qubes volume identifiers independent.
    pub fn attachment(self) -> &'static str {
        match self {
            Self::SysCtrl => "sys-ctrl-build-store",
            Self::UsrAssistant => "usr-assistant-build-store",
        }
    }
}

/// Authenticated on-disk builder metadata, independent of its mount locations.
#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    // Versioned format of the shared immutable image.
    schema: String,
    // Builder namespace; kept distinct from the VM consuming it.
    domain: GuestName,
    // Positive generation checked before any private upper layer is reused.
    generation: GenerationId,
    // Digest of the complete immutable software closure.
    closure_hash: ClosureHash,
    // Digest of the exact Nix database registration bytes.
    registration_sha256: FileHash,
    // Optional pinned flake input index, absent from bases without offline inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    flake_inputs_sha256: Option<FileHash>,
    // Authorized earlier bases whose private outputs this base can preserve.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    predecessors: Vec<Binding>,
}

impl Identity {
    /// Reject incompatible image schemas and ambiguous predecessor histories.
    pub fn validate(&self) -> Result<()> {
        if self.domain.as_str() != DOMAIN || self.schema != "airlock.shared-build-store.v1" {
            return Err(Error::InvalidField {
                field: "pinned builder identity",
                expected: "shared builder schema and namespace",
            });
        }
        let mut generations = BTreeSet::new();
        if !self.predecessors.iter().all(|previous| {
            previous.generation < self.generation && generations.insert(previous.generation)
        }) {
            return Err(Error::InvalidField {
                field: "builder predecessor history",
                expected: "distinct generations older than the current generation",
            });
        }
        Ok(())
    }

    /// Return the digest required before importing the base Nix database.
    pub fn registration_hash(&self) -> &str {
        self.registration_sha256.as_str()
    }

    /// Return the optional digest required for offline flake input metadata.
    pub fn inputs_hash(&self) -> Option<&str> {
        self.flake_inputs_sha256.as_ref().map(FileHash::as_str)
    }

    /// Permit private output reuse only for an explicitly authorized older base.
    pub fn accepts(&self, previous: &Self) -> bool {
        self.domain == previous.domain
            && self.predecessors.iter().any(|binding| {
                binding.generation == previous.generation
                    && binding.closure_hash == previous.closure_hash
                    && binding.registration_sha256 == previous.registration_sha256
            })
    }
}

/// Readiness receipt emitted after the pinned builder store has been mounted.
#[derive(Deserialize, Serialize)]
pub struct Ready {
    /// Consumer that mounted this private overlay.
    pub role: Role,
    /// Authenticated base accepted before mounting writable state.
    pub identity: Identity,
    /// Nix local-overlay URI consumed by unprivileged build processes.
    pub uri: String,
    /// Mount order retained so shutdown can unmount in reverse dependency order.
    pub mounts: Vec<std::path::PathBuf>,
}
