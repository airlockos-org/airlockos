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

/// Authenticated on-disk builder metadata, independent of its mount locations.
#[derive(PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    // Versioned format also identifying the builder role.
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
    /// Reject incompatible role schemas and ambiguous predecessor histories.
    pub fn validate(&self) -> Result<()> {
        let role = self.domain.as_str().strip_suffix("-build-store");
        if !role.is_some_and(|role| !role.is_empty() && self.matches_role(role)) {
            return Err(Error::InvalidField {
                field: "pinned builder identity",
                expected: "schema and namespace for the same builder role",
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

    /// Verify the schema and namespace expected by the worker role.
    pub fn matches_role(&self, role: &str) -> bool {
        self.domain.as_str() == format!("{role}-build-store")
            && self.schema == format!("airlock.{role}-build-store.v1")
    }

    /// Return the builder namespace authenticated by this base.
    pub fn domain(&self) -> &str {
        self.domain.as_str()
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
    /// Authenticated base accepted before mounting writable state.
    pub identity: Identity,
    /// Nix local-overlay URI consumed by unprivileged build processes.
    pub uri: String,
    /// Mount order retained so shutdown can unmount in reverse dependency order.
    pub mounts: Vec<std::path::PathBuf>,
}
