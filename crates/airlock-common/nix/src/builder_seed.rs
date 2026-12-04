//! Shared builder seed metadata used by image preparation and the storage engine.

use crate::{identity::FileHash, store_path::StorePath, wire::string_enum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

string_enum! {
    /// Format of a build seed produced by the image's closure derivation.
    pub enum BuilderSeedSchema("builder seed schema") {
        /// Roots and NAR-size accounting of an original image seed.
        V1 => "airlock.build-seed.v1",
    }
}

/// Inputs retained when assembling the original builder view.
#[derive(Deserialize, Serialize)]
pub struct BuilderSeedInputs {
    /// Exact installed object roots that must be present in the registration.
    pub roots: Vec<StorePath>,
    /// Additional build-source diagnostics from the image derivation.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}

/// Image seed identity and accounting stored with its admitted builder generation.
#[derive(Deserialize, Serialize)]
pub struct BuilderSeed {
    /// Format emitted by the image's seed derivation.
    pub schema: BuilderSeedSchema,
    /// Original build inputs, including the checked set of allowed roots.
    pub inputs: BuilderSeedInputs,
    /// Digest of the original seed registration, before later additive publications.
    pub registration_sha256: FileHash,
    /// Logical NAR bytes in the full builder closure at image construction.
    pub builder_nar_bytes: u64,
    /// Logical NAR bytes needed by the VM runtime closure.
    pub runtime_nar_bytes: u64,
    /// Logical NAR bytes added for build inputs.
    pub build_only_nar_bytes: u64,
    /// Additional image metadata retained for reporting.
    #[serde(flatten)]
    pub details: BTreeMap<String, Value>,
}
