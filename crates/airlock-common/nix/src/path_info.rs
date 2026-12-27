//! Decode Nix's supported `path-info --json` envelopes while projecting the fields each caller needs.

use crate::{Error, Result, store_path::StorePath};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Older Nix versions return records in an array, while newer versions key them by store path.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum PathInfo<T> {
    /// Records carrying an explicit store path.
    Records(Vec<PathRecord<T>>),
    /// Records keyed by their store path.
    ByPath(BTreeMap<StorePath, PathRecord<T>>),
}

/// The object's identity and a caller-selected projection of Nix metadata.
#[derive(Clone, Deserialize)]
pub struct PathRecord<T> {
    /// Present in the array form and sometimes repeated in the keyed form.
    path: Option<StorePath>,
    /// Only the fields needed by this reader.
    #[serde(flatten)]
    metadata: T,
}

impl<T> PathInfo<T> {
    /// Require a unique store identity for each record and agreement with any supplied map key.
    pub fn into_paths(self) -> Result<BTreeMap<StorePath, T>> {
        let invalid = |expected| Error::InvalidField {
            field: "Nix path-info",
            expected,
        };
        match self {
            Self::Records(items) => {
                let mut paths = BTreeMap::new();
                for record in items {
                    let path = record
                        .path
                        .ok_or_else(|| invalid("explicit array entry path"))?;
                    if paths.insert(path, record.metadata).is_some() {
                        return Err(invalid("unique array entry paths"));
                    }
                }
                Ok(paths)
            }
            Self::ByPath(items) => items
                .into_iter()
                .map(|(path, record)| {
                    if record
                        .path
                        .as_ref()
                        .is_some_and(|declared| *declared != path)
                    {
                        return Err(invalid("matching key and embedded path"));
                    }
                    Ok((path, record.metadata))
                })
                .collect(),
        }
    }
}

/// Metadata required when calculating transfer size or admitting a recorded build inventory.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NarSize {
    /// Canonical uncompressed NAR length in bytes.
    pub nar_size: u64,
}

/// Metadata frozen in a guest artifact offer and verified against the Nix registration.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NarMetadata {
    /// Canonical archive length checked by the receiver.
    #[serde(flatten)]
    pub size: NarSize,
    /// Other store objects needed by this one.
    pub references: Vec<StorePath>,
    /// NAR digest as encoded by Nix.
    pub nar_hash: String,
    /// Signature claims, never treated as proof until Nix verifies the signed identity.
    #[serde(default)]
    pub signatures: Option<Vec<String>>,
}
