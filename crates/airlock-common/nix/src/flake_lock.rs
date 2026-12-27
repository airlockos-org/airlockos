//! Decode the Nix lock and archive fields Airlock reads before source selection.

use crate::{
    Error, Result,
    identity::GitRevision,
    store_path::{StoreArtifact, StorePath},
    wire::{present, string_enum},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Nix's dependency graph, with direct references and follows paths kept distinct.
#[derive(Deserialize)]
pub struct FlakeLock<Node = LockNode> {
    /// Name of the node representing the flake whose lock file was read.
    pub root: String,
    /// Node definitions keyed by internal lock-file identifiers.
    pub nodes: BTreeMap<String, Node>,
}

impl FlakeLock {
    /// Resolve a direct dependency of a given node. Callers that require an exact
    /// locked source reject follows paths, which are resolved by Nix itself.
    pub fn direct_input(&self, node: &str, input: &str) -> Result<(&str, &LockNode)> {
        let id = match self.nodes.get(node).and_then(|node| node.inputs.get(input)) {
            Some(LockInput::Direct(id)) => id,
            Some(LockInput::Follows(_)) | None => {
                return Err(Error::InvalidField {
                    field: "flake lock input",
                    expected: "a direct reference to a locked node",
                });
            }
        };
        let target = self.nodes.get(id).ok_or(Error::InvalidField {
            field: "flake lock node",
            expected: "a node defined by the lock graph",
        })?;
        Ok((id, target))
    }
}

/// Input edges and the resolved fetcher attributes of one lock node.
#[derive(Deserialize)]
pub struct LockNode {
    /// Named dependencies of this node. Nix omits this map for leaf nodes.
    #[serde(default)]
    pub inputs: BTreeMap<String, LockInput>,
    /// Resolved fetcher arguments. The root node need not have a fetcher.
    pub locked: Option<LockedInput>,
}

/// An explicit node ID or a path of input names understood by Nix's follows resolver.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum LockInput {
    /// Explicit node ID in the same lock graph.
    Direct(String),
    /// Path through other input names, supported by Nix's follows resolver.
    Follows(Vec<String>),
}

/// Fetcher attributes from Nix, with the fields Airlock uses for source binding.
#[derive(Clone, Deserialize, Serialize)]
pub struct LockedInput {
    /// Nix fetcher kind, such as `git` or `path`.
    #[serde(
        rename = "type",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub kind: Option<String>,
    /// Local input path when the archive has no separate store object.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub path: Option<String>,
    /// Relative workspace path applied separately from the fetch.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dir: Option<String>,
    /// Locked revision in the selected fetcher's format.
    #[serde(
        rename = "rev",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub revision: Option<String>,
    /// Locked commit time used by Nix when deriving the NixOS version.
    #[serde(
        rename = "lastModified",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified: Option<u64>,
    /// Repository URL supplied to the selected fetcher.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub url: Option<String>,
    /// Git reference used to reach the locked commit, if selected by the fetcher.
    #[serde(
        rename = "ref",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reference: Option<String>,
    /// Whether the Git fetcher includes submodules in the tree.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub submodules: Option<bool>,
    /// Nix's recursive tree hash, interpreted by the fetcher.
    #[serde(
        rename = "narHash",
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub nar_hash: Option<String>,
    /// Attributes the fetcher interprets. Airlock passes these through to Nix.
    #[serde(flatten)]
    fetcher_attributes: BTreeMap<String, Value>,
}

impl LockedInput {
    /// Decode a full Git revision after the caller has selected a Git-backed input.
    pub fn git_revision(&self) -> Result<GitRevision> {
        self.revision
            .as_deref()
            .ok_or(Error::InvalidField {
                field: "locked Git revision",
                expected: "a full Git commit ID",
            })?
            .parse()
    }
}

/// Nix's archived flake root and the materialized dependencies reachable from it.
#[derive(Deserialize)]
pub struct FlakeArchive {
    /// Store object containing the root flake.
    pub path: StorePath,
    /// The root flake's archived dependencies, keyed by input name.
    pub inputs: BTreeMap<String, ArchivedInput>,
}

/// One input exposed by `nix flake archive --json`.
#[derive(Deserialize)]
pub struct ArchivedInput {
    /// Materialized input path. Relative inputs can use their lock entry instead.
    #[serde(default, deserialize_with = "present")]
    pub path: Option<StoreArtifact>,
    /// Nested input graph when Nix materialized this input as a flake.
    #[serde(default, deserialize_with = "present")]
    pub inputs: Option<BTreeMap<String, ArchivedInput>>,
}

string_enum! {
    /// Format of an installed application source binding emitted by the machine configuration.
    pub enum ApplicationBindingSchema ("application source binding schema") {
        /// The configured application workspace is bound to one locked Nix input.
        V1 => "airlock.authoring-applications.v1",
    }
}

/// Installed evidence that lets the build worker reuse the image's application workspace
/// after checking its revision and recursive tree hash against the reviewed source.
#[derive(Deserialize)]
pub struct ApplicationBinding {
    /// Version of the image's source binding.
    pub schema: ApplicationBindingSchema,
    /// Locked Nix input that supplied the installed workspace.
    pub locked: LockedInput,
    /// Immutable application workspace retained by this image.
    pub applications: StorePath,
}
