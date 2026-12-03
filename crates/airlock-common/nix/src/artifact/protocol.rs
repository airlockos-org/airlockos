//! Messages exchanged by the artifact sender and the authorized admission receiver.

use crate::{
    identity::{GuestName, LockHash, TreeHash},
    store_path::StorePath,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Supported schema identifiers on the artifact transport.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
pub enum Schema {
    /// Probe and negative reply for current generation reuse.
    #[serde(rename = "airlock.pool-generation-probe.v1")]
    Probe,
    /// Incremental inventory and manifest with negotiated fragments.
    #[serde(rename = "airlock.pool-artifact.v4")]
    Incremental,
    /// Full manifest delivered without preliminary negotiation.
    #[serde(rename = "airlock.pool-artifact.full.v2")]
    Full,
    /// Receiver's selection of missing and reused fragments.
    #[serde(rename = "airlock.pool-artifact-request.v2")]
    Request,
    /// Protocol error sent by the receiver instead of a reply.
    #[serde(rename = "airlock.pool-artifact-error.v1")]
    Error,
    /// Other message types may be interpreted by a caller expecting a receipt.
    #[serde(other)]
    Other,
}

/// Schema discriminator used before reading a message for a specific protocol phase.
#[derive(Deserialize)]
pub struct Header {
    /// Reported schema, checked against the phase before using the message.
    pub schema: Schema,
}

/// Query for an already retained generation with exactly these source coordinates.
#[derive(Deserialize, Serialize)]
pub struct Probe<'a> {
    /// Closed probe protocol version.
    pub schema: Schema,
    /// Exact offered coordinates used for generation reuse.
    #[serde(flatten)]
    pub source: OfferedSource<'a>,
}

/// Generation coordinates common to reuse probes and artifact manifests.
#[derive(Deserialize, Serialize)]
pub struct OfferedSource<'a> {
    /// Guest namespace targeted by the existing authorized operation.
    pub domain: GuestName,
    /// Immutable closure root expected in the guest installation.
    pub system: StorePath,
    /// Closure descriptor source previously recorded by the receiver.
    pub closure_source: std::borrow::Cow<'a, str>,
    /// Exact image source, or an empty string for generations without a root image.
    pub root_source: std::borrow::Cow<'a, str>,
    /// Kernel chosen for the generation being queried.
    pub kernel_name: std::borrow::Cow<'a, str>,
    /// Source revision, supporting SHA-1 and older accepted SHA-256 revisions.
    pub source_revision: std::borrow::Cow<'a, str>,
    /// Lock digest paired with the submitted revision.
    pub lock_hash: LockHash,
}

/// Negative result of the lightweight reuse probe. A hit sends the normal admission receipt.
#[derive(Deserialize, Serialize)]
pub struct ProbeMiss {
    /// Same probe version as the query that preceded this reply.
    pub schema: Schema,
    /// Must be false. The sender requests ordinary negotiation after this reply.
    pub reuse: bool,
}

/// Files and root payload that the receiver still needs for a specific offered closure.
#[derive(Deserialize, Serialize)]
pub struct MissingObjects {
    /// Supported missing-object reply format.
    pub schema: Schema,
    /// Store objects requested for transfer, which must be distinct members of the offer.
    pub missing: Vec<StorePath>,
    /// Request the root payload only if the offer included a root descriptor.
    pub missing_root: bool,
    /// Expected tree identities for all other objects in the offer.
    pub reused_tree_hashes: BTreeMap<StorePath, TreeHash>,
}

/// Explained failure reported over the same transport as ordinary replies.
#[derive(Deserialize, Serialize)]
pub struct Failure {
    /// Supported failure envelope.
    pub schema: Schema,
    /// Bounded operator-facing error issued by the receiver.
    pub error: String,
}
