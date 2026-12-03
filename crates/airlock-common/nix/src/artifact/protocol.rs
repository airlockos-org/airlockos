//! Messages exchanged by the artifact sender and the authorized admission receiver.

use crate::{
    identity::{GuestName, LockHash, TreeHash},
    root_artifact::RootDescriptor,
    store_path::StorePath,
    wire::present,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
    // Registration is exclusive to protected build inventory messages.
    #[serde(
        rename = "build_registration",
        default,
        skip_serializing,
        deserialize_with = "reject_probe_registration"
    )]
    _registration: Option<std::convert::Infallible>,
}

impl<'a> Probe<'a> {
    /// Create a guest generation probe from its exact offered coordinates.
    pub fn new(source: OfferedSource<'a>) -> Self {
        Self {
            schema: Schema::Probe,
            source,
            _registration: None,
        }
    }
}

fn reject_probe_registration<'de, D: serde::Deserializer<'de>>(
    _: D,
) -> Result<Option<std::convert::Infallible>, D::Error> {
    Err(serde::de::Error::custom(
        "build registration requires protected build admission",
    ))
}

/// Generation coordinates common to reuse probes and artifact manifests.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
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

/// Both the initial inventory and the final archive use these exact manifest fields.
#[derive(Deserialize, Serialize)]
pub struct Manifest<'a> {
    /// Shared header whose identity must be preserved across negotiation.
    #[serde(flatten)]
    pub identity: ManifestIdentity<'a>,
    /// Objects included in the offered closure, in the sender's original order.
    pub objects: Vec<Object>,
}

/// Source and root coordinates declared before the receiver asks for missing objects.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
pub struct ManifestIdentity<'a> {
    /// Full or incremental transport format.
    pub schema: Schema,
    /// Source to which the inventory and payload belong.
    #[serde(flatten)]
    pub source: OfferedSource<'a>,
    /// Expected canonical sparse payload, if the source contains a guest root image.
    pub root_artifact: Option<RootDescriptor>,
    /// Declared object count, checked against the actual unique objects.
    pub object_count: u64,
    /// Nix registration included only in protected build publication.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub build_registration: Option<String>,
    /// Additional attributes retained when checking that the offered header stays unchanged.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

/// Software object in both an inventory and the final manifest.
#[derive(Deserialize, Serialize)]
pub struct Object {
    /// Object declared before negotiation.
    #[serde(flatten)]
    pub identity: ObjectIdentity,
    /// Tree digest shared with the retained pool after verifying or receiving the object.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tree_hash: Option<TreeHash>,
    /// Exact length of a transferred fragment.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub fragment_size: Option<u64>,
    /// SHA-256 of the received tar fragment, provided only when sending package bytes.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub fragment_sha256: Option<String>,
}

/// Store path, references and Nix registration data that identify one offered object.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
pub struct ObjectIdentity {
    /// Validated logical store path.
    pub path: StorePath,
    /// Store basename used by the fragment's inner tar header.
    pub entry: String,
    /// Exact archive member supplying the object's fragment.
    pub fragment: String,
    /// Nix store objects required by this object.
    pub references: Vec<StorePath>,
    /// NAR digest reported by Nix, including the digest's encoding.
    pub nar_hash: String,
    /// Canonical NAR size used to verify the registration.
    pub nar_size: u64,
    /// Additional attributes that must be identical in both manifests.
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

impl Manifest<'_> {
    /// Check that only transfer evidence was added to the ordered offer.
    pub fn matches_inventory(&self, inventory: &Manifest<'_>) -> bool {
        self.identity == inventory.identity
            && self.objects.len() == inventory.objects.len()
            && self
                .objects
                .iter()
                .zip(&inventory.objects)
                .all(|(object, offered)| {
                    object.identity == offered.identity
                        && offered.fragment_size.is_none()
                        && offered.fragment_sha256.is_none()
                        && offered
                            .tree_hash
                            .as_ref()
                            .is_none_or(|hash| object.tree_hash.as_ref() == Some(hash))
                })
    }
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

/// Receiver response decoded before the sender advances the transfer stage.
pub(super) enum ReceiverReply<T> {
    /// No retained generation matched the offered probe.
    ProbeMiss(ProbeMiss),
    /// Missing objects requested for the current inventory.
    Missing(MissingObjects),
    /// Final admission or build publication receipt.
    Receipt(T),
    /// Explained failure allowed in every transfer stage.
    Failure(Failure),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ReceiverReply<T> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(decoder)?;
        let reply = match Header::deserialize(&value)
            .map_err(serde::de::Error::custom)?
            .schema
        {
            Schema::Probe => ProbeMiss::deserialize(value).map(Self::ProbeMiss),
            Schema::Request => MissingObjects::deserialize(value).map(Self::Missing),
            Schema::Error => Failure::deserialize(value).map(Self::Failure),
            _ => {
                return T::deserialize(value).map(Self::Receipt).map_err(|error| {
                    serde::de::Error::custom(format!("invalid pool admission receipt: {error}"))
                });
            }
        };
        reply.map_err(serde::de::Error::custom)
    }
}

/// Initial message allowed when the receiver is negotiating missing objects.
pub enum SenderOffer {
    /// Reuse request before a guest inventory.
    Probe(Box<Probe<'static>>),
    /// Offered package and root inventory.
    Inventory(Box<Manifest<'static>>),
}

impl<'de> Deserialize<'de> for SenderOffer {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(decoder)?;
        let offer = if Header::deserialize(&value)
            .map_err(serde::de::Error::custom)?
            .schema
            == Schema::Probe
        {
            Probe::deserialize(value).map(|probe| Self::Probe(Box::new(probe)))
        } else {
            Manifest::deserialize(value).map(|manifest| Self::Inventory(Box::new(manifest)))
        };
        offer.map_err(serde::de::Error::custom)
    }
}
