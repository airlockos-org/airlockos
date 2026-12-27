//! Dom0 grants one disposable lifetime. Source and immutable outputs travel on
//! a separate qrexec stream. No worker response conveys deployment authority.
use super::{Header, deployment::ReleaseProfile};
use crate::{
    identity::{BootId, ReviewId},
    runtime::{Result, require},
    store_path::StorePath,
};
use serde::{Deserialize, Serialize};

/// Control stream budget includes a four-hour build and a bounded transfer.
pub const LEASE_SECONDS: u64 = 18_000;

/// Metadata sent only to dom0. Never disclose approval credentials to a worker.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    /// Active protected review checked by the installed coordinator.
    pub approval: ReviewId,
    /// Submission whose source and target must match the review.
    pub header: Header,
}

/// Concrete Qubes destination reported after launch and echoed during release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// Only a concrete Qubes-allocated DispVM name is routable.
    pub name: String,
    /// Registration captured independently by dom0 before boot.
    pub instance: BootId,
}

impl Destination {
    /// Reject Qubes selectors and ambiguous or non-disposable names.
    pub fn check_name(name: &str) -> Result<()> {
        require(
            name.strip_prefix("disp").is_some_and(|n| {
                (1..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
            }),
            "invalid disposable name",
        )
    }
}

/// Boot coordinates from a committed generation. This hint cannot authorize admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedRoot {
    /// VM whose selected generation supplied the disk.
    pub domain: crate::identity::GuestName,
    /// Boot system paired with the disk.
    pub system: StorePath,
    /// Exact immutable Nix output and relative disk path.
    pub source: crate::store_path::StoreFile,
    /// Selected guest kernel.
    pub kernel: String,
    /// Sparse identity dom0 will independently remeasure on admission.
    pub artifact: crate::root_artifact::RootDescriptor,
}

/// Only dom0 supplies the retained identity. Release echoes just the destination.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Granted {
    /// Concrete worker authorized for this lease.
    pub destination: Destination,
    /// Absent for whole-machine jobs and guests without a selected boot disk.
    pub retained: Option<RetainedRoot>,
}

/// Source archive follows this record, exactly header.archive_bytes long.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// A fresh controller nonce for this attempt.
    pub nonce: BootId,
    /// Approved operation, revision, lock, target and source size.
    pub header: Header,
    /// Machine family selected by the installed controller.
    pub profile: ReleaseProfile,
    /// Permit a store-only build for exactly these installed boot coordinates.
    pub retained: Option<RetainedRoot>,
}

/// The offer is followed by a bounded inventory. The controller selects
/// missing objects only after checking this binding and the complete graph.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// Registration supplied to the guest at boot.
    pub instance: BootId,
    /// Exact controller request.
    pub job: Job,
    /// Whole machine release or guest artifact descriptor.
    pub result: StorePath,
    /// Only an explicit machine build may export a compilation recipe.
    pub recipe: Option<StorePath>,
}

/// Local Nix observations admitted by the controller, with no sender-provided filenames.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Object {
    /// Length of the canonical Nix archive.
    pub nar_size: u64,
    /// Nix SHA-256 digest in SRI notation.
    pub nar_hash: String,
    /// Direct references, including self references if registered.
    pub references: std::collections::BTreeSet<StorePath>,
    /// Recipe retained when exporting build inputs.
    pub deriver: Option<StorePath>,
    /// Cache signatures accompanying locally measured NARs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<Vec<String>>,
}

/// Deterministic object order is also the byte order in the response.
pub type Inventory = std::collections::BTreeMap<StorePath, Object>;

/// Query the installed Nix wrapper in bounded batches without evaluating source.
#[cfg(feature = "artifacts")]
pub fn inventory(paths: &[StorePath]) -> anyhow::Result<Inventory> {
    use crate::{path_info::PathInfo, runtime::process};
    use std::{process::Command, time::Duration};
    let mut inventory = Inventory::new();
    for chunk in paths.chunks(256) {
        let reply = process::run(
            Command::new("airlock-config-nix")
                .args(["path-info", "--json"])
                .args(chunk.iter().map(StorePath::as_str)),
            None,
            Some(Duration::from_secs(180)),
        )?
        .checked("read build inventory")?;
        let batch: PathInfo<Object> =
            crate::state::parse_json(&reply, std::path::Path::new("Nix inventory"))?;
        let records = batch.into_paths()?;
        anyhow::ensure!(
            records.keys().eq(chunk.iter()),
            "Nix returned a different inventory"
        );
        inventory.extend(records);
    }
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_concrete_destination() {
        assert!(Destination::check_name("disp32").is_ok());
        for name in [
            "@dispvm",
            "dom0",
            "sys-ctrl",
            "disp",
            "disp1 2",
            "disp-1",
            "disp00000000000",
            "disp1\n",
        ] {
            assert!(Destination::check_name(name).is_err());
        }
    }
}
