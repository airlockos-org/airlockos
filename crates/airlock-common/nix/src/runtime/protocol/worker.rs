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
    /// Original recipe needed for guest and build-only cache publication.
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
