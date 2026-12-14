//! Record the checked image and its inputs without copying store objects into the workspace.
//! Provisioning always selects its own pinned result independently of this inventory.

use super::{AcceptanceIdentity, Args, physical};
use crate::{support::json, usb::result_image};
use airlock_nix_core::{
    configuration::CapturedSource,
    identity::GitRevision,
    store_path::{StoreFile, StorePath},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::fs;

#[derive(Serialize)]
pub(super) struct Manifest<'a> {
    /// Version of the workstation inventory.
    schema: &'static str,
    /// Parent checkout captured by source preparation.
    source: CapturedSource,
    /// Application commit selected by the prepared machine.
    application_revision: GitRevision,
    /// Machine revision, builder closure, source hashes and tools used in the offline trials.
    inputs: &'a AcceptanceIdentity,
    /// Key of the passing acceptance receipt for these inputs.
    acceptance_fingerprint: &'a str,
    /// Immutable output registered by Nix, independent of temporary result links.
    output: &'a StorePath,
    /// Logical store path of the raw image consumed by provisioning.
    image: StoreFile,
    /// Logical disk capacity, including sparse regions.
    image_bytes: u64,
    /// Guest package fragments and storage indexes retained by the image.
    guest_cache: StorePath,
    /// Host package fragments and storage indexes retained by the image.
    host_cache: StorePath,
}

pub(super) fn capture<'a>(
    args: &Args,
    inputs: &'a AcceptanceIdentity,
    fingerprint: &'a str,
    output: &'a StorePath,
) -> Result<Manifest<'a>> {
    let source = args
        .prepared_machine
        .parent()
        .context("prepared source root")?;
    let root = &inputs.source_store_root;
    let directory = physical(root, output.as_str())?;
    let image = result_image(&directory, None)?;
    let relative = image
        .strip_prefix(&directory)
        .context("image outside selected output")?;
    let cache = |name: &str| -> Result<StorePath> {
        let link = fs::read_link(directory.join("build-cache").join(name))?;
        let path: StorePath = link.to_str().context("non-UTF-8 cache path")?.parse()?;
        ensure!(
            physical(root, path.as_str())?.is_file(),
            "missing image cache {path}"
        );
        Ok(path)
    };

    Ok(Manifest {
        schema: "airlock.usb-image.v1",
        source: json(&source.join("airlock-source.json"))?,
        application_revision: fs::read_to_string(
            args.prepared_machine.join("application-revision"),
        )?
        .trim()
        .parse()?,
        inputs,
        acceptance_fingerprint: fingerprint,
        output,
        image: format!(
            "{output}/{}",
            relative.to_str().context("non-UTF-8 image path")?
        )
        .parse()?,
        image_bytes: fs::metadata(image)?.len(),
        guest_cache: cache("guests.json")?,
        host_cache: cache("host.json")?,
    })
}
