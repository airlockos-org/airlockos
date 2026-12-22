//! Direct writes require a digest. Only the published-image routes may
//! unmount a selected disk, after checking the source against its authority.
use super::{LatestSource, Write, copy, device, growth, image::Publication};
use crate::support::{regular, root_only};
use airlock_provisioning_core::{self as verified, CopyMode};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::Serialize;
use std::{
    fs::{self, File, Metadata},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(super) struct Options {
    // Explicit acknowledgement that this operation destroys USB data.
    #[arg(long)]
    pub(super) write: bool,
    // Write zero-filled holes as well as allocated source extents.
    #[arg(long)]
    full_write: bool,
    // Read the complete image prefix back; implies a full write.
    #[arg(long)]
    verify: bool,
}

impl Options {
    fn mode(&self) -> CopyMode {
        if self.verify {
            CopyMode::Verified
        } else if self.full_write {
            CopyMode::Full
        } else {
            CopyMode::Sparse
        }
    }
}

/// Manual provisioning and waiting-build completion retain different authority sources.
pub(super) enum ProvisionAuthority {
    /// Explicit standalone provisioning without a waiting build.
    Published,
    /// Original waiting-build authority, never a fresh post-build confirmation.
    Built(
        // Original confirmed physical target and opaque successful build publication.
        verified::Authority,
    ),
}

/// Operator-visible inspection report printed before any proposed write.
#[derive(Serialize)]
struct ImageInspection<'a> {
    /// Kernel disk name resolved for this invocation.
    device: &'a Path,
    /// Requested device selector.
    identity: &'a Path,
    /// Model reported by the disk inventory.
    model: Option<&'a str>,
    /// Serial reported for the resolved disk.
    serial: Option<&'a str>,
    /// Byte capacity of the target.
    bytes: u64,
    /// Canonical path of the inspected source image.
    image: &'a Path,
    /// Byte length of the source image.
    image_bytes: u64,
    /// Whether the operator requested provisioning.
    write: bool,
    /// Strategy requested for copying the image.
    write_mode: &'static str,
    /// Whether the full image will be verified after writing.
    full_verify: bool,
}

fn inspect(
    path: &Path,
    file: &File,
    by_id: &Path,
    disk: &device::Disk,
    options: &Options,
) -> Result<Metadata> {
    ensure!(
        path.extension().is_some_and(|e| e == "img"),
        "Use the uncompressed raw .img file."
    );
    let metadata = file.metadata()?;
    let size = metadata.len();
    ensure!(size <= disk.size, "USB is smaller than the image.");
    ensure!(size > 1024 * 1024, "Image is implausibly small.");
    ensure!(copy::has_gpt(file)?, "Image does not have a GPT header.");

    let report = ImageInspection {
        device: &disk.name,
        identity: by_id,
        model: disk.model.as_deref(),
        serial: disk.serial.as_deref(),
        bytes: disk.size,
        image: path,
        image_bytes: size,
        write: options.write,
        write_mode: if matches!(options.mode(), CopyMode::Sparse) {
            "sparse"
        } else {
            "full"
        },
        full_verify: options.verify,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(metadata)
}

pub(super) fn direct(args: Write) -> Result<()> {
    let path = fs::canonicalize(&args.image)?;
    let file = regular(&path)?;
    let disk = device::checked(&args.device)?;
    let before = inspect(&path, &file, &args.device, &disk, &args.options)?;
    if !args.options.write {
        println!(
            "Inspection only. Writing requires --write --confirm-serial SERIAL --sha256 HASH."
        );
        return Ok(());
    }
    root_only()?;
    let serial = args
        .confirm_serial
        .as_deref()
        .context("Serial confirmation is required")?;
    let digest = args
        .sha256
        .context("Image SHA-256 is required.")?
        .to_ascii_lowercase();
    ensure!(
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid image SHA-256."
    );
    let authority = disk
        .confirm(verified::Intent::Write, serial)?
        .direct(digest)
        .context("invalid direct image authority")?;
    let image = copy::CheckedSource::check(file, &before, None, &authority)?;
    write(&args.device, &disk, image, authority, args.options.mode())
}

pub(super) fn provision(
    source: &LatestSource,
    authority: ProvisionAuthority,
    backup: &Path,
) -> Result<(PathBuf, device::Disk)> {
    let (by_id, disk) = device::selected(&source.serial)?;
    growth::backup_location(backup, &disk)?;
    let options = Options {
        write: true,
        full_write: false,
        verify: false,
    };
    published(source, options, authority, &by_id, &disk)?;
    Ok((by_id, disk))
}

pub(super) fn latest(source: &LatestSource, options: Options) -> Result<()> {
    let (by_id, disk) = device::selected(&source.serial)?;
    published(
        source,
        options,
        ProvisionAuthority::Published,
        &by_id,
        &disk,
    )
}

fn published(
    source: &LatestSource,
    options: Options,
    origin: ProvisionAuthority,
    by_id: &Path,
    disk: &device::Disk,
) -> Result<()> {
    let image = Publication::open(&source.result_link, source.nix_root.as_deref())?;
    let before = inspect(&image.path, &image.file, by_id, disk, &options)?;
    if !options.write {
        println!("Inspection only. Writing requires --write.");
        return Ok(());
    }
    root_only()?;
    let authority = match origin {
        ProvisionAuthority::Published => disk
            .confirm(verified::Intent::Write, &source.serial)?
            .published(image.output.clone())
            .context("invalid published image authority")?,
        ProvisionAuthority::Built(authority) => authority,
    };
    ensure!(
        authority.matches_disk(&disk.evidence()?),
        "USB identity differs from the original confirmed target"
    );
    let checked = copy::CheckedSource::check(image.file, &before, Some(image.output), &authority)?;
    device::unmount(by_id, disk)?;
    write(by_id, disk, checked, authority, options.mode())
}

fn write(
    by_id: &Path,
    disk: &device::Disk,
    source: copy::CheckedSource,
    authority: verified::Authority,
    mode: CopyMode,
) -> Result<()> {
    let destination = device::writer(by_id, disk)?;
    copy::execute(copy::WriteRequest::new(
        source,
        destination,
        authority,
        by_id,
        mode,
    )?)
}
