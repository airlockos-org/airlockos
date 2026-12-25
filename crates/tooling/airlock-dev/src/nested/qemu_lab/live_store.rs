//! Run two disposable Linux guests with private boot stores and one shared read-only
//! package increment. The lab uses virtio disks, without granting Xen or host privileges.

mod images;
mod qemu;

use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Inputs for a native x86_64 NixOS workstation. Use only trusted store packages.
#[derive(Args)]
pub(crate) struct Options {
    /// Static live_store_guest executable for the initramfs.
    #[arg(long)]
    guest: PathBuf,
    /// Static BusyBox with insmod for the workstation kernel's modules.
    #[arg(long)]
    busybox: PathBuf,
    /// Executable from a Nix store package supporting --version.
    #[arg(long)]
    package: PathBuf,
    /// Also run Firefox headless as an unprivileged user on a local test page.
    #[arg(long)]
    render: bool,
    /// Additional --version probe whose package must be absent from work.
    #[arg(
        long,
        required_unless_present = "upgrade_from",
        conflicts_with = "upgrade_from"
    )]
    home_only: Option<PathBuf>,
    /// Boot Firefox from this older wrapper and exercise normal desktop launches.
    #[arg(long, conflicts_with_all = ["render", "padding"])]
    upgrade_from: Option<PathBuf>,
    /// Add empty synthetic objects to measure per-mount overhead separately from package size.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=8192))]
    padding: u16,
    /// EROFS index builder with external tar data support.
    #[arg(long, default_value = "mkfs.erofs")]
    mkfs: PathBuf,
}

/// Names at the store root, with the common prefix stripped for tar and guest checks.
type Paths = BTreeSet<String>;

/// Collect output only after a successful tool exit.
fn query(command: &mut Command) -> Result<String> {
    let result = command
        .output()
        .with_context(|| format!("running {command:?}"))?;
    ensure!(
        result.status.success(),
        "{command:?}: {error}",
        error = String::from_utf8_lossy(&result.stderr)
    );
    Ok(String::from_utf8(result.stdout)?)
}

/// Reject nested names so the index builder can only select whole store objects.
fn closure(root: &Path) -> Result<Paths> {
    query(Command::new("nix-store").arg("-qR").arg(root))?
        .lines()
        .map(|s| {
            let path = s.parse::<airlock_nix_core::store_path::StorePath>()?;
            Ok(path
                .as_str()
                .strip_prefix("/nix/store/")
                .context("missing store prefix")?
                .to_owned())
        })
        .collect()
}

/// Resolve a binary's containing package, including wrappers with nested paths.
fn package_root(path: &Path) -> Result<&Path> {
    path.ancestors()
        .find(|p| p.parent() == Some(Path::new("/nix/store")))
        .context("package executable must resolve inside the Nix store")
}

/// Share exactly the common addition. Only home receives the remaining objects.
pub(crate) fn run(mut options: Options) -> Result<u8> {
    options.package = options.package.canonicalize()?;
    let package = package_root(&options.package)?;
    let all = closure(package)?;
    let home = options
        .home_only
        .as_ref()
        .map(fs::canonicalize)
        .transpose()?;
    let private = if let Some(binary) = &home {
        let root = package_root(binary)?;
        let private = &closure(root)? - &all;
        ensure!(
            private.iter().any(|name| root.ends_with(name)),
            "home-only package already in shared closure"
        );
        private
    } else {
        Paths::new()
    };
    let shell = all
        .iter()
        .map(|name| Path::new("/nix/store").join(name))
        .find(|p| p.join("bin/bash").is_file())
        .context("choose a package with bash in its closure")?;
    let mut base = closure(&shell)?;
    let scratch = airlock_dev_paths::path("AIRLOCK_TMPDIR", "tmp")?;
    fs::create_dir_all(&scratch)?;
    let directory = tempfile::Builder::new()
        .prefix("live-store-")
        .tempdir_in(scratch)?;
    let root = directory.path();
    let init = images::initramfs(root, &options, &shell.join("bin/bash"))?;
    if let Some(old) = &options.upgrade_from {
        images::desktop(&init, &mut base)?;
        let old = old.canonicalize()?;
        let package = package_root(&old)?;
        let previous = closure(package)?;
        // Only independently removable paths belong on either increment.
        base.extend(&previous & &all);
        let unique = &previous - &base;
        ensure!(
            unique.iter().any(|name| package.ends_with(name)),
            "expected a distinct old package"
        );
        images::index(root, &options.mkfs, "previous", &unique, &Paths::new())?;
        images::inventory(&init, "previous", &unique)?;
        fs::write(init.join("old"), old.as_os_str().as_encoded_bytes())?;
    }
    let mut added = &all - &base;
    ensure!(
        added.iter().any(|name| package.ends_with(name)),
        "probe must be in the increment"
    );

    let padding = images::padding(root, options.padding)?;
    images::index(root, &options.mkfs, "delta", &added, &padding)?;
    added.extend(padding);
    if !private.is_empty() {
        images::index(root, &options.mkfs, "extra", &private, &Paths::new())?;
    }
    images::inventory(&init, "added", &added)?;
    let mut guests = Vec::new();
    let empty = Paths::new();
    for (name, extra) in [("home", &private), ("work", &empty)] {
        let before = images::base(root, &options.mkfs, name, &base)?;
        let probe = if extra.is_empty() {
            Path::new("")
        } else {
            home.as_deref().context("missing private binary")?
        };
        images::archive(&init, root, name, &before, extra, probe)?;
        guests.push(qemu::Guest::boot(
            root,
            name,
            !extra.is_empty(),
            options.upgrade_from.is_some(),
        )?);
    }
    for guest in &mut guests {
        guest.wait_for("AIRLOCK_LIVE_READY")?;
    }
    for guest in &mut guests {
        guest.attach()?;
    }
    for guest in &mut guests {
        guest.wait_for("AIRLOCK_LIVE_ACTIVE")?;
    }
    if options.upgrade_from.is_some() {
        for guest in &mut guests {
            guest.cycle_previous()?;
        }
    }
    for guest in &mut guests {
        guest.rollback()?;
    }
    for guest in &mut guests {
        if options.upgrade_from.is_some() {
            guest.wait_for("AIRLOCK_LIVE_UPGRADE_COMPLETE")?;
        }
        guest.wait_for("AIRLOCK_LIVE_RESTORED")?;
        guest.detach()?;
    }
    for guest in &mut guests {
        guest.wait_for("AIRLOCK_LIVE_PASS")?;
    }
    println!(
        "Verified both guests with a shared read-only increment ({count} objects, {padding} synthetic)",
        padding = options.padding,
        count = added.len()
    );
    Ok(0)
}
