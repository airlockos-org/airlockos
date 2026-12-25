//! Borrow only the controller's read-only views while sys-ctrl runs idle.
//! Independent pins will be needed before allowing concurrent deployments.
use airlock_dom0_storage::xen as xml;
use airlock_dom0_workers::{Profile, SLOTS};
use airlock_nix_core::{identity::FileHash, runtime::process};
use anyhow::{Context, Result, ensure};
use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Fetch bounded, read-only host observations.
fn tool(program: &str, args: &[&str]) -> Result<String> {
    let bytes = process::run(
        Command::new(Path::new("/run/current-system/sw/bin").join(program)).args(args),
        None,
        Some(Duration::from_secs(15)),
    )?
    .checked(program)?;
    Ok(String::from_utf8(bytes)?.trim().to_owned())
}

/// Inspect the live Xen instance, excluding stale persistent XML definitions.
fn inventory(name: &str) -> Result<xml::Inventory> {
    let xid: NonZeroU32 = tool("qvm-prefs", &[name, "xid"])?.parse()?;
    let document = tool("virsh", &["-c", "xen:///", "dumpxml", &xid.to_string()])?;
    xml::Inventory::read(&document, name, xid)
}

/// Select only Airlock indices and filtered device-mapper views from a running controller.
fn stores() -> Result<Vec<PathBuf>> {
    let vm = inventory("sys-ctrl")?;
    SLOTS
        .into_iter()
        .zip(["runtime", "runtime", "build", "build"])
        .map(|(slot, kind)| {
            let path = vm
                .readonly_source(slot)?
                .context("missing immutable store")?;
            let pool =
                format!("/var/lib/airlock/closure-store/domains/sys-ctrl-{kind}-store/generations");
            let mapper = format!("/dev/mapper/airlock-sys-ctrl-{kind}-store-");
            let spelling = path.to_str().context("invalid device path")?;
            ensure!(
                if matches!(slot, "xvde" | "xvdg") {
                    path.starts_with(pool) && path.extension().is_some_and(|e| e == "erofs")
                } else {
                    path.parent() == Some(Path::new("/dev/mapper")) && spelling.starts_with(&mapper)
                },
                "unexpected controller disk at {slot}"
            );
            Ok(path.to_owned())
        })
        .collect()
}

/// Use an admitted factory root with no copy of controller writable state.
pub(super) fn offline() -> Result<Profile> {
    let root: FileHash = tool("qvm-features", &["sys-ctrl", "airlock-root-artifact"])?.parse()?;
    Ok(Profile {
        image: format!("/var/lib/airlock/closure-store/root-artifacts/{root}/root.img").into(),
        kernel: tool("qvm-prefs", &["sys-ctrl", "kernel"])?,
        options: tool("qvm-prefs", &["sys-ctrl", "kernelopts"])?,
        disks: stores()?,
        memory: 8192,
        cpus: 4,
        scratch: 12,
    })
}
