//! Boot an independent runtime. Borrow only the immutable build base.
//! Independent pins will be needed before allowing concurrent deployments.
use airlock_dom0_storage::xen as xml;
use airlock_dom0_workers::Profile;
use airlock_nix_core::{identity::FileHash, runtime::process, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::MetadataExt,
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

/// The operator stages the image at a fixed path outside the disposable pool.
fn artifact(name: &str) -> Result<PathBuf> {
    let directory = Path::new("/var/lib/worker-image");
    let path = directory.join(name);
    let parent = directory.symlink_metadata()?;
    let file = path.symlink_metadata()?;
    ensure!(
        parent.is_dir()
            && parent.uid() == 0
            && parent.mode() & 0o022 == 0
            && file.is_file()
            && file.uid() == 0
            && file.mode() & 0o222 == 0
            && file.len() > 0,
        "invalid lab image artifact {name}"
    );
    Ok(path)
}

/// Require the dedicated system and its exact EROFS layout before attaching it.
fn options(options: &str) -> Result<String> {
    let options = options.trim();
    let (params, stores) = options
        .split_once("init=/sbin/init airlock.system=")
        .context("missing worker system")?;
    let system: StorePath = stores
        .strip_suffix(
            " airlock.storedev=/dev/xvde airlock.storefmt=erofs airlock.storeblobdev=/dev/xvdf",
        )
        .context("invalid worker store devices")?
        .parse()?;
    ensure!(
        system
            .as_str()
            .split_once('-')
            .is_some_and(|(_, name)| name.starts_with("nixos-system-offline-worker-"))
            && params.ends_with(' ')
            && params.split_whitespace().all(|param| {
                param.split_once('=').is_some_and(|(name, value)| {
                    matches!(name, "console" | "loglevel" | "lsm")
                        && !value.is_empty()
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b",-_".contains(&b))
                })
            }),
        "unexpected worker options"
    );
    Ok(options.to_owned())
}

/// Select only the build store's read-only index and filtered blob device.
fn stores() -> Result<Vec<PathBuf>> {
    let vm = inventory("sys-ctrl")?;
    let index = vm.readonly_source("xvdg")?.context("missing build index")?;
    let blob = vm.readonly_source("xvdh")?.context("missing build blob")?;
    ensure!(
        index
            .starts_with("/var/lib/airlock/closure-store/domains/sys-ctrl-build-store/generations")
            && index.extension().is_some_and(|e| e == "erofs")
            && blob.parent() == Some(Path::new("/dev/mapper"))
            && blob
                .to_str()
                .is_some_and(|s| s.starts_with("/dev/mapper/airlock-sys-ctrl-build-store-")),
        "unexpected controller build disks"
    );
    Ok(vec![
        artifact("runtime.erofs")?,
        artifact("runtime.blob")?,
        index.to_owned(),
        blob.to_owned(),
    ])
}

/// Use an admitted factory root with no copy of controller writable state.
pub(super) fn offline() -> Result<Profile> {
    let root: FileHash = tool("qvm-features", &["sys-ctrl", "airlock-root-artifact"])?.parse()?;
    Ok(Profile {
        image: format!("/var/lib/airlock/closure-store/root-artifacts/{root}/root.img").into(),
        kernel: tool("qvm-prefs", &["sys-ctrl", "kernel"])?,
        options: options(&fs::read_to_string(artifact("kernelopts")?)?)?,
        disks: stores()?,
        memory: 8192,
        cpus: 4,
        scratch: 12,
    })
}

#[cfg(test)]
mod tests {
    use super::options;

    /// Prevent reuse of a controller runtime, extra boot authority or a different blob device.
    #[test]
    fn only_boot_the_dedicated_worker_layout() {
        let valid = concat!(
            "console=hvc0 loglevel=4 lsm=landlock,yama,bpf init=/sbin/init ",
            "airlock.system=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nixos-system-offline-worker-26.11 ",
            "airlock.storedev=/dev/xvde airlock.storefmt=erofs airlock.storeblobdev=/dev/xvdf"
        );
        assert_eq!(options(valid).unwrap(), valid);
        for invalid in [
            valid.replace("offline-worker", "sys-ctrl"),
            valid.replace("xvdf", "xvdh"),
            format!("airlock.worker=other {valid}"),
            format!("init=/bin/sh {valid}"),
            format!("{valid} extra"),
        ] {
            assert!(options(&invalid).is_err());
        }
    }
}
