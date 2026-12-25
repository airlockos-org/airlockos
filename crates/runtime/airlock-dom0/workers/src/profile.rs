//! Only the installed, immutable system selects the worker boot artifacts.
use airlock_nix_core::store_path::{StoreFile, StorePath};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) struct Profile {
    // Generic Airlock early-init disk.
    pub image: PathBuf,
    // Installed Qubes kernel package.
    pub kernel: String,
    // Checked system selection and device layout.
    pub options: String,
    // Immutable worker runtime index.
    pub runtime: PathBuf,
    // Compressed EROFS data, independent of the writable builder store.
    pub blob: PathBuf,
}

// The loader and runtime are separate immutable outputs. Follow the package's
// symlinks once, before handing the canonical backing files to Qubes.
fn artifact(dir: &Path, name: &str) -> Result<PathBuf> {
    let path = fs::canonicalize(dir.join(name))?;
    let _: StoreFile = path.to_str().context("invalid worker path")?.parse()?;
    ensure!(path.is_file(), "worker artifact must be a regular file");
    Ok(path)
}

impl Profile {
    pub(super) fn installed() -> Result<Self> {
        let root = Path::new("/etc/airlock/worker");
        let dir = fs::canonicalize(root)?;
        let _: StorePath = dir.to_str().context("invalid worker image")?.parse()?;
        let kernel = fs::read_to_string(artifact(&dir, "kernel")?)?
            .trim()
            .to_owned();
        ensure!(
            !kernel.is_empty()
                && kernel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)),
            "invalid kernel"
        );
        Ok(Self {
            image: artifact(&dir, "root.img")?,
            kernel,
            options: options(&fs::read_to_string(artifact(&dir, "kernelopts")?)?)?,
            runtime: artifact(&dir, "runtime.erofs")?,
            blob: artifact(&dir, "runtime.blob.zst")?,
        })
    }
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
            .is_some_and(|(_, name)| name.starts_with("nixos-system-disposable-worker-"))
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

#[cfg(test)]
mod tests {
    use super::options;

    /// Prevent reuse of a controller runtime, extra boot authority or a different blob device.
    #[test]
    fn only_boot_the_dedicated_worker_layout() {
        let valid = concat!(
            "console=hvc0 loglevel=4 lsm=landlock,yama,bpf init=/sbin/init ",
            "airlock.system=/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nixos-system-disposable-worker-26.11 ",
            "airlock.storedev=/dev/xvde airlock.storefmt=erofs airlock.storeblobdev=/dev/xvdf"
        );
        assert_eq!(options(valid).unwrap(), valid);
        for invalid in [
            valid.replace("disposable-worker", "sys-ctrl"),
            valid.replace("xvdf", "xvdh"),
            format!("airlock.worker=other {valid}"),
            format!("init=/bin/sh {valid}"),
            format!("{valid} extra"),
        ] {
            assert!(options(&invalid).is_err());
        }
    }
}
