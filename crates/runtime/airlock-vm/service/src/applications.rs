//! Select user applications independently of NixOS activation and the writable /etc overlay.

use airlock_machine_core::model::APPLICATION_DISKS;
use airlock_nix_core::{
    identity::{BootId, InventoryHash},
    store_path::StorePath,
};
use airlock_vm_init::live::objects::Store;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, symlink},
    path::Path,
    time::{Duration, Instant},
};

const ACTIVE: &str = "/run/airlock-applications";

/// Typed positional arguments to a fixed dom0-initiated root invocation.
#[derive(clap::Args)]
pub(super) struct Activation {
    // Guest boot observed before the disk attachment.
    boot: BootId,
    // Exact unchanged NixOS system.
    system: StorePath,
    // Expected selection or the result of this same interrupted switch.
    previous: StorePath,
    // Authorized application root in the assembled store.
    next: StorePath,
    // Names on the original boot pair.
    base: InventoryHash,
    // Complete disk inventories in attachment order, never guest-supplied paths.
    layers: Vec<InventoryHash>,
}

/// Only compare-and-swap the known selection, including an idempotent retry.
fn select(link: &Path, previous: &Path, next: &Path) -> Result<()> {
    let actual = fs::read_link(link)?;
    ensure!(
        actual == previous || actual == next,
        "unexpected active profile"
    );
    if actual != next {
        airlock_fs::replace_symlink(link, next, airlock_fs::ParentSymlinks::Reject)?;
    }
    ensure!(fs::read_link(link)? == next, "profile publication failed");
    Ok(())
}

/// Libvirt can report attachment before Xen's frontend driver publishes a
/// device. Wait for the complete set under one deadline, never mount writable
/// media and never choose an alternative device on timeout.
fn devices(count: usize) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    for (index, data) in APPLICATION_DISKS.into_iter().take(count) {
        for slot in [index, data] {
            let device = format!("/dev/{slot}");
            let flag = format!("/sys/class/block/{slot}/ro");
            while !Path::new(&device).try_exists()? || !Path::new(&flag).try_exists()? {
                ensure!(
                    Instant::now() < deadline,
                    "missing Xen application disk {slot}"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            ensure!(
                fs::symlink_metadata(&device)?.file_type().is_block_device()
                    && fs::read_to_string(flag)?.trim() == "1",
                "invalid or writable Xen application disk {slot}"
            );
        }
    }
    Ok(())
}

/// Serialize boot and re-entry with a live publication in this same namespace.
fn exclusive() -> Result<fs::File> {
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open("/run/airlock-applications.lock")?;
    lock.lock()?;
    Ok(lock)
}

impl Activation {
    /// Keep the old selection until all mounts, shared names and the marker are checked.
    pub(super) fn run(self) -> Result<()> {
        let _lock = exclusive()?;
        ensure!(
            self.layers.len() <= APPLICATION_DISKS.len()
                && self.previous.is_applications()
                && self.next.is_applications()
                && fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
                    == self.boot.as_str()
                && fs::canonicalize("/run/current-system")? == Path::new(self.system.as_str())
                && fs::read_link("/proc/self/ns/mnt")? == fs::read_link("/proc/1/ns/mnt")?,
            "wrong application activation context"
        );
        let link = Path::new(ACTIVE);
        let previous = Path::new(self.previous.as_str());
        let next = Path::new(self.next.as_str());
        let observed = fs::read_link(link)?;
        ensure!(
            observed == previous || observed == next,
            "stale application request"
        );

        let base = Store::boot_inventory("/dev/xvde")?;
        ensure!(
            InventoryHash::of(&base) == self.base,
            "boot inventory changed"
        );
        if !self.layers.is_empty() {
            devices(self.layers.len())?;
            let mut store = Store::open(fs::metadata("/dev/xvde")?.rdev(), base)?;
            for ((meta, data), expected) in APPLICATION_DISKS.into_iter().zip(self.layers) {
                store.extend(&format!("/dev/{meta}"), &format!("/dev/{data}"), |actual| {
                    if InventoryHash::of(actual) != expected {
                        return Err(std::io::Error::other("disk inventory mismatch"));
                    }
                    Ok(())
                })?;
            }
            store.verify_union()?;
        }
        check(&self.next)?;
        select(link, previous, next)?;
        println!("{}", self.next);
        Ok(())
    }
}

/// Cold boot requires one root. A managed store may retain multiple roots,
/// but only its existing selection may survive a service restart.
fn boot_profile(
    inventory: impl IntoIterator<Item = std::io::Result<std::path::PathBuf>>,
    active: Option<&Path>,
) -> Result<StorePath> {
    let mut selected = None;
    for entry in inventory {
        let path = entry?;
        let Some(object) = path
            .to_str()
            .and_then(|name| name.parse::<StorePath>().ok())
        else {
            continue;
        };
        if object.is_applications() && active.is_none_or(|current| current == path) {
            ensure!(selected.is_none(), "ambiguous boot application profiles");
            selected = Some(object);
        }
    }
    selected.context("missing boot application profile")
}

/// Reject incomplete or redirected roots, including an unexpected marker version.
fn check(profile: &StorePath) -> Result<()> {
    let path = Path::new(profile.as_str());
    ensure!(
        profile.is_applications()
            && path.symlink_metadata()?.is_dir()
            && fs::read(path.join("airlock-profile/version"))? == b"v1\n",
        "invalid application root"
    );
    Ok(())
}

/// Never overwrite a selection made later in this boot on service restart.
pub(super) fn boot() -> Result<()> {
    let _lock = exclusive()?;
    let managed = Store::managed("/dev/xvde")?;
    let current = match fs::read_link(ACTIVE) {
        Ok(target) => Some(target),
        Err(error) if !managed && error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let inventory = fs::read_dir("/nix/store")?.map(|entry| entry.map(|e| e.path()));
    let profile = boot_profile(inventory, current.as_deref().filter(|_| managed))?;
    check(&profile)?;
    match current {
        Some(current) => ensure!(
            current == Path::new(profile.as_str()),
            "profile changed since boot"
        ),
        None => symlink(profile.as_str(), ACTIVE)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Path, boot_profile};

    /// Relaunch, rollback and stale retries preserve the observed active selection.
    #[test]
    fn selecting_profiles_is_atomic_and_replayable() {
        let root = tempfile::tempdir().unwrap();
        let link = root.path().join("active");
        let before = root.path().join("before");
        let after = root.path().join("after");
        std::os::unix::fs::symlink(&before, &link).unwrap();
        super::select(&link, &before, &after).unwrap();
        super::select(&link, &before, &after).unwrap();
        assert!(super::select(&link, &root.path().join("wrong"), &before).is_err());
        assert_eq!(std::fs::read_link(&link).unwrap(), after);
        super::select(&link, &after, &before).unwrap();
    }

    /// Neither directory order nor another package with a similar suffix can select a profile.
    #[test]
    fn boot_requires_one_exact_application_root() {
        let first = "/nix/store/00000000000000000000000000000000-airlock-applications-v1";
        let second = "/nix/store/11111111111111111111111111111111-airlock-applications-v1";
        let other = "/nix/store/22222222222222222222222222222222-other-airlock-applications-v1";
        let select = |paths: &[&str]| boot_profile(paths.iter().map(|p| Ok((*p).into())), None);
        assert!(select(&[other]).is_err());
        assert_eq!(select(&[other, first]).unwrap().as_str(), first);
        assert!(select(&[first, second]).is_err());
        let restart = |active: &str| {
            boot_profile(
                [Ok(other.into()), Ok(first.into()), Ok(second.into())],
                Some(Path::new(active)),
            )
        };
        assert_eq!(restart(second).unwrap().as_str(), second);
        assert_eq!(restart(first).unwrap().as_str(), first);
        assert!(restart(other).is_err());
        assert!(restart("/nix/store/missing").is_err());
        assert!(
            boot_profile(
                [Ok(first.into()), Err(std::io::Error::other("unreadable"))],
                Some(Path::new(first))
            )
            .is_err()
        );
    }
}
