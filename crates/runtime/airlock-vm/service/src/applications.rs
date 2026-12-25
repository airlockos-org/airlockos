//! Select user applications independently of NixOS activation and the writable /etc overlay.

use airlock_nix_core::store_path::StorePath;
use anyhow::{Context, Result, ensure};
use std::{fs, os::unix::fs::symlink, path::Path};

const ACTIVE: &str = "/run/airlock-applications";

/// Boot is the only point where the store must contain exactly one application root.
fn unique(
    inventory: impl IntoIterator<Item = std::io::Result<std::path::PathBuf>>,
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
        if object.is_applications() {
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
    let inventory = fs::read_dir("/nix/store")?.map(|entry| entry.map(|e| e.path()));
    let profile = unique(inventory)?;
    check(&profile)?;
    match fs::read_link(ACTIVE) {
        Ok(current) => ensure!(
            current == Path::new(profile.as_str()),
            "profile changed since boot"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            symlink(profile.as_str(), ACTIVE)?
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::unique;

    /// Neither directory order nor another package with a similar suffix can select a profile.
    #[test]
    fn boot_requires_one_exact_application_root() {
        let first = "/nix/store/00000000000000000000000000000000-airlock-applications-v1";
        let second = "/nix/store/11111111111111111111111111111111-airlock-applications-v1";
        let other = "/nix/store/22222222222222222222222222222222-other-airlock-applications-v1";
        let select = |paths: &[&str]| unique(paths.iter().map(|p| Ok((*p).into())));
        assert!(select(&[other]).is_err());
        assert_eq!(select(&[other, first]).unwrap().as_str(), first);
        assert!(select(&[first, second]).is_err());
        assert!(unique([Ok(first.into()), Err(std::io::Error::other("unreadable"))]).is_err());
    }
}
