//! Local build helper interface. Only the controller holds the authorization
//! and validates the resulting store path or guest admission receipt.
use crate::{Result, decode, process};
use airlock_nix_core::{
    admission::AdmissionReceipt,
    identity::{GuestName, SourceIdentity},
    runtime::protocol::deployment::ReleaseProfile,
    store_path::StorePath,
};

pub(super) fn machine(profile: ReleaseProfile, source: &SourceIdentity) -> Result<StorePath> {
    let release = StorePath::try_from(process::text(
        "airlock-usr-assistant-machine-build",
        &[
            "machine",
            profile.as_str(),
            source.revision.as_str(),
            source.lock_hash.as_str(),
        ],
    )?)?;
    Ok(release)
}

pub(super) fn guest(profile: ReleaseProfile, target: &GuestName) -> Result<AdmissionReceipt> {
    let configuration = if profile == ReleaseProfile::QemuLab {
        format!("airlock-qemu-lab-domain-{target}")
    } else if target.as_str() == "sys-gui" {
        "airlock-domain-sys-gui-usb-lab".into()
    } else {
        format!("airlock-domain-{target}")
    };
    let receipt: AdmissionReceipt = decode(&process::output(
        "airlock-usr-assistant-machine-build",
        &[
            "admit",
            target.as_str(),
            &format!(".#nixosConfigurations.{configuration}.config.system.build.toplevel"),
        ],
    )?)?;
    Ok(receipt)
}
