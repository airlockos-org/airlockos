//! Gate disposable builds on protected approval. Validate and retain the results
//! independently of planning, cache publication and deployment.
use crate::{
    Error, Result, process,
    records::{self, name},
    require,
    review::Grant,
};
use airlock_machine_core::model::{MANIFEST_SCHEMA, Manifest};
use airlock_nix_core::{
    admission::AdmissionReceipt,
    identity::{GuestName, SourceIdentity},
    runtime::protocol::deployment::{MachineDeploymentSchema, ReleaseProfile},
    state::{OperationLock, StateStore},
    store_path::StorePath,
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Instant,
};

mod disposable;

const MACHINE_SCHEMA: &str = MachineDeploymentSchema::V2.as_str();

/// Installed controller configuration selects a release family; wire requests cannot change it.
pub(crate) fn profile() -> Result<ReleaseProfile> {
    let name = match fs::read_to_string("/etc/airlock/machine-build-profile") {
        Ok(name) => name,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(ReleaseProfile::UsbLab),
        Err(error) => return Err(error.into()),
    };
    checked_profile(name.trim())
}

/// Admit only the physical machine and the explicit local development machine.
fn checked_profile(name: &str) -> Result<ReleaseProfile> {
    Ok(ReleaseProfile::try_from(name.to_owned())?)
}

#[cfg(test)]
mod profile_tests {
    use super::checked_profile;

    /// Installed profile selection cannot turn a release attribute into an arbitrary Nix expression.
    #[test]
    fn build_profiles_are_explicit() {
        assert_eq!(checked_profile("usb-lab").unwrap().as_str(), "usb-lab");
        assert_eq!(checked_profile("qemu-lab").unwrap().as_str(), "qemu-lab");
        for invalid in [
            "",
            "usb-gui-lab",
            "../../qemu-lab",
            "qemu-lab;builtins.abort",
        ] {
            assert!(checked_profile(invalid).is_err());
        }
    }
}

// The builder's store is mounted separately from this process's own Nix store.
// This mapping belongs to sys-ctrl, not the shared store-path identity.
pub(crate) fn physical(path: &str) -> PathBuf {
    Path::new("/rw/airlock-builder/merged").join(path.trim_start_matches('/'))
}

pub(crate) fn manifest(release: &StorePath, grant: &Grant, profile: ReleaseProfile) -> Result<()> {
    let manifest: Manifest = records::read_file(&physical(release.as_str()).join("release.json"))?;
    require(
        manifest.schema == MANIFEST_SCHEMA
            && manifest.profile.as_str() == profile.as_str()
            && manifest.revision == grant.header().revision
            && manifest.lock_hash == grant.header().lock_hash,
        "built release provenance differs from submitted source",
    )
}

/// Saved identities and observations of one completed controller build.
#[derive(Deserialize, Serialize)]
struct MachineBuildRecord {
    /// Transport version of the release that this build can submit.
    schema: String,
    /// Builder implementation used to obtain the release.
    builder: String,
    /// Immutable release output still pinned by the controller.
    release: StorePath,
    /// Exact reviewed source and lock.
    #[serde(flatten)]
    source: SourceIdentity,
    /// Time taken by this build or its local cache lookup.
    build_seconds: f64,
    /// Observed hit on an existing completed build. Omission describes a fresh build.
    #[serde(skip_serializing_if = "Option::is_none")]
    build_reused: Option<bool>,
}

/// A pinned and provenance-checked result, ready for publication or deployment.
pub(crate) struct Release {
    /// Retained immutable release in the builder store.
    pub(crate) path: StorePath,
    /// Duration of this build or cache lookup, independent of earlier jobs.
    pub(crate) seconds: f64,
    /// Installed machine profile used to select and validate the release.
    pub(crate) profile: ReleaseProfile,
}

pub(crate) fn machine(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
) -> Result<Release> {
    grant.check(lock)?;

    let start = Instant::now();
    // A prepare or apply request retains the runtime release only. Build-only also
    // requires the derivation graph for publishing reusable inputs.
    let build_name = name(
        grant,
        match grant.header().action {
            airlock_nix_core::runtime::protocol::Action::MachineBuild => "publishable-build",
            _ => "build",
        },
    );
    let path = records::record_path(&build_name)?;
    if path.try_exists()? {
        let mut saved: MachineBuildRecord = records::read_owned(&build_name)?;
        let release = &saved.release;
        let link = records::root()?.join(format!("{build_name}-release"));
        if saved.schema == MACHINE_SCHEMA
            && saved.source == grant.header().source()
            && saved.builder == "disposable-v1"
            && physical(release.as_str()).join("release.json").is_file()
            && fs::read_link(&link).ok().as_deref() == Some(Path::new(release.as_str()))
        {
            airlock_fs::sync_published_parent(&link)
                .map_err(|error| Error::Message(error.to_string()))?;
            manifest(release, grant, profile)?;
            grant.check(lock)?;
            saved.build_seconds = start.elapsed().as_secs_f64();
            saved.build_reused = Some(true);
            records::save(store, &build_name, &saved)?;
            return Ok(Release {
                path: saved.release,
                seconds: saved.build_seconds,
                profile,
            });
        }
    }

    let release = disposable::build(grant, lock, profile)?;
    manifest(&release, grant, profile)?;
    grant.check(lock)?;

    let link = records::root()?.join(format!("{build_name}-release"));
    process::output(
        "airlock-config-nix",
        &[
            "build",
            "--offline",
            release.as_str(),
            "--out-link",
            link.to_str()
                .ok_or_else(|| Error::Message("non-UTF-8 state path".into()))?,
        ],
    )?;

    airlock_fs::sync_published_parent(&link).map_err(|error| Error::Message(error.to_string()))?;
    require(
        fs::read_link(&link)? == Path::new(release.as_str()),
        "unexpected release retention link",
    )?;
    let seconds = start.elapsed().as_secs_f64();
    records::save(
        store,
        &build_name,
        &MachineBuildRecord {
            schema: MACHINE_SCHEMA.into(),
            builder: "disposable-v1".into(),
            release: release.clone(),
            source: grant.header().source(),
            build_seconds: seconds,
            build_reused: None,
        },
    )?;

    Ok(Release {
        path: release,
        seconds,
        profile,
    })
}

pub(crate) fn guest(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
    target: &GuestName,
) -> Result<AdmissionReceipt> {
    grant.check(lock)?;
    let (output, retained) = disposable::guest(store, grant, lock, profile, target)?;
    let retained = serde_json::to_string(&retained)?;
    grant.check(lock)?;
    let receipt: AdmissionReceipt = crate::decode(&process::output(
        "airlock-usr-assistant-machine-build",
        &[
            "admit-result",
            target.as_str(),
            output.as_str(),
            grant.header().revision.as_str(),
            grant.header().lock_hash.as_str(),
            &retained,
        ],
    )?)?;
    receipt.check_transfer(target, &grant.header().source())?;
    Ok(receipt)
}
