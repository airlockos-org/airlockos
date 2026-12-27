//! Freeze a release inventory, authenticate the candidate and check each guest receipt.
use super::transport;
use crate::{
    Error, Result,
    build::physical,
    decode, process,
    records::{self, name},
    require,
    review::Grant,
};
use airlock_machine_core::model::{
    GuestBackend, NixosBackend, Topology, TransferredMachineAdmission,
};
use airlock_nix_core::{
    admission::{AdmissionReceipt, ExpectedAdmission},
    identity::GuestName,
    root_artifact::RootDescriptor,
    runtime::{progress, protocol::deployment::MachineDeploymentRequest},
    state::{OperationLock, StateStore},
    store_path::StorePath,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    process::Command,
    time::Instant,
};

/// Select only Linux guests with immutable storage and root artifacts to send.
fn native_guests(
    topology: &Topology,
) -> impl Iterator<Item = (&GuestName, &StorePath, &NixosBackend)> {
    topology
        .domains
        .iter()
        .filter_map(|(name, domain)| match &domain.backend.guest {
            GuestBackend::Nixos(backend) => {
                Some((name, &domain.backend.system.source, backend.as_ref()))
            }
            GuestBackend::Hermit(_) => None,
        })
}

/// Decode either upstream Nix inventory envelope into the requested field projection.
fn metadata<T: serde::de::DeserializeOwned>(
    paths: &[String],
    recursive: bool,
) -> Result<BTreeMap<StorePath, T>> {
    let mut command = Command::new("airlock-config-nix");
    command.args(["path-info", "--json"]);
    if recursive {
        command.arg("--recursive");
    }
    command.args(paths);
    let raw: airlock_nix_core::path_info::PathInfo<T> =
        decode(&process::run(&mut command, None, None)?.checked("query Nix metadata")?)?;
    Ok(raw.into_paths()?)
}

fn machine_metadata(
    topology: &Topology,
) -> Result<BTreeMap<StorePath, airlock_nix_core::path_info::NarMetadata>> {
    let mut paths = BTreeSet::new();
    for (_, system, backend) in native_guests(topology) {
        let kernel = &backend.kernel.name;
        require(
            !kernel.starts_with('-') && !kernel.is_empty() && !kernel.contains('/'),
            "invalid guest kernel name",
        )?;
        let physical = physical(backend.store.source.as_str());
        let file = if physical.is_dir() {
            [
                physical.join("store-paths"),
                physical.join("closure/store-paths"),
            ]
            .into_iter()
            .find(|p| p.is_file())
            .ok_or_else(|| Error::Message("machine closure is missing store-paths".into()))?
        } else {
            physical
        };

        let mut bytes = Vec::new();
        fs::File::open(file)?
            .take(records::LIMIT + 1)
            .read_to_end(&mut bytes)?;
        require(
            bytes.len() as u64 <= records::LIMIT,
            "closure inventory exceeds limit",
        )?;
        let lines = String::from_utf8(bytes)
            .map_err(|_| Error::Message("non-UTF-8 closure inventory".into()))?;
        for line in lines.lines().map(str::trim).filter(|s| !s.is_empty()) {
            paths.insert(StorePath::try_from(line.to_owned())?);
        }
        paths.insert(system.clone());
    }

    let mut result = BTreeMap::new();
    let ordered = paths
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect::<Vec<_>>();
    for chunk in ordered.chunks(512) {
        for (path, record) in metadata(chunk, false)? {
            require(
                result.insert(path, record).is_none(),
                "duplicate store path across machine metadata batches",
            )?;
        }
    }

    require(
        result.keys().cloned().collect::<BTreeSet<_>>() == paths,
        "machine package metadata differs from requested paths",
    )?;

    Ok(result)
}

/// Use the shared candidate contract; dom0 still independently authenticates committed storage.
fn check_guest_admission(
    receipt: &AdmissionReceipt,
    guest: &GuestName,
    system: &StorePath,
    backend: &NixosBackend,
    grant: &Grant,
    root: &RootDescriptor,
) -> Result<()> {
    let expected = ExpectedAdmission {
        domain: guest.clone(),
        system: system.clone(),
        closure_source: backend.store.source.clone(),
        root_source: backend.root.source.clone(),
        kernel_name: backend.kernel.name.clone(),
        source_revision: grant.header().revision.clone(),
        lock_hash: grant.header().lock_hash.clone(),
        root_artifact: root.clone(),
    };
    receipt.check_expected(&expected)?;
    Ok(())
}

pub(super) fn prepare(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    request: &mut MachineDeploymentRequest,
    topology: &Topology,
) -> Result<TransferredMachineAdmission> {
    grant.check(lock)?;
    let transport = &request.release;
    let metadata =
        metadata::<airlock_nix_core::path_info::NarSize>(&[transport.as_str().to_owned()], true)?;
    let paths = metadata
        .into_iter()
        .map(|(path, entry)| (path, entry.nar_size))
        .collect();

    request.paths = Some(paths);
    request.receipts = Some(BTreeMap::new());
    let authorization: TransferredMachineAdmission =
        transport::stream("airlock.Ctrl.MachinePrepare", request)?;
    let admission = &authorization.admission;
    require(
        admission.release.as_str() == transport.as_str()
            && !admission.activated
            && admission.domains.iter().cloned().collect::<BTreeSet<_>>()
                == native_guests(topology)
                    .map(|(name, _, _)| name.clone())
                    .collect()
            && admission.domains.len() == native_guests(topology).count(),
        "invalid candidate admission authorization",
    )?;
    records::save(store, &name(grant, "admission-prepare"), &authorization)?;

    Ok(authorization)
}

pub(super) fn send_guests(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    authorization: &TransferredMachineAdmission,
    topology: &Topology,
    roots: &BTreeMap<GuestName, RootDescriptor>,
) -> Result<(BTreeMap<GuestName, AdmissionReceipt>, f64)> {
    let admission = &authorization.admission;
    let metadata_start = Instant::now();
    let metadata = progress::phase("querying_package_metadata", || machine_metadata(topology))?;
    let metadata_seconds = metadata_start.elapsed().as_secs_f64();
    let mut metadata_file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(&mut metadata_file, &metadata)?;
    metadata_file.flush()?;

    let mut receipts = BTreeMap::new();
    for (name, system, backend) in native_guests(topology) {
        lock.check_path()?;
        let receipt: AdmissionReceipt = decode(&process::output(
            "airlock-internal",
            &[
                "artifact",
                "send",
                "--reuse-generation",
                "--candidate-admission",
                admission.admission.as_str(),
                "--path-info-file",
                metadata_file
                    .path()
                    .to_str()
                    .ok_or_else(|| Error::Message("invalid metadata path".into()))?,
                "--domain",
                name.as_str(),
                "--system",
                system.as_str(),
                "--closure-source",
                backend.store.source.as_str(),
                "--root-source",
                backend.root.source.as_str(),
                "--kernel-name",
                &backend.kernel.name,
                "--source-revision",
                grant.header().revision.as_str(),
                "--lock-hash",
                grant.header().lock_hash.as_str(),
            ],
        )?)?;
        let root = roots
            .get(name)
            .ok_or_else(|| Error::Message("built release has no guest root".into()))?;
        check_guest_admission(&receipt, name, system, backend, grant, root)?;
        receipts.insert(name.clone(), receipt);
        records::save(store, &records::name(grant, "admissions"), &receipts)?;
    }

    Ok((receipts, metadata_seconds))
}
