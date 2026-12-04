//! Nix and pool adapters. This module cannot create an approval grant; all
//! evaluation/build entry points require the controller's checked grant.
use super::{
    Error, Result,
    controller::Grant,
    decode,
    process::{self, OwnedChild},
    protocol::{Action, identity},
    records, require,
};
use airlock_machine_core::model::{
    GuestBackend, MANIFEST_SCHEMA, Manifest, NixosBackend, Topology, TransferredMachineAdmission,
};
use airlock_nix_core::{
    admission::{AdmissionReceipt, ArtifactTimings, ExpectedAdmission, GuestDeploymentRequest},
    identity::*,
    review::{DeploymentPlan, PreparedPlan},
    root_artifact::RootDescriptor,
    runtime::{
        progress,
        protocol::deployment::{
            BuildSeconds, MachineDeploymentRequest, MachineDeploymentSchema, PlanReport,
            PlannedDeployment, ReleaseProfile, StartedDeployment,
        },
    },
    state::{OperationLock, StateStore},
    store_path::StorePath,
};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

mod cache;
mod firewall_settings;

const MACHINE_SCHEMA: &str = MachineDeploymentSchema::V2.as_str();

/// Installed controller configuration selects a release family; wire requests cannot change it.
fn profile() -> Result<&'static str> {
    let name = match fs::read_to_string("/etc/airlock/machine-build-profile") {
        Ok(name) => name,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("usb-lab"),
        Err(error) => return Err(error.into()),
    };
    checked_profile(name.trim())
}

/// Admit only the physical machine and the explicit local development machine.
fn checked_profile(name: &str) -> Result<&'static str> {
    match name {
        "usb-lab" => Ok("usb-lab"),
        "qemu-lab" => Ok("qemu-lab"),
        _ => Err(Error::Message(
            "unsupported installed machine build profile".into(),
        )),
    }
}

#[cfg(test)]
mod profile_tests {
    use super::checked_profile;

    /// Installed profile selection cannot turn a release attribute into an arbitrary Nix expression.
    #[test]
    fn build_profiles_are_explicit() {
        assert_eq!(checked_profile("usb-lab").unwrap(), "usb-lab");
        assert_eq!(checked_profile("qemu-lab").unwrap(), "qemu-lab");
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
fn physical(path: &str) -> PathBuf {
    Path::new("/rw/airlock-builder/merged").join(path.trim_start_matches('/'))
}

fn manifest(release: &StorePath, grant: &Grant) -> Result<()> {
    let manifest: Manifest = records::read_file(&physical(release.as_str()).join("release.json"))?;
    require(
        manifest.schema == MANIFEST_SCHEMA
            && manifest.profile.as_str() == profile()?
            && manifest.revision == grant.header.revision
            && manifest.lock_hash == grant.header.lock_hash,
        "built release provenance differs from submitted source",
    )
}

fn name(grant: &Grant, kind: &str) -> String {
    format!("{kind}-{}", grant.header.revision)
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
    /// Information retained from earlier versions of the controller.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

fn build_release(store: &StateStore, grant: &Grant, lock: &OperationLock) -> Result<StorePath> {
    grant.check(lock)?;

    let start = Instant::now();
    let build_name = name(grant, "build");
    let path = records::record_path(&build_name)?;
    if path.try_exists()? {
        let mut saved: MachineBuildRecord = records::read_owned(&build_name)?;
        let release = &saved.release;
        let link = records::root()?.join(format!("{build_name}-release"));
        if saved.schema == MACHINE_SCHEMA
            && saved.source == grant.header.source()
            && saved.builder == "components-v1"
            && physical(release.as_str()).join("release.json").is_file()
            && fs::read_link(&link).ok().as_deref() == Some(Path::new(release.as_str()))
        {
            manifest(release, grant)?;
            grant.check(lock)?;
            saved.build_seconds = start.elapsed().as_secs_f64();
            saved.build_reused = Some(true);
            records::save(store, &build_name, &saved)?;
            return Ok(saved.release);
        }
    }

    let release = StorePath::try_from(process::text(
        "airlock-usr-assistant-machine-build",
        &[
            "machine",
            profile()?,
            grant.header.revision.as_str(),
            grant.header.lock_hash.as_str(),
        ],
    )?)?;
    manifest(&release, grant)?;
    require(
        identity(Path::new("/home/user/dev/airlockos-machine"))? == grant.header.source(),
        "controller checkout changed during release build",
    )?;
    lock.check_path()?;

    let link = records::root()?.join(format!("{build_name}-release"));
    process::output(
        "airlock-config-nix",
        &[
            "build",
            release.as_str(),
            "--out-link",
            link.to_str()
                .ok_or_else(|| Error::Message("non-UTF-8 state path".into()))?,
        ],
    )?;

    records::save(
        store,
        &build_name,
        &MachineBuildRecord {
            schema: MACHINE_SCHEMA.into(),
            builder: "components-v1".into(),
            release: release.clone(),
            source: grant.header.source(),
            build_seconds: start.elapsed().as_secs_f64(),
            build_reused: None,
            details: BTreeMap::new(),
        },
    )?;

    Ok(release)
}

/// Payload accepted for the requested action after validating the reply and its scope.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(super) enum Outcome {
    Built(BuiltRelease),
    Planned(PlannedDeployment<ControllerReport>),
    Started(StartedDeployment<ControllerReport>),
}

/// A locally built release with its source identity and build-cache publication result.
#[derive(serde::Serialize)]
pub(super) struct BuiltRelease {
    // Machine release wire version used by this worker.
    schema: &'static str,
    // Store object whose manifest the builder checked.
    release: StorePath,
    // Exact commit and dependency lock of the approved request.
    #[serde(flatten)]
    source: SourceIdentity,
    // Diagnostic receipt from cache publication.
    build_publication: cache::PublicationRecord,
}

impl Outcome {
    fn planned_mut(&mut self) -> Result<&mut PlannedDeployment<ControllerReport>> {
        match self {
            Self::Planned(plan) => Ok(plan),
            Self::Started(started) => Ok(&mut started.planned),
            Self::Built(_) => Err(Error::Message(
                "unexpected build result in deployment".into(),
            )),
        }
    }

    fn save_deployment(&self, store: &StateStore, name: &str) -> Result<()> {
        match self {
            Self::Planned(reply) => records::save(store, name, reply),
            Self::Started(reply) => records::save(store, name, reply),
            Self::Built(_) => Err(Error::Message(
                "unexpected build result in deployment".into(),
            )),
        }
    }

    fn checked(mut self, grant: &Grant) -> Result<Self> {
        check_plan(self.planned_mut()?.plan(), grant)?;
        Ok(self)
    }

    fn rpc(service: &str, request: &impl Serialize, grant: &Grant) -> Result<Self> {
        use airlock_nix_core::runtime::process::rpc_decoded;
        let outcome = match grant.header.action {
            Action::MachinePlan | Action::GuestPlan => {
                Self::Planned(rpc_decoded(service, request, None)?)
            }
            Action::MachineApply | Action::GuestApply => {
                Self::Started(rpc_decoded(service, request, None)?)
            }
            Action::MachineBuild => {
                return Err(Error::Message(
                    "unexpected deployment reply for build".into(),
                ));
            }
        };
        outcome.checked(grant)
    }
}

/// Transport measurements and controller observations sent back to the caller.
#[derive(Deserialize, Serialize)]
pub(super) struct ControllerReport {
    /// Effects-independent evidence produced by dom0, plus the combined counters.
    #[serde(flatten)]
    transport: PlanReport,
    /// Evidence that the guest build cache was published.
    #[serde(skip_serializing_if = "Option::is_none")]
    build_publication: Option<cache::PublicationRecord>,
    /// Original producer evidence for candidate preparation.
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_preparation: Option<TransferredMachineAdmission>,
    /// Elapsed time since candidate preparation began.
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_seconds: Option<f64>,
    /// Transfer observations for each guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_transfer: Option<BTreeMap<GuestName, GuestTransfer>>,
    /// Root sizes grouped by content identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    root_inventory: Option<BTreeMap<String, RootSizes>>,
}

#[cfg(test)]
mod report_tests {
    use super::*;
    use serde_json::json;

    /// A detached reply keeps its unit, measurements, and controller observations flat on the wire.
    #[test]
    fn planning_report_round_trips_the_existing_wire_fields() -> Result<()> {
        let wire = json!({
            "unit": "airlock-machine-deploy-123-456",
            "plan": { "changed": [], "stop": [], "start": [], "host_reboot_required": false },
            "paths_transferred": 1, "nar_bytes": 20, "compressed_bytes": 10,
            "timings": { "prepared_check_seconds": 0.5, "host_publish_seconds": 1.5 },
            "prepared_reused": true,
            "build_seconds": 0,
            "elapsed_seconds": 2.5,
        });
        assert!(
            serde_json::from_value::<PlannedDeployment<ControllerReport>>(wire.clone()).is_err()
        );
        let mut started: StartedDeployment<ControllerReport> =
            serde_json::from_value(wire.clone())?;
        let report = started.planned.report_mut();
        assert_eq!(
            report
                .transport
                .counts
                .map(|counts| counts.paths_transferred),
            Some(1)
        );
        assert_eq!(report.elapsed_seconds, Some(2.5));
        let encoded = serde_json::to_value(started)?;
        for field in [
            "unit",
            "paths_transferred",
            "nar_bytes",
            "compressed_bytes",
            "timings",
            "prepared_reused",
            "build_seconds",
            "elapsed_seconds",
        ] {
            assert_eq!(encoded[field], wire[field], "{field}");
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
struct GuestTransfer {
    /// Whether an existing guest generation was reused.
    generation_reused: Option<bool>,
    /// Number of objects in the closure.
    objects_total: Option<usize>,
    /// Number of objects reused from the receiver.
    objects_reused: Option<usize>,
    /// Number of objects sent by the controller.
    objects_transferred: Option<usize>,
    /// Number of payload bytes sent for objects.
    payload_bytes_transferred: Option<u64>,
    /// Identity of the admitted root image when present.
    root_artifact: Option<RootDescriptor>,
    /// Whether the receiver already had the root image.
    root_reused: Option<bool>,
    /// Number of payload bytes sent for the root image.
    root_payload_bytes_transferred: Option<u64>,
    /// Logical size of the root image when supplied.
    root_logical_bytes: Option<u64>,
    /// Allocated bytes recorded for the root image.
    root_allocated_bytes: Option<u64>,
    /// Receiver-specific timing diagnostics.
    timings: Option<ArtifactTimings>,
}

impl From<&AdmissionReceipt> for GuestTransfer {
    fn from(receipt: &AdmissionReceipt) -> Self {
        let traffic = &receipt.traffic;
        Self {
            generation_reused: receipt.generation_reused,
            objects_total: traffic.objects_total,
            objects_reused: traffic.objects_reused,
            objects_transferred: traffic.objects_transferred,
            payload_bytes_transferred: traffic.payload_bytes_transferred,
            root_artifact: receipt.root_artifact.clone(),
            root_reused: traffic.root_reused,
            root_payload_bytes_transferred: traffic.root_payload_bytes_transferred,
            root_logical_bytes: traffic.root_logical_bytes.flatten(),
            root_allocated_bytes: traffic.root_allocated_bytes,
            timings: receipt.timings.clone().flatten(),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct RootSizes {
    /// Logical size of the root before sparse encoding.
    logical_bytes: Option<u64>,
    /// Bytes allocated for the retained root.
    allocated_bytes: Option<u64>,
}

pub(super) fn execute(store: &StateStore, grant: &Grant, lock: &OperationLock) -> Result<Outcome> {
    grant.check(lock)?;
    if grant.header.action.is_machine() {
        if grant.header.action != Action::MachineBuild
            && let Some(result) = firewall_settings::execute(grant, lock, profile()?)?
        {
            return Ok(result);
        }
        let release = progress::phase("building_release", || build_release(store, grant, lock))?;
        if grant.header.action == Action::MachineBuild {
            let publication = cache::publish(store, grant, lock, &release)?;
            return Ok(Outcome::Built(BuiltRelease {
                schema: MACHINE_SCHEMA,
                release,
                source: grant.header.source(),
                build_publication: publication,
            }));
        }
        // Release admission still checks the host and guest artifacts selected
        // for activation. Publishing reusable builder inputs is independent.
        return send_release(store, grant, lock, &release);
    }

    let target = grant
        .header
        .target
        .as_ref()
        .ok_or_else(|| Error::Message("guest request has no target".into()))?;
    let configuration = if profile()? == "qemu-lab" {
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
    receipt.check_transfer(target, &grant.header.source())?;
    let publication = cache::publish(store, grant, lock, &receipt.system)?;
    grant.check(lock)?;
    let request = GuestDeploymentRequest::reviewed(receipt, grant.id.clone())?;
    let service = if grant.header.action.is_plan() {
        "airlock.Ctrl.GuestPlan"
    } else {
        "airlock.Ctrl.GuestApply"
    };
    let mut outcome = progress::phase("planning_guest", || Outcome::rpc(service, &request, grant))?;
    outcome.planned_mut()?.report_mut().build_publication = Some(publication);

    outcome.save_deployment(
        store,
        &name(
            grant,
            &format!("guest-{target}-{}", grant.header.action.as_str()),
        ),
    )?;

    Ok(outcome)
}

fn check_plan(plan: &DeploymentPlan, grant: &Grant) -> Result<()> {
    let prepared = PreparedPlan::new(grant.header.candidate()?, plan.clone())?;
    grant.approval.scope().check(prepared.plan())?;
    Ok(())
}

/// Select only Linux guests with immutable storage and root artifacts to send.
fn native_guests(
    topology: &Topology,
) -> impl Iterator<Item = (&GuestName, &StorePath, &NixosBackend)> {
    topology
        .domains
        .iter()
        .filter_map(|(name, domain)| match &domain.backend.guest {
            GuestBackend::Nixos(backend) => Some((name, &domain.backend.system.source, backend)),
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

        let bytes = fs::read(file)?;
        require(
            bytes.len() <= 32 * 1024 * 1024,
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
        source_revision: grant.header.revision.clone(),
        lock_hash: grant.header.lock_hash.clone(),
        root_artifact: root.clone(),
    };
    receipt.check_expected(&expected)?;
    Ok(())
}

fn send_release(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    release: &StorePath,
) -> Result<Outcome> {
    grant.check(lock)?;
    manifest(release, grant)?;

    let physical = physical(release.as_str());
    let topology: Topology = records::read_file(&physical.join("topology.json"))?;
    topology
        .validate()
        .map_err(|error| Error::Message(error.to_string()))?;
    let roots: BTreeMap<GuestName, RootDescriptor> =
        records::read_file(&physical.join("root-artifacts.json"))?;
    let transport = StorePath::try_from(
        fs::read_link(physical.join("transport"))?
            .to_str()
            .ok_or_else(|| Error::Message("invalid release transport link".into()))?
            .to_owned(),
    )?;

    let plan_name = name(grant, "plan");
    if grant.header.action.is_apply() && records::record_path(&plan_name)?.try_exists()? {
        let planned: PlannedDeployment<ControllerReport> = records::read_owned(&plan_name)?;
        if let Some(prepared) = planned.prepared_for(&transport) {
            grant.check(lock)?;
            check_plan(planned.plan(), grant)?;
            let mut outcome = Outcome::rpc(
                "airlock.Ctrl.MachineApply",
                &MachineDeploymentRequest {
                    schema: MachineDeploymentSchema::V2,
                    release: transport.clone(),
                    revision: grant.header.revision.clone(),
                    lock_hash: grant.header.lock_hash.clone(),
                    profile: ReleaseProfile::try_from(profile()?.to_owned())?,
                    paths: None,
                    receipts: None,
                    prepared: Some(prepared.clone()),
                    review_authorization: Some(grant.id.clone()),
                },
                grant,
            )?;
            outcome.planned_mut()?.report_mut().transport.build_seconds =
                Some(BuildSeconds::Whole(0));
            outcome.save_deployment(store, &name(grant, "apply"))?;
            return Ok(outcome);
        }
    }

    let start = Instant::now();
    let authorization: TransferredMachineAdmission = progress::phase("preparing_dom0", || {
        send_transport("prepare", &transport, grant, lock, BTreeMap::new())
    })?;
    let admission = &authorization.admission;
    require(
        admission.release.as_str() == transport.as_str()
            && !admission.activated
            && admission.domains.iter().cloned().collect::<BTreeSet<_>>()
                == native_guests(&topology)
                    .map(|(name, _, _)| name.clone())
                    .collect()
            && admission.domains.len() == native_guests(&topology).count(),
        "invalid candidate admission authorization",
    )?;
    records::save(store, &name(grant, "admission-prepare"), &authorization)?;

    let metadata_start = Instant::now();
    let metadata = progress::phase("querying_package_metadata", || machine_metadata(&topology))?;
    let metadata_seconds = metadata_start.elapsed().as_secs_f64();
    let mut metadata_file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(&mut metadata_file, &metadata)?;
    metadata_file.flush()?;

    let mut receipts = BTreeMap::new();
    for (name, system, backend) in native_guests(&topology) {
        lock.check_path()?;
        let receipt: AdmissionReceipt = decode(&process::output(
            "airlock",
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
                grant.header.revision.as_str(),
                "--lock-hash",
                grant.header.lock_hash.as_str(),
            ],
        )?)?;
        let root = roots
            .get(name)
            .ok_or_else(|| Error::Message("built release has no guest root".into()))?;
        check_guest_admission(&receipt, name, system, backend, grant, root)?;
        receipts.insert(name.clone(), receipt);
        records::save(store, &super::build::name(grant, "admissions"), &receipts)?;
    }

    let guest_transfer = receipts
        .iter()
        .map(|(name, receipt)| (name.clone(), GuestTransfer::from(receipt)))
        .collect();
    let root_inventory = receipts
        .values()
        .filter_map(|receipt| {
            let root = receipt.root_artifact.as_ref()?;
            Some((
                root.sha256.clone(),
                RootSizes {
                    logical_bytes: receipt.traffic.root_logical_bytes.flatten(),
                    allocated_bytes: receipt.traffic.root_allocated_bytes,
                },
            ))
        })
        .collect();

    let is_plan = grant.header.action.is_plan();
    let action = if is_plan { "plan" } else { "apply" };
    let planning = progress::Span::start(if is_plan {
        "planning_machine"
    } else {
        "submitting_deployment"
    });
    let mut outcome = if is_plan {
        Outcome::Planned(send_transport(action, &transport, grant, lock, receipts)?)
    } else {
        Outcome::Started(send_transport(action, &transport, grant, lock, receipts)?)
    };
    planning.complete();
    outcome = outcome.checked(grant)?;

    let report = outcome.planned_mut()?.report_mut();
    let counts = report
        .transport
        .counts
        .ok_or_else(|| Error::Message("missing machine transfer counts".into()))?
        .checked_add(authorization.counts)
        .ok_or_else(|| Error::Message("transport metric overflow".into()))?;
    let build: MachineBuildRecord = records::read_owned(&name(grant, "build"))?;
    report.transport.counts = Some(counts);
    report
        .transport
        .timings
        .get_or_insert_with(Default::default)
        .machine_metadata_seconds = Some(metadata_seconds);
    report.transport.build_seconds = Some(BuildSeconds::Measured(build.build_seconds));
    report.candidate_preparation = Some(authorization);
    report.elapsed_seconds = Some(start.elapsed().as_secs_f64());
    report.guest_transfer = Some(guest_transfer);
    report.root_inventory = Some(root_inventory);
    outcome.save_deployment(store, &name(grant, action))?;

    Ok(outcome)
}

fn response<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let result: Value = decode(bytes)?;
    require(result.is_object(), "invalid dom0 machine response")?;
    if let Some(failure) = airlock_nix_core::runtime::process::RpcFailure::from_reply(&result) {
        return Err(Error::Remote {
            operation: "machine transport".into(),
            message: failure.error.to_string(),
            details: Box::new(result),
        });
    }

    Ok(serde_json::from_value(result)?)
}

fn send_transport<T: DeserializeOwned>(
    action: &str,
    transport: &StorePath,
    grant: &Grant,
    lock: &OperationLock,
    receipts: BTreeMap<GuestName, AdmissionReceipt>,
) -> Result<T> {
    grant.check(lock)?;
    let metadata =
        metadata::<airlock_nix_core::path_info::NarSize>(&[transport.as_str().to_owned()], true)?;
    let paths = metadata
        .into_iter()
        .map(|(path, entry)| (path, entry.nar_size))
        .collect();

    let service = match action {
        "prepare" => "airlock.Ctrl.MachinePrepare",
        "plan" => "airlock.Ctrl.MachinePlan",
        "apply" => "airlock.Ctrl.MachineApply",
        _ => return Err(Error::Message("unsupported transport action".into())),
    };
    let header = MachineDeploymentRequest {
        schema: MachineDeploymentSchema::V2,
        release: transport.clone(),
        revision: grant.header.revision.clone(),
        lock_hash: grant.header.lock_hash.clone(),
        profile: ReleaseProfile::try_from(profile()?.to_owned())?,
        paths: Some(paths),
        receipts: Some(receipts),
        prepared: None,
        review_authorization: Some(grant.id.clone()),
    };
    let paths = header
        .paths
        .as_ref()
        .ok_or_else(|| Error::Message("missing release inventory".into()))?;
    send_objects(service, &header, header.schema.as_str(), paths)
}

/// Send only the receiver-requested members of one already approved, frozen inventory.
fn send_objects<T: DeserializeOwned>(
    service: &str,
    header: &impl serde::Serialize,
    schema: &str,
    paths: &BTreeMap<StorePath, u64>,
) -> Result<T> {
    let mut child = OwnedChild(
        Command::new("qrexec-client-vm")
            .args(["dom0", service])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );

    let mut input = child.0.stdin.take().expect("piped stdin");
    let mut output = BufReader::new(child.0.stdout.take().expect("piped stdout"));
    serde_json::to_writer(&mut input, header)?;
    input.write_all(b"\n")?;
    input.flush()?;

    let mut line = Vec::new();
    output
        .by_ref()
        .take(16 * 1024 * 1024 + 1)
        .read_until(b'\n', &mut line)?;
    require(
        line.len() <= 16 * 1024 * 1024 && line.last() == Some(&b'\n'),
        "invalid or oversized dom0 inventory response",
    )?;
    let inventory: airlock_nix_core::runtime::protocol::deployment::MissingTransferPaths =
        response(&line)?;
    inventory.check(schema, paths)?;
    let missing = inventory.missing;

    let mut gzip = GzEncoder::new(input, Compression::fast());
    if !missing.is_empty() {
        let mut exporter = OwnedChild(
            Command::new("airlock-config-nix-store")
                .arg("--export")
                .args(missing.iter().map(StorePath::as_str))
                .stdout(Stdio::piped())
                .spawn()?,
        );
        io::copy(
            &mut exporter.0.stdout.take().expect("export stdout"),
            &mut gzip,
        )?;
        require(
            exporter.0.wait()?.success(),
            "machine release export failed",
        )?;
    } else {
        gzip.write_all(&[0; 8])?;
    }
    drop(gzip.finish()?);

    let mut bytes = Vec::new();
    output
        .take(process::LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    require(
        bytes.len() <= process::LIMIT,
        "dom0 planning response exceeds limit",
    )?;
    let result = response(&bytes)?;
    require(
        child.0.wait()?.success(),
        "machine transfer or validation failed",
    )?;

    Ok(result)
}
