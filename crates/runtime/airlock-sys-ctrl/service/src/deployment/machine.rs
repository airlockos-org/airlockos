//! Prepare a release for dom0, reusing an authenticated plan when available.
use super::{
    Completion, admission,
    dispatch::{Dispatch, Request},
};
use crate::{
    Error, Result,
    build::{self, physical},
    records::{self, name},
    review::Grant,
};
use airlock_machine_core::{
    controller_job::{ControllerReport, GuestTransfer, RootSizes},
    model::{PlannedDeployment, Topology, TransferredMachineAdmission},
};
use airlock_nix_core::{
    admission::AdmissionReceipt,
    identity::GuestName,
    root_artifact::RootDescriptor,
    runtime::{
        progress,
        protocol::deployment::{BuildSeconds, MachineDeploymentRequest, MachineDeploymentSchema},
    },
    state::OperationLock,
    store_path::StorePath,
};
use std::{collections::BTreeMap, fs, time::Instant};

pub(super) fn submit(
    dispatch: &mut Dispatch<'_>,
    grant: &Grant,
    lock: &OperationLock,
    built: &build::Release,
) -> Result<Completion> {
    grant.check(lock)?;

    let Candidate {
        mut request,
        topology,
        roots,
    } = candidate(grant, built)?;
    let plan_name = name(grant, "plan");
    if grant.header().action.is_apply() && records::record_path(&plan_name)?.try_exists()? {
        let planned: PlannedDeployment<ControllerReport> = records::read_owned(&plan_name)?;
        if let Some(prepared) = planned.prepared_for(&request.release) {
            grant.check_plan(planned.plan())?;
            request.prepared = Some(prepared.clone());
            return dispatch.submit(
                grant,
                lock,
                Request::Machine(&request),
                Some(&name(grant, "apply")),
                |report| {
                    report.transport.build_seconds = Some(BuildSeconds::Whole(0));
                    Ok(())
                },
            );
        }
    }

    let start = Instant::now();
    let authorization = progress::phase("preparing_dom0", || {
        admission::prepare(dispatch.store, grant, lock, &mut request, &topology)
    })?;
    let (receipts, metadata_seconds) = admission::send_guests(
        dispatch.store,
        grant,
        lock,
        &authorization,
        &topology,
        &roots,
    )?;
    request.receipts = Some(receipts);

    let (action, stage) = if grant.header().action.is_prepare() {
        ("plan", "planning_machine")
    } else {
        ("apply", "submitting_deployment")
    };
    progress::phase(stage, || {
        dispatch.submit(
            grant,
            lock,
            Request::Machine(&request),
            Some(&name(grant, action)),
            |report| {
                let receipts = request
                    .receipts
                    .as_ref()
                    .ok_or_else(|| Error::Message("missing guest admissions".into()))?;
                attach_transfer(
                    report,
                    receipts,
                    authorization,
                    metadata_seconds,
                    built.seconds,
                    start.elapsed().as_secs_f64(),
                )
            },
        )
    })
}

/// Release inputs checked together before any admission request.
struct Candidate {
    // Source-bound header, subsequently populated for either reuse or transfer.
    request: MachineDeploymentRequest,
    // Declared domains whose Linux guests need storage receipts.
    topology: Topology,
    // Expected immutable root of each Linux guest.
    roots: BTreeMap<GuestName, RootDescriptor>,
}

fn candidate(grant: &Grant, built: &build::Release) -> Result<Candidate> {
    let release = &built.path;
    build::manifest(release, grant, built.profile)?;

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

    let request = MachineDeploymentRequest {
        schema: MachineDeploymentSchema::V2,
        release: transport,
        revision: grant.header().revision.clone(),
        lock_hash: grant.header().lock_hash.clone(),
        profile: built.profile,
        paths: None,
        receipts: None,
        prepared: None,
        review_authorization: Some(grant.id().clone()),
    };
    Ok(Candidate {
        request,
        topology,
        roots,
    })
}

/// Aggregate controller observations without changing the checked deployment plan.
fn attach_transfer(
    report: &mut ControllerReport,
    receipts: &BTreeMap<GuestName, AdmissionReceipt>,
    authorization: TransferredMachineAdmission,
    metadata_seconds: f64,
    build_seconds: f64,
    elapsed_seconds: f64,
) -> Result<()> {
    let counts = report
        .transport
        .counts
        .ok_or_else(|| Error::Message("missing machine transfer counts".into()))?
        .checked_add(authorization.counts)
        .ok_or_else(|| Error::Message("transport metric overflow".into()))?;

    report.transport.counts = Some(counts);
    report
        .transport
        .timings
        .get_or_insert_with(Default::default)
        .machine_metadata_seconds = Some(metadata_seconds);
    report.transport.build_seconds = Some(BuildSeconds::Measured(build_seconds));
    report.candidate_preparation = Some(authorization);
    report.elapsed_seconds = Some(elapsed_seconds);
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

    report.guest_transfer = Some(guest_transfer);
    report.root_inventory = Some(root_inventory);
    Ok(())
}
