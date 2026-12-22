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
    model::{PlannedDeployment, Topology},
};
use airlock_nix_core::{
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

    let mut request = MachineDeploymentRequest {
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

    let is_plan = grant.header().action.is_plan();
    let action = if is_plan { "plan" } else { "apply" };

    request.receipts = Some(receipts);
    let stage = if is_plan {
        "planning_machine"
    } else {
        "submitting_deployment"
    };
    progress::phase(stage, || {
        dispatch.submit(
            grant,
            lock,
            Request::Machine(&request),
            Some(&name(grant, action)),
            |report| {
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
                report.transport.build_seconds = Some(BuildSeconds::Measured(built.seconds));
                report.candidate_preparation = Some(authorization);
                report.elapsed_seconds = Some(start.elapsed().as_secs_f64());
                report.guest_transfer = Some(guest_transfer);
                report.root_inventory = Some(root_inventory);
                Ok(())
            },
        )
    })
}
