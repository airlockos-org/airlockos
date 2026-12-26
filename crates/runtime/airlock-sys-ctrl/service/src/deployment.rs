//! Choose the work required by an approved submission. Settings changes
//! bypass evaluation, and build-only jobs never enter deployment dispatch.
use crate::{
    Error, Result, build,
    protocol::Action,
    records::{self, name},
    review::Grant,
};
use airlock_machine_core::{
    controller_job::{BuiltRelease, ControllerReport},
    model::PlannedDeployment,
};
use airlock_nix_core::{
    admission::GuestDeploymentRequest,
    runtime::{progress, protocol::deployment::MachineDeploymentSchema},
    state::{OperationLock, StateStore},
};
use dispatch::{Dispatch, Request};

mod admission;

mod cache;

mod dispatch;

mod firewall_settings;

mod machine;

mod transport;

/// Only a verified handoff must already be durable when the preparation lease closes.
pub(crate) enum Completion {
    HandedOff,
    Built(
        /// Published build awaiting successful lease release.
        Box<BuiltRelease>,
    ),
    Planned(
        /// Checked plan awaiting successful lease release.
        Box<PlannedDeployment<ControllerReport>>,
    ),
}

pub(super) fn execute(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    job: &mut records::JobSnapshot,
) -> Result<Completion> {
    let mut dispatch = Dispatch { store, job };
    let profile = build::profile()?;
    if grant.header().action.is_machine() {
        grant.check(lock)?;
        if grant.header().action != Action::MachineBuild
            && let Some(request) = firewall_settings::request(grant)?
        {
            return progress::phase("planning_firewall_settings", || {
                dispatch.submit(grant, lock, Request::Settings(&request), None, |_| Ok(()))
            });
        }
        let release = progress::phase("building_release", || {
            build::machine(store, grant, lock, profile)
        })?;
        if grant.header().action == Action::MachineBuild {
            let publication = cache::publish(store, grant, lock, &release.path)?;
            return Ok(Completion::Built(Box::new(BuiltRelease {
                schema: MachineDeploymentSchema::V2,
                release: release.path,
                source: grant.header().source(),
                build_publication: publication,
            })));
        }
        // Release admission still checks the host and guest artifacts selected
        // for activation. Publishing reusable builder inputs is independent.
        return machine::submit(&mut dispatch, grant, lock, &release);
    }

    let target = grant
        .header()
        .target
        .as_ref()
        .ok_or_else(|| Error::Message("guest request has no target".into()))?;
    let receipt = build::guest(store, grant, lock, profile, target)?;
    let publication = cache::publish(store, grant, lock, &receipt.system)?;
    let request = GuestDeploymentRequest::reviewed(receipt, grant.id().clone())?;

    let copy = name(
        grant,
        &format!("guest-{target}-{}", grant.header().action.as_str()),
    );
    progress::phase("planning_guest", || {
        dispatch.submit(
            grant,
            lock,
            Request::Guest(&request),
            Some(&copy),
            |report| {
                report.build_publication = Some(publication);
                Ok(())
            },
        )
    })
}
