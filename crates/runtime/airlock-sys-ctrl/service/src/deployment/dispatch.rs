//! The sole prepare/apply boundary. Every apply crosses the same durable
//! uncertainty marker, whether sent as JSON or streamed with store objects.
use super::{Completion, transport};
use crate::{Error, Result, protocol::Action, records, require, review::Grant};
use airlock_machine_core::{
    controller_job::{ControllerReport, Outcome},
    model::{PlannedDeployment, StartedDeployment},
};
use airlock_nix_core::{
    admission::GuestDeploymentRequest,
    runtime::{
        process::rpc_decoded,
        protocol::{FirewallSettingsUpdate, deployment::MachineDeploymentRequest},
    },
    state::{OperationLock, StateStore},
};
use serde::de::DeserializeOwned;

pub(super) enum Request<'a> {
    Guest(
        /// One guest with a checked admission receipt.
        &'a GuestDeploymentRequest,
    ),
    Settings(
        /// Parameter-only change with no release transfer.
        &'a FirewallSettingsUpdate,
    ),
    Machine(
        /// Prepared plan or release inventory with guest admissions.
        &'a MachineDeploymentRequest,
    ),
}

impl Request<'_> {
    fn service(&self, action: Action) -> Result<&'static str> {
        match (self, action) {
            (Self::Guest(_), Action::GuestPrepare) => Ok("airlock.Ctrl.GuestPlan"),
            (Self::Guest(_), Action::GuestApply) => Ok("airlock.Ctrl.GuestApply"),
            (Self::Settings(_) | Self::Machine(_), Action::MachinePrepare) => {
                Ok("airlock.Ctrl.MachinePlan")
            }
            (Self::Settings(_) | Self::Machine(_), Action::MachineApply) => {
                Ok("airlock.Ctrl.MachineApply")
            }
            _ => Err(Error::Message(
                "request differs from approved deployment operation".into(),
            )),
        }
    }

    fn send<T: DeserializeOwned>(&self, service: &str) -> Result<T> {
        match self {
            Self::Guest(request) => rpc_decoded(service, *request, None),
            Self::Settings(request) => rpc_decoded(service, *request, None),
            Self::Machine(request) if request.prepared.is_some() => {
                rpc_decoded(service, *request, None)
            }
            Self::Machine(request) => transport::stream(service, request),
        }
    }
}

pub(super) struct Dispatch<'a> {
    /// Store that publishes the handoff record before any apply RPC.
    pub(super) store: &'a StateStore,
    /// Approved job associated with the active controller worker.
    pub(super) job: &'a mut records::JobSnapshot,
}

impl Dispatch<'_> {
    pub(super) fn submit(
        &mut self,
        grant: &Grant,
        lock: &OperationLock,
        request: Request<'_>,
        copy: Option<&str>,
        enrich: impl FnOnce(&mut ControllerReport) -> Result<()>,
    ) -> Result<Completion> {
        require(
            self.job.request() == Some(grant.header())
                && self.job.authorization_id() == Some(grant.id()),
            "job differs from protected deployment approval",
        )?;
        let action = grant.header().action;
        let service = request.service(action)?;
        grant.check(lock)?;
        if action.is_prepare() {
            let mut planned: PlannedDeployment<ControllerReport> = request.send(service)?;
            grant.check_plan(planned.plan())?;
            enrich(planned.report_mut())?;
            if let Some(name) = copy {
                records::save(self.store, name, &planned)?;
            }
            return Ok(Completion::Prepared(Box::new(planned)));
        }

        self.apply(
            || request.send(service),
            |started| grant.check_plan(started.planned.plan()),
            copy,
            enrich,
        )
    }

    fn apply(
        &mut self,
        send: impl FnOnce() -> Result<StartedDeployment<ControllerReport>>,
        check: impl FnOnce(&StartedDeployment<ControllerReport>) -> Result<()>,
        copy: Option<&str>,
        enrich: impl FnOnce(&mut ControllerReport) -> Result<()>,
    ) -> Result<Completion> {
        self.job.begin_handoff()?;
        records::save_job(self.store, self.job)?;
        let mut started = send()?;
        check(&started)?;

        // Metrics can fail independently. Commit the checked unit before
        // propagating their error, writing secondary records or closing the lease.
        let metrics = enrich(started.planned.report_mut());
        self.job.finish_with_result(Outcome::Started(started))?;
        records::save_job(self.store, self.job)?;
        metrics?;
        if let Some(name) = copy {
            let Some(Outcome::Started(receipt)) = self.job.result() else {
                return Err(Error::Message("missing checked deployment receipt".into()));
            };
            records::save(self.store, name, receipt)?;
        }
        Ok(Completion::HandedOff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::approved_apply;
    use airlock_machine_core::model::Plan as DeploymentPlan;
    use serde_json::json;

    #[test]
    fn unavailable_journal_prevents_dispatch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        records::save_job(&store, &mut job)?;
        let record = store.record::<records::JobSnapshot>(
            records::key(&records::job_key(job.request_id()))?,
            records::LIMIT,
        )?;
        let _writer = record.try_write(records::owner(
            "Test writer",
            "Hold the job record",
            airlock_nix_core::state::OperationKind::Review,
        )?)?;
        let result = Dispatch {
            store: &store,
            job: &mut job,
        }
        .apply(
            || panic!("apply sent without durable intent"),
            |_| panic!(),
            None,
            |_| panic!(),
        );
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn unchecked_receipt_keeps_dispatch_uncertain() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        let mut dispatch = Dispatch {
            store: &store,
            job: &mut job,
        };
        let started = serde_json::from_value(json!({
            "unit": "airlock-machine-deploy-123-456",
            "plan": DeploymentPlan::default()
        }))?;
        let result = dispatch.apply(
            || Ok(started),
            |_| Err(Error::Message("scope exceeded".into())),
            None,
            |_| panic!("unchecked report"),
        );
        assert!(result.is_err());
        assert!(dispatch.job.needs_reconciliation());
        assert!(dispatch.job.result().is_none());
        assert!(
            dispatch
                .apply(
                    || panic!("duplicate dispatch"),
                    |_| panic!(),
                    None,
                    |_| panic!()
                )
                .is_err()
        );
        Ok(())
    }

    /// A failed secondary report must not erase the checked systemd unit.
    #[test]
    fn dispatch_survives_report_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = StateStore::initialize(root.path())?;
        let mut job = approved_apply()?;
        let record = store.record::<records::JobSnapshot>(
            records::key(&records::job_key(job.request_id()))?,
            records::LIMIT,
        )?;
        let mut dispatch = Dispatch {
            store: &store,
            job: &mut job,
        };
        let unit = "airlock-machine-deploy-123-456";
        let result = dispatch.apply(
            || {
                assert_eq!(
                    record.read()?.value().unwrap().handoff(),
                    Some(airlock_nix_core::job::Handoff::Uncertain)
                );
                Ok(serde_json::from_value(json!({
                    "unit":unit, "plan":DeploymentPlan::default()
                }))?)
            },
            |_| Ok(()),
            None,
            |_| Err(Error::Message("report failed".into())),
        );
        assert!(result.is_err());
        let snapshot = record.read()?;
        let saved = snapshot.value().unwrap();
        assert_eq!(
            saved.handoff(),
            Some(airlock_nix_core::job::Handoff::Confirmed)
        );
        assert_eq!(serde_json::to_value(saved)?["result"]["unit"], unit);
        Ok(())
    }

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
