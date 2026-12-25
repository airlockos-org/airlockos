//! Qubes lifecycle adapters. Each operation obtains a request for the current guest,
//! deployment and observation immediately before dispatch.

use super::*;
use airlock_nix_core::runtime::progress;

impl Coordinator {
    pub(super) fn stop_guests(
        &self,
        durable: &approval::Dispatch<'_>,
        deployment: &Deployment,
        baseline: &Release,
    ) -> Result<()> {
        let stop = &deployment.intent().plan.stop;
        let shutdown = |name: &GuestName| {
            let observation = self.shutdown_observation(&baseline.topology, name)?;
            progress::phase("stopping_vm", || {
                self.runner
                    .shutdown_deployment(durable.shutdown(deployment, name, &observation)?)
            })
        };
        for name in stop {
            shutdown(name)?;
        }

        // The GUI authority can restart its clipboard between the two stops.
        // Once that authority is down, allow one freshly authorized stop of
        // just its planned clipboard. Still require full quiescence below.
        for name in stop {
            let Some(gui) = baseline
                .topology
                .domains
                .get(name)
                .and_then(|vm| vm.features.clipboard_authority())
            else {
                continue;
            };
            if let Some(authority) = stop.iter().find(|vm| vm.as_str() == gui) {
                let active = self.deployment_running()?;
                if active.contains(name) && !active.contains(authority) {
                    shutdown(name)?;
                }
            }
        }

        durable.require_stopped_for_retirement(self)
    }

    pub(super) fn start_guests(
        &self,
        durable: &approval::Dispatch<'_>,
        deployment: &Deployment,
        release: &Release,
    ) -> Result<()> {
        let providers = verification::Providers::new(&release.topology, false)?;
        for name in &deployment.intent().plan.start {
            if !self.running()?.contains(name) {
                progress::phase("starting_vm", || {
                    let request = durable.start(deployment, name)?;
                    providers.require(self, name)?;
                    self.runner.start_deployment(request)
                })?;
            }
        }

        Ok(())
    }

    /// Only the observation for this configuration entry permits publication and dispatch of this phase.
    pub(super) fn configure(
        &self,
        configuration: &super::approval::Configuring<'_>,
        release: &Release,
        copies: &[migration::PrivateCopy],
        staged: &airlock_deployment_core::storage::staging::StagedGenerations,
    ) -> Result<()> {
        let configuring = progress::Span::start("configuring_vms");
        self.prepare_copies(copies)?;
        if configuration.intent().plan.pci_handoff.is_some() {
            self.pci_handoff(configuration, configuration.intent().recovery_of.is_some())?;
        }
        use crate::setup_config::report::ExpectedSetup;
        use airlock_deployment_core::configuration::SetupPhase;
        let expected = ExpectedSetup::for_release(configuration.attempt().clone(), release)?;
        let result_path = self
            .runner
            .configuration_log_directory()?
            .join("setup-config.json");
        self.runner
            .configuration_protocol(configuration.batch(SetupPhase::Protocol)?)?;
        crate::setup_config::report::clear_result(&result_path)?;
        self.runner
            .configuration_batch(configuration.batch(SetupPhase::Prepare)?)?;
        crate::setup_config::reconcile::apply_deployment(
            &self.runner,
            configuration,
            staged,
            &expected,
        )?;
        self.runner
            .configuration_batch(configuration.batch(SetupPhase::Finish)?)?;

        expected.complete(&result_path)?.require(&expected)?;
        configuring.complete();
        Ok(())
    }
}
