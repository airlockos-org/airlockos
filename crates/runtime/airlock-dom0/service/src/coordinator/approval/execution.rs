//! Issue short-lived requests only while the corresponding command owns the execution cursor.

use super::*;

/// Configuration requests for an executing attempt whose required VMs were observed stopped.
pub(crate) struct Configuring<'a> {
    // Journal bound to this permission when the halted inventory was checked.
    deployment: &'a Deployment,
    // Companion device, storage and PCI plans retained by this same attempt.
    authority: &'a DurableAuthorization,
    // Verified entry permission borrowing the operation and its retained VM configuration.
    configuration: airlock_deployment_core::configuration::QuiescentConfiguration<'a>,
}

impl Configuring<'_> {
    /// Identify this configuration run in setup reports.
    pub(crate) fn attempt(&self) -> &TransactionId {
        &self.deployment.intent().id
    }

    pub(in crate::coordinator) fn intent(&self) -> &DeploymentIntent {
        self.deployment.intent()
    }

    /// Backend setup consumes the accepted in-memory staging result, never a raw map.
    pub(crate) fn staged_storage<'a>(
        &'a self,
        index: usize,
        staged: &'a airlock_deployment_core::storage::staging::StagedGenerations,
    ) -> Result<Option<airlock_deployment_core::storage::staging::StagedBackend<'a>>> {
        let definition = self
            .authority
            .effects
            .storage
            .definitions()
            .get(index)
            .context("missing checked storage definition")?;
        if definition.native.is_none() {
            return Ok(None);
        }
        self.authority
            .effects
            .storage
            .select_staged(
                &self.authority.operation,
                self.deployment.context(),
                staged,
                index,
            )
            .map(Some)
            .context("staged backend differs from executing deployment")
    }

    /// Observe exact retained device definitions without granting mutation permission.
    pub(crate) fn device_definitions(&self) -> &[airlock_deployment_core::devices::Definition] {
        self.authority.effects.devices.definitions()
    }

    /// Select a declaration from its checked VM/assignment indices and named hardware observations.
    pub(crate) fn device_explicit<'a>(
        &'a self,
        vm: usize,
        assignment: usize,
        hardware: &'a airlock_deployment_core::pci::Device,
        observed: &airlock_deployment_core::devices::Observation,
    ) -> Result<airlock_deployment_core::devices::AssignmentIntent<'a>> {
        self.authority
            .effects
            .devices
            .explicit(
                &self.authority.operation,
                self.deployment.context(),
                vm,
                assignment,
                hardware,
                observed,
            )
            .context("declared PCI assignment differs from scope, identity or ownership")
    }

    /// Automatic discovery still requires original scope, executing intent and eligible network hardware.
    pub(crate) fn device_automatic<'a>(
        &'a self,
        vm: usize,
        hardware: &'a airlock_deployment_core::pci::Device,
        observed: &airlock_deployment_core::devices::Observation,
    ) -> Result<airlock_deployment_core::devices::AssignmentIntent<'a>> {
        self.authority
            .effects
            .devices
            .automatic(
                &self.authority.operation,
                self.deployment.context(),
                vm,
                hardware,
                observed,
            )
            .context("automatic PCI assignment differs from scope, eligibility or ownership")
    }

    /// Bind the complete observed handoff to the original endpoint fields and executing gate.
    pub(in crate::coordinator) fn pci<'a>(
        &'a self,
        observed: &'a airlock_deployment_core::pci::CheckedObservation,
    ) -> Result<airlock_deployment_core::pci::Handoff<'a>> {
        self.authority
            .effects
            .pci
            .execution(
                &self.authority.operation,
                self.deployment.context(),
                observed,
            )
            .context("PCI handoff differs from the checked plan or durable execution context")
    }

    /// Borrow immutable configuration inputs for observation, without mutation permission.
    pub(crate) fn definitions(&self) -> &[airlock_deployment_core::configuration::Definition] {
        self.authority.effects.configuration.definitions()
    }

    /// Select VM creation from the retained definition and current durable operation.
    pub(crate) fn create<'a>(
        &'a self,
        index: usize,
        exists: bool,
    ) -> Result<Option<airlock_deployment_core::configuration::CreateRequest<'a>>> {
        self.configuration
            .create(self.deployment.context(), index, exists)
            .map_err(|denial| anyhow::anyhow!("configuration creation denied: {denial:?}"))
    }

    /// Admit only a declared key/value for the observed halted VM.
    pub(crate) fn setting<'a>(
        &'a self,
        selection: airlock_deployment_core::configuration::Selection,
        observation: &airlock_deployment_core::configuration::SettingObservation,
    ) -> Result<Option<airlock_deployment_core::configuration::SettingRequest<'a>>> {
        self.configuration
            .setting(self.deployment.context(), selection, observation)
            .map_err(|denial| anyhow::anyhow!("configuration setting denied: {denial:?}"))
    }

    /// Global preparation/finish and legacy compatibility retain the complete checked namespace.
    pub(in crate::coordinator) fn batch<'a>(
        &'a self,
        phase: airlock_deployment_core::configuration::SetupPhase,
    ) -> Result<airlock_deployment_core::configuration::BatchRequest<'a>> {
        self.configuration
            .batch(self.deployment.context(), phase)
            .map_err(|denial| anyhow::anyhow!("configuration batch denied: {denial:?}"))
    }
}

impl DurableAuthorization {
    /// Sample Qubes now, including on resume or rollback. No journal record supplies this evidence.
    pub(super) fn enter_configuration<'a>(
        &'a self,
        coordinator: &Coordinator,
        deployment: &'a mut Deployment,
        lock: &mut MachineLock,
    ) -> Result<Configuring<'a>> {
        let running = coordinator.running_for_quiescence()?;
        let configuration = self.effects.configuration.enter(&self.operation, deployment.context(), &running)
            .map_err(|denial| match denial {
                airlock_deployment_core::configuration::Denial::Running => anyhow::anyhow!(
                    "deployment VM state changed or shutdown is incomplete; reconcile before configuration"
                ),
                other => anyhow::anyhow!("configuration entry denied: {other:?}"),
            })?;
        coordinator.publish_phase(deployment, Phase::Configuring, lock)?;
        Ok(Configuring {
            deployment,
            authority: self,
            configuration,
        })
    }

    /// Request a shutdown mode selected from the immutable checked plan and fresh observations.
    pub(super) fn shutdown<'a>(
        &'a self,
        deployment: &Deployment,
        name: &GuestName,
        observation: &ShutdownObservation,
    ) -> Result<ShutdownRequest<'a>> {
        let context = deployment.context();
        self.operation
            .shutdown(
                &context.attempt,
                &context.operation,
                &context.authority,
                &context.plan,
                name.as_str().to_owned(),
                observation,
            )
            .context("VM shutdown or its clients differ from the authorized executing intent")
    }

    /// Request the exact planned VM only while its own durable intent is executing.
    pub(super) fn start<'a>(
        &'a self,
        deployment: &Deployment,
        name: &GuestName,
    ) -> Result<StartRequest<'a>> {
        let context = deployment.context();
        self.operation
            .request(
                &context.attempt,
                &context.operation,
                &context.authority,
                &context.plan,
                name.as_str().to_owned(),
            )
            .context("VM start differs from the authorized executing intent")
    }

    pub(super) fn check(&self, record: &Record) -> Result<()> {
        ensure!(
            self.operation.permits(
                &AttemptId::new(record.intent.id.as_str().to_owned()),
                &IntentBinding::new(state::digest(&serde_json::to_value(record)?)?)
            ),
            "durable authorization intent differs or is not ready"
        );
        Ok(())
    }

    /// Consume readiness before entering external execution, rejecting token reuse.
    pub(in crate::coordinator) fn begin(&mut self, record: &Record) -> Result<Dispatch<'_>> {
        self.check(record)
            .inspect_err(|_| self.operation.advance(Event::Interrupted))?;
        let engine = Engine::begin(
            &mut self.operation,
            &AttemptId::new(record.intent.id.as_str().to_owned()),
            &IntentBinding::new(state::digest(&serde_json::to_value(record)?)?),
            Route {
                copies: !record.intent.plan.private_copies().is_empty(),
                reconnect: record
                    .intent
                    .gui_preserved
                    .as_ref()
                    .is_some_and(|saved| !saved.is_empty()),
            },
        )
        .context("durable authorization is not ready")?;
        Ok(Dispatch {
            durable: self,
            engine,
        })
    }

    /// Only the final publication acknowledgment completes the execution gate.
    pub(in crate::coordinator) fn finish(&mut self, engine: &Engine) {
        self.operation
            .advance(if engine.command() == DeploymentCommand::Done {
                Event::Verified
            } else {
                Event::Interrupted
            });
    }
}
