//! Pair the outstanding command with the exact durable operation before issuing
//! a resource request. Persisted phases cannot satisfy these checks.

use super::*;

/// Command-scoped access to the published plan. Ordinary requests borrow this
/// cursor, so advancing it requires dropping the previous command's requests.
/// Only the binding receipt spans commands, until boot selection consumes it.
pub(in crate::coordinator) struct Dispatch<'a> {
    // The exact authority whose readiness was consumed to start this engine.
    pub(super) durable: &'a DurableAuthorization,
    // Single volatile position, never reconstructed from a progress phase.
    pub(super) engine: Engine,
}

impl<'gate> Dispatch<'gate> {
    pub(in crate::coordinator) fn command(&self) -> DeploymentCommand {
        self.engine.command()
    }

    /// Run an effect only if its success receipt is the one the engine expects.
    /// The borrow prevents callbacks from advancing the cursor themselves.
    pub(in crate::coordinator) fn perform<T>(
        &mut self,
        receipt: Evidence,
        effect: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            self.engine.expects(receipt),
            "deployment command {command:?} cannot produce {receipt:?}",
            command = self.command()
        );
        let result = effect(self);
        self.engine.observe(if result.is_ok() {
            receipt
        } else {
            Evidence::Interrupted
        });
        result
    }

    /// Stop on an error outside an effect, including session setup or a rejected step.
    pub(in crate::coordinator) fn interrupt(&mut self) {
        if !matches!(
            self.command(),
            DeploymentCommand::RecordFailure | DeploymentCommand::PreserveJournal
        ) {
            self.engine.observe(Evidence::Interrupted);
        }
    }

    #[cfg(test)]
    pub(super) fn observe(&mut self, evidence: Evidence) {
        self.engine.observe(evidence);
    }

    pub(in crate::coordinator) fn into_engine(self) -> Engine {
        self.engine
    }

    fn require(&self, expected: DeploymentCommand) -> Result<()> {
        let actual = self.command();
        ensure!(
            actual == expected,
            "deployment command {actual:?} cannot execute {expected:?}"
        );
        Ok(())
    }

    pub(in crate::coordinator) fn enter_configuration<'a>(
        &'a self,
        coordinator: &Coordinator,
        deployment: &'a mut Deployment,
        lock: &mut MachineLock,
    ) -> Result<Configuring<'a>> {
        self.require(DeploymentCommand::Configure)?;
        self.durable
            .enter_configuration(coordinator, deployment, lock)
    }

    pub(in crate::coordinator) fn shutdown<'a>(
        &'a self,
        deployment: &Deployment,
        name: &GuestName,
        observation: &ShutdownObservation,
    ) -> Result<ShutdownRequest<'a>> {
        self.require(DeploymentCommand::Stop)?;
        self.durable.shutdown(deployment, name, observation)
    }

    pub(in crate::coordinator) fn start<'a>(
        &'a self,
        deployment: &Deployment,
        name: &GuestName,
    ) -> Result<StartRequest<'a>> {
        self.require(DeploymentCommand::Start)?;
        self.durable.start(deployment, name)
    }

    /// Retirement samples independently and cannot supply the later configuration permission.
    pub(in crate::coordinator) fn require_stopped_for_retirement(
        &self,
        coordinator: &Coordinator,
    ) -> Result<()> {
        self.require(DeploymentCommand::Stop)?;
        ensure!(
            self.durable
                .effects
                .configuration
                .stopped(&coordinator.running_for_quiescence()?),
            "deployment VM state changed or shutdown is incomplete; reconcile before retirement"
        );
        Ok(())
    }

    /// Enter storage execution only with selections captured before this intent was published.
    pub(in crate::coordinator) fn activate_pinned(
        &self,
        deployment: &Deployment,
        pinned: airlock_deployment_core::storage::staging::persistence::PinnedGenerations,
    ) -> Result<airlock_deployment_core::storage::staging::StagedGenerations> {
        self.require(DeploymentCommand::Stage)?;
        self.durable
            .effects
            .storage
            .activate_pinned(
                &self.durable.operation,
                deployment.context(),
                pinned,
                &staging::current_snapshot(deployment.intent())?,
            )
            .context("pinned generations differ from published execution intent")
    }

    /// Pin only a baseline and transaction/VM root selected by the checked retirement plan.
    pub(in crate::coordinator) fn retirement_pin<'a>(
        &'a self,
        deployment: &Deployment,
        index: usize,
        receipt: &airlock_deployment_core::retirement::Receipt,
    ) -> Result<airlock_deployment_core::retirement::RetirementPin<'a>> {
        self.require(DeploymentCommand::SaveSelection)?;
        self.durable
            .effects
            .retirements
            .pin(
                &self.durable.operation,
                deployment.context(),
                index,
                receipt,
            )
            .context("retirement baseline pin denied")
    }

    /// Select reversible retirement/restoration with exact trash, VM and storage identities.
    pub(in crate::coordinator) fn retirement<'a>(
        &'a self,
        deployment: &Deployment,
        index: usize,
        kind: airlock_deployment_core::retirement::Kind,
        receipt: &'a airlock_deployment_core::retirement::Receipt,
        observed: &airlock_deployment_core::retirement::Observation,
    ) -> Result<airlock_deployment_core::retirement::RetirementRequest<'a>> {
        let (command, plan) = match kind {
            airlock_deployment_core::retirement::Kind::Retire => {
                (DeploymentCommand::Retire, &self.durable.effects.retirements)
            }
            airlock_deployment_core::retirement::Kind::Restore => (
                DeploymentCommand::Restore,
                &self.durable.effects.restorations,
            ),
        };
        self.require(command)?;
        plan.request(
            &self.durable.operation,
            deployment.context(),
            index,
            receipt,
            observed,
        )
        .context("retirement/restoration identity, storage, power or authority check failed")
    }

    /// Select only a retained host operation under the unchanged executing deployment.
    pub(in crate::coordinator) fn host<'a>(
        &'a self,
        deployment: &Deployment,
        action: airlock_deployment_core::host::Action,
    ) -> Result<airlock_deployment_core::host::HostRequest<'a>> {
        use airlock_deployment_core::host::Action;
        self.require(match action {
            Action::PinHost
            | Action::PinTransport
            | Action::Publish
            | Action::Validate
            | Action::PinController
            | Action::InstallController => DeploymentCommand::Stage,
            Action::ProtectBoot
            | Action::Profile
            | Action::InstallBoot
            | Action::SealBoot
            | Action::Checkpoint => DeploymentCommand::PrepareBoot,
        })?;
        self.durable
            .effects
            .host
            .request(&self.durable.operation, deployment.context(), action)
            .context("host execution authority differs or is not executing")
    }

    /// Candidate boot effects require the checked result from this exact durable context.
    pub(in crate::coordinator) fn host_checked<'a>(
        &'a self,
        deployment: &Deployment,
        action: airlock_deployment_core::host::Action,
        receipt: &'a airlock_deployment_core::host::CheckedGeneration,
    ) -> Result<airlock_deployment_core::host::HostRequest<'a>> {
        self.require(DeploymentCommand::PrepareBoot)?;
        self.durable
            .effects
            .host
            .request_checked(
                &self.durable.operation,
                deployment.context(),
                action,
                receipt,
            )
            .context("checked host generation or execution authority differs")
    }

    /// Bind the verified guest generations to the host before it can be selected.
    pub(in crate::coordinator) fn save_host_binding<'a>(
        &self,
        runner: &crate::process::Runner,
        deployment: &Deployment,
        release: &Release,
        host: &'a airlock_deployment_core::host::CheckedGeneration,
        verified: &'a verification::VerifiedDeployment,
    ) -> Result<crate::process::SavedHostBoot<'a>>
    where
        'gate: 'a,
    {
        self.require(DeploymentCommand::BindBoot)?;
        let target = staging::target(&deployment.intent().release, release.fingerprint())?;
        let request = self
            .durable
            .effects
            .host
            .bind_verified(
                &self.durable.operation,
                deployment.context(),
                host,
                verified.guests(),
                &target,
                state::boot_id()?.as_str(),
            )
            .context(
                "guest verification and host generation belong to different deployments or boots",
            )?;
        runner.save_host_binding(request)
    }

    /// Select an exact approved private-copy pair; uncertainty never returns a clone request.
    pub(in crate::coordinator) fn copy<'a>(
        &'a self,
        deployment: &Deployment,
        index: usize,
        receipt: &airlock_deployment_core::copy::Receipt,
        observed: &'a airlock_deployment_core::copy::Observation,
    ) -> Result<Option<airlock_deployment_core::copy::CopyIntent<'a>>> {
        self.require(DeploymentCommand::CopyPrivate)?;
        self.durable.effects.copies.prepare(&self.durable.operation, deployment.context(), index, receipt, observed)
            .map_err(|denial| anyhow::anyhow!("private copy denied: {denial:?}; uncertain copies require explicit reconciliation"))
    }
}
