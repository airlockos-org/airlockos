use super::preflight::Prepared;
use super::*;

use airlock_nix_core::runtime::progress;

struct Activation<'a> {
    // Immutable candidate whose artifacts and source were checked during preflight.
    release: &'a Release,
    // Retained prior topology supplying retirement and rollback identities.
    baseline: &'a Release,
    // Explicit, identity-checked private-volume replacement operations.
    copies: &'a [super::migration::PrivateCopy],
    // Whether journal recovery permits an already unassigned network controller.
    recovery: bool,
}

impl Coordinator {
    pub(super) fn publish_phase(
        &self,
        deployment: &mut Deployment,
        phase: Phase,
        lock: &mut MachineLock,
    ) -> Result<()> {
        deployment.progress_mut().phase = phase;
        lock.update(phase, Some(&deployment.intent().id))?;
        self.journal().persist(deployment.record())
    }

    pub(super) fn run_attempt(&self, prepared: Prepared, lock: &mut MachineLock) -> Result<Record> {
        let Prepared {
            release: r,
            baseline,
            copies,
            previous,
            mut deployment,
            authorization,
            pinned,
        } = prepared;
        // Finish fallible observation before consuming approval. From publication
        // onward, even an uncertain write failure is recovered through the protected deployment journal.
        r.recheck()?;
        baseline.recheck()?;
        lock.update(Phase::Preflight, Some(&deployment.intent().id))?;
        let mut durable = self.publish_intent(deployment.record(), authorization)?;
        let _recording = self.progress(deployment.intent().id.as_str());
        let result = progress::phase("activation", || {
            self.activate(
                Activation {
                    release: &r,
                    baseline: &baseline,
                    copies: &copies,
                    recovery: previous.is_some(),
                },
                &mut deployment,
                lock,
                &mut durable,
                pinned,
            )
        });
        durable.finish(result.is_ok());
        if let Err(error) = result {
            // Once armed, a helper or fsync error can follow publication. Keep the durable
            // intent (or committed outcome) for stage one, even if the helper never replied.
            if deployment.record().progress.details.boot_binding.is_some() {
                return Err(error);
            }
            let failed = deployment.record().progress.phase;
            deployment.progress_mut().details.error = Some(format!("{error:#}"));
            deployment.progress_mut().details.failed_phase = Some(failed);
            self.publish_phase(&mut deployment, Phase::Failed, lock)
                .context(format!(
                    "activation failed: {error:#}; failed to record failure"
                ))?;
            return Err(error);
        }

        if let Some(mut old) = previous {
            old.progress.details.recovered_by = Some(deployment.intent().id.clone());
            if let Err(error) = state::save(&self.journal().history_path(&old.intent.id), &old) {
                deployment.progress_mut().details.recovery_history_error =
                    Some(Some(format!("{error:#}")));
                self.journal().persist(deployment.record())?;
            }
        }

        Ok(deployment.into_record())
    }

    fn activate(
        &self,
        activation: Activation<'_>,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        durable: &mut super::approval::DurableAuthorization,
        pinned: airlock_deployment_core::storage::staging::persistence::PinnedGenerations,
    ) -> Result<()> {
        durable.begin(deployment.record())?;
        let Activation {
            release: r,
            baseline,
            ..
        } = activation;
        let directory = self
            .state
            .join("transactions")
            .join(deployment.intent().id.as_str());
        self.runner.enter_deployment(directory)?;
        r.recheck()?;
        self.publish_phase(deployment, Phase::Staging, lock)?;
        use airlock_deployment_core::host::Action as HostAction;
        self.host_effect(durable.host(deployment, HostAction::PinHost)?)?;
        self.host_effect(durable.host(deployment, HostAction::PinTransport)?)?;
        let host_generation = self.host_generation(durable.host(
            deployment,
            if r.manifest.host_pool.is_some() {
                HostAction::Validate
            } else {
                HostAction::Publish
            },
        )?)?;
        self.host_effect(durable.host(deployment, HostAction::PinController)?)?;
        self.host_effect(durable.host(deployment, HostAction::InstallController)?)?;
        let staged = self.stage_images(deployment, durable, pinned)?;

        self.publish_phase(deployment, Phase::HostBootPreparation, lock)?;
        for action in [
            HostAction::ProtectBoot,
            HostAction::Profile,
            HostAction::InstallBoot,
            HostAction::SealBoot,
            HostAction::Checkpoint,
        ] {
            let request = if matches!(
                action,
                HostAction::Profile | HostAction::InstallBoot | HostAction::SealBoot
            ) {
                durable.host_checked(deployment, action, &host_generation)?
            } else {
                durable.host(deployment, action)?
            };
            progress::phase("activating_host", || self.host_effect(request))?;
        }

        let mut retirement = Vec::new();
        for (index, name) in deployment.intent().plan.retire.iter().enumerate() {
            retirement.push(self.prepare_retirement(
                baseline,
                r,
                name,
                super::retirement::Execution {
                    authority: durable,
                    deployment,
                    index,
                },
            )?);
        }
        let selection = Selection {
            release: deployment.intent().release.clone(),
            previous: deployment.intent().previous.clone(),
            transaction: deployment.intent().id.clone(),
            profile: r.manifest.profile.clone(),
        };
        state::save(&self.journal().selection_path(), &selection)?;

        self.publish_phase(deployment, Phase::Stopping, lock)?;
        for name in &deployment.intent().plan.stop {
            let observation = self.shutdown_observation(&baseline.topology, name)?;
            progress::phase("stopping_vm", || {
                self.runner
                    .shutdown_deployment(durable.shutdown(deployment, name, &observation)?)
            })?;
        }

        durable.require_stopped_for_retirement(self)?;
        self.publish_phase(deployment, Phase::Retiring, lock)?;
        for (index, entry) in retirement.into_iter().enumerate() {
            self.retire(
                entry,
                super::retirement::Execution {
                    authority: durable,
                    deployment,
                    index,
                },
            )?;
        }

        let configuration = durable.enter_configuration(self, deployment, lock)?;
        let completed = self.configure(&configuration, &activation, &staged)?;
        self.finish_activation(
            activation,
            deployment,
            lock,
            durable,
            &completed,
            &host_generation,
        )
    }

    /// Only the observation for this configuration entry permits publication and dispatch of this phase.
    fn configure(
        &self,
        configuration: &super::approval::Configuring<'_>,
        activation: &Activation<'_>,
        staged: &airlock_deployment_core::storage::staging::StagedGenerations,
    ) -> Result<crate::setup_config::report::CompletedSetup> {
        let configuring = progress::Span::start("configuring_vms");
        self.prepare_copies(activation.copies)?;
        if configuration.intent().plan.pci_handoff.is_some() {
            self.pci_handoff(configuration, activation.recovery)?;
        }
        use crate::setup_config::report::ExpectedSetup;
        use airlock_deployment_core::configuration::SetupPhase;
        let expected =
            ExpectedSetup::for_release(configuration.attempt().clone(), activation.release)?;
        let result_path = self
            .runner
            .configuration_log_directory()?
            .join("setup-config.json");
        self.runner
            .configuration_protocol(configuration.batch(SetupPhase::Protocol)?)?;
        crate::setup_config::report::clear_result(&result_path)?;
        self.runner
            .configuration_batch(configuration.batch(SetupPhase::Prepare)?)?;
        crate::setup_config::reconcile::apply_deployment(&self.runner, configuration, staged)?;
        self.runner
            .configuration_batch(configuration.batch(SetupPhase::Finish)?)?;

        let completed = expected.complete(&result_path)?;
        configuring.complete();
        Ok(completed)
    }

    /// All post-configuration progress consumes a checked setup result for this attempt and topology.
    fn finish_activation(
        &self,
        activation: Activation<'_>,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        durable: &super::approval::DurableAuthorization,
        completed: &crate::setup_config::report::CompletedSetup,
        host_generation: &airlock_deployment_core::host::CheckedGeneration,
    ) -> Result<()> {
        let Activation {
            release: r, copies, ..
        } = activation;
        let expected = crate::setup_config::report::ExpectedSetup::for_release(
            deployment.intent().id.clone(),
            r,
        )?;
        completed.require(&expected)?;

        if !copies.is_empty() {
            self.publish_phase(deployment, Phase::CopyingPrivate, lock)?;
            self.copy_private(copies, durable, deployment)?;
        }
        let trash = self.active_trash()?;
        for (index, name) in deployment.intent().plan.restore.iter().enumerate() {
            self.restore(
                trash.get(name).context("missing restore journal")?.clone(),
                r,
                super::retirement::Execution {
                    authority: durable,
                    deployment,
                    index,
                },
            )?;
        }

        let providers = verification::Providers::new(&r.topology, false)?;
        self.publish_phase(deployment, Phase::Starting, lock)?;
        for name in &deployment.intent().plan.start {
            if !self.running()?.contains(name) {
                progress::phase("starting_vm", || {
                    let request = durable.start(deployment, name)?;
                    providers.require(self, name)?;
                    self.runner.start_deployment(request)
                })?;
            }
        }

        self.publish_phase(deployment, Phase::Verifying, lock)?;
        let required = deployment.intent().plan.start.iter().cloned().collect();
        let verified = progress::phase("verifying_deployment", || {
            self.verify_deployment(r, deployment, &required)
        })?;
        if !deployment.gui_snapshots()?.is_empty() {
            self.publish_phase(deployment, Phase::GuiReconnecting, lock)?;
            let evidence = self.gui_verify(deployment.gui_snapshots()?)?;
            deployment.progress_mut().details.gui_reconnected = Some(evidence);
        }

        // The existing boot path can regenerate this optimization receipt. Never
        // leave a stale 'already configured' receipt after native convergence.
        self.invalidate_boot_cache()?;

        self.publish_phase(deployment, Phase::HostBootSelection, lock)?;
        r.recheck()?;
        let saved =
            durable.save_host_binding(&self.runner, deployment, r, host_generation, &verified)?;
        let running = state::host()?;
        verified.phase(self, r, deployment, &running)?;
        deployment.progress_mut().host_running = Some(running);
        deployment.progress_mut().verified_at = Some(state::now());
        deployment.progress_mut().details.boot_binding = Some(saved.digest()?);
        self.journal().persist(deployment.record())?;
        self.runner.select_host_boot(saved)?;

        self.complete_deployment(r, deployment, lock, verified)
    }
}
