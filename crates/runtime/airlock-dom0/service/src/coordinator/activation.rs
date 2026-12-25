//! Publish one prepared attempt, interpret the engine's commands and record its outcome.
//! All live receipts are local to this run. No phase read from disk can supply one.

use super::verification::VerifiedDeployment;
use super::{approval::Dispatch, preflight::Prepared, *};
use airlock_deployment_core::{
    engine::{Command, Evidence},
    host::CheckedGeneration,
    storage::staging::{StagedGenerations, persistence::PinnedGenerations},
};
use airlock_nix_core::runtime::progress;

/// Resources held for exactly one published attempt. Intermediate receipts are
/// passed directly to their consumers and never reconstructed from a journal.
struct Execution<'a> {
    // Adapter for the active machine.
    coordinator: &'a Coordinator,
    // Protected in-memory journal, updated at each externally visible phase.
    deployment: &'a mut Deployment,
    // Serializes observations and effects through the final publication.
    lock: &'a mut MachineLock,
    // Immutable candidate whose artifacts and source were checked during preflight.
    release: &'a Release,
    // Retained prior topology supplying retirement and rollback identities.
    baseline: &'a Release,
    // Explicit, identity-checked private-volume replacement operations.
    copies: &'a [super::migration::PrivateCopy],
}

impl Coordinator {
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
        let mut dispatch = match durable.begin(deployment.record()) {
            Ok(dispatch) => dispatch,
            Err(error) => {
                self.record_failure(&mut deployment, lock, &error)?;
                return Err(error);
            }
        };
        let mut execution = Execution {
            coordinator: self,
            deployment: &mut deployment,
            lock,
            release: &r,
            baseline: &baseline,
            copies: &copies,
        };
        let result = progress::phase("activation", || execution.run(&mut dispatch, pinned));
        if result.is_err() {
            dispatch.interrupt();
        }
        let engine = dispatch.into_engine();
        durable.finish(&engine);
        if let Err(error) = result {
            if engine.command() == Command::RecordFailure {
                self.record_failure(&mut deployment, lock, &error)?;
            }
            return Err(error);
        }
        self.link_recovery(&mut deployment, previous)?;
        Ok(deployment.into_record())
    }
}

impl Execution<'_> {
    fn run(&mut self, dispatch: &mut Dispatch<'_>, pinned: PinnedGenerations) -> Result<()> {
        let directory = self
            .coordinator
            .state
            .join("transactions")
            .join(self.deployment.intent().id.as_str());
        let _session = self.coordinator.runner.enter_deployment(directory)?;
        let (host, guests) = self.stage(dispatch, pinned)?;
        self.configure(dispatch, guests)?;
        let verified = self.start_and_verify(dispatch)?;
        self.select(dispatch, &host, &verified)?;
        dispatch.perform(Evidence::Published, |_| {
            self.coordinator.complete_deployment(
                self.release,
                self.deployment,
                self.lock,
                &verified,
            )
        })?;
        ensure!(
            dispatch.command() == Command::Done,
            "deployment did not reach publication"
        );
        Ok(())
    }

    fn phase(&mut self, phase: Phase) -> Result<()> {
        self.coordinator
            .publish_phase(self.deployment, phase, self.lock)
    }

    fn stage(
        &mut self,
        dispatch: &mut Dispatch<'_>,
        pinned: PinnedGenerations,
    ) -> Result<(CheckedGeneration, StagedGenerations)> {
        let (host, guests) = dispatch.perform(Evidence::Staged, |authority| {
            self.release.recheck()?;
            self.phase(Phase::Staging)?;
            let host = self
                .coordinator
                .stage_host(authority, self.deployment, self.release)?;
            let guests = self
                .coordinator
                .stage_images(self.deployment, authority, pinned)?;
            Ok((host, guests))
        })?;
        dispatch.perform(Evidence::BootPrepared, |authority| {
            self.phase(Phase::HostBootPreparation)?;
            self.coordinator
                .prepare_boot(authority, self.deployment, &host)
        })?;
        Ok((host, guests))
    }

    /// Hold the exact retirement records across shutdown. Configuration independently
    /// rechecks quiescence before it can consume the staged guest generations.
    fn configure(&mut self, dispatch: &mut Dispatch<'_>, guests: StagedGenerations) -> Result<()> {
        let retirement = dispatch.perform(Evidence::SelectionSaved, |authority| {
            let records = self.coordinator.prepare_retirements(
                authority,
                self.deployment,
                self.baseline,
                self.release,
            )?;
            self.coordinator
                .save_selection(self.deployment, self.release)?;
            Ok(records)
        })?;
        dispatch.perform(Evidence::Stopped, |authority| {
            self.phase(Phase::Stopping)?;
            self.coordinator
                .stop_guests(authority, self.deployment, self.baseline)
        })?;
        dispatch.perform(Evidence::Retired, |authority| {
            self.phase(Phase::Retiring)?;
            self.coordinator
                .retire_guests(authority, self.deployment, retirement)
        })?;
        dispatch.perform(Evidence::Configured, |authority| {
            let configuration =
                authority.enter_configuration(self.coordinator, self.deployment, self.lock)?;
            self.coordinator.activate_applications(
                &configuration,
                self.baseline,
                self.release,
                &guests,
            )?;
            self.coordinator
                .configure(&configuration, self.release, self.copies, &guests)
        })?;
        if dispatch.command() == Command::CopyPrivate {
            dispatch.perform(Evidence::Copied, |authority| {
                self.phase(Phase::CopyingPrivate)?;
                self.coordinator
                    .copy_private(self.copies, authority, self.deployment)
            })?;
        }
        dispatch.perform(Evidence::Restored, |authority| {
            self.coordinator
                .restore_guests(authority, self.deployment, self.release)
        })
    }

    fn start_and_verify(&mut self, dispatch: &mut Dispatch<'_>) -> Result<VerifiedDeployment> {
        dispatch.perform(Evidence::Started, |authority| {
            self.phase(Phase::Starting)?;
            self.coordinator
                .start_guests(authority, self.deployment, self.release)
        })?;
        let verified = dispatch.perform(Evidence::Verified, |_| {
            self.phase(Phase::Verifying)?;
            let plan = &self.deployment.intent().plan;
            let required = if plan.live_applications {
                &plan.stage
            } else {
                &plan.start
            }
            .iter()
            .cloned()
            .collect();
            progress::phase("verifying_deployment", || {
                self.coordinator
                    .verify_deployment(self.release, self.deployment, &required)
            })
        })?;
        if dispatch.command() == Command::Reconnect {
            dispatch.perform(Evidence::Reconnected, |_| {
                self.phase(Phase::GuiReconnecting)?;
                let observations = self
                    .coordinator
                    .gui_verify(self.deployment.gui_snapshots()?)?;
                self.deployment.progress_mut().details.gui_reconnected = Some(observations);
                Ok(())
            })?;
        }
        Ok(verified)
    }

    /// A saved binding borrows both observations. Only the journal acknowledgment
    /// turns it into the capability consumed by the storage selection adapter.
    fn select(
        &mut self,
        dispatch: &mut Dispatch<'_>,
        host: &CheckedGeneration,
        guests: &VerifiedDeployment,
    ) -> Result<()> {
        let saved = dispatch.perform(Evidence::Bound, |authority| {
            self.coordinator.invalidate_boot_cache()?;
            self.phase(Phase::HostBootSelection)?;
            self.release.recheck()?;
            let saved = authority.save_host_binding(
                &self.coordinator.runner,
                self.deployment,
                self.release,
                host,
                guests,
            )?;
            let running = state::host()?;
            guests.phase(self.coordinator, self.release, self.deployment, &running)?;
            let progress = self.deployment.progress_mut();
            progress.host_running = Some(running);
            progress.verified_at = Some(state::now());
            Ok(saved)
        })?;
        let journaled = dispatch.perform(Evidence::BindingJournaled, |_| {
            self.coordinator.journal_binding(self.deployment, saved)
        })?;
        dispatch.perform(Evidence::BootSelected, |_| {
            self.coordinator.runner.select_host_boot(journaled)
        })
    }
}
