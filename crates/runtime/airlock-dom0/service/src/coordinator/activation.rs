//! Publish one prepared attempt, interpret the engine's commands and record its outcome.
//! All live receipts are local to this run. No phase read from disk can supply one.

use super::{approval::Dispatch, preflight::Prepared, *};
use airlock_deployment_core::{
    engine::{Command, Evidence},
    storage::staging::persistence::PinnedGenerations,
};
use airlock_nix_core::runtime::progress;
use std::cell::OnceCell;

struct Execution<'a> {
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
        let execution = Execution {
            release: &r,
            baseline: &baseline,
            copies: &copies,
        };
        let result = progress::phase("activation", || {
            self.execute(&mut dispatch, execution, &mut deployment, lock, pinned)
        });
        if result.is_err() {
            dispatch.observe(Evidence::Interrupted);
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

    fn execute(
        &self,
        authority: &mut Dispatch<'_>,
        execution: Execution<'_>,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        pinned: PinnedGenerations,
    ) -> Result<()> {
        let Execution {
            release,
            baseline,
            copies,
        } = execution;
        let directory = self
            .state
            .join("transactions")
            .join(deployment.intent().id.as_str());
        let _session = self.runner.enter_deployment(directory)?;

        // Binding requests borrow both checked results until storage selects the boot.
        let host = OnceCell::new();
        let verified = OnceCell::new();
        let mut pins = Some(pinned);
        let mut staged = None;
        let mut retirement = None;
        let mut saved = None;
        let mut journaled = None;
        loop {
            let evidence = match authority.command() {
                Command::Stage => {
                    release.recheck()?;
                    self.publish_phase(deployment, Phase::Staging, lock)?;
                    ensure!(
                        host.set(self.stage_host(authority, deployment, release)?)
                            .is_ok(),
                        "duplicate host staging"
                    );
                    staged = Some(self.stage_images(
                        deployment,
                        authority,
                        pins.take().context("pins already consumed")?,
                    )?);
                    Evidence::Staged
                }
                Command::PrepareBoot => {
                    self.publish_phase(deployment, Phase::HostBootPreparation, lock)?;
                    self.prepare_boot(
                        authority,
                        deployment,
                        host.get().context("missing checked host")?,
                    )?;
                    Evidence::BootPrepared
                }
                Command::SaveSelection => {
                    retirement =
                        Some(self.prepare_retirements(authority, deployment, baseline, release)?);
                    self.save_selection(deployment, release)?;
                    Evidence::SelectionSaved
                }
                Command::Stop => {
                    self.publish_phase(deployment, Phase::Stopping, lock)?;
                    self.stop_guests(authority, deployment, baseline)?;
                    Evidence::Stopped
                }
                Command::Retire => {
                    self.publish_phase(deployment, Phase::Retiring, lock)?;
                    self.retire_guests(
                        authority,
                        deployment,
                        retirement.take().context("missing retirement records")?,
                    )?;
                    Evidence::Retired
                }
                Command::Configure => {
                    let configuration = authority.enter_configuration(self, deployment, lock)?;
                    self.configure(
                        &configuration,
                        release,
                        copies,
                        staged.as_ref().context("missing staged guests")?,
                    )?;
                    Evidence::Configured
                }
                Command::CopyPrivate => {
                    self.publish_phase(deployment, Phase::CopyingPrivate, lock)?;
                    self.copy_private(copies, authority, deployment)?;
                    Evidence::Copied
                }
                Command::Restore => {
                    self.restore_guests(authority, deployment, release)?;
                    Evidence::Restored
                }
                Command::Start => {
                    self.publish_phase(deployment, Phase::Starting, lock)?;
                    self.start_guests(authority, deployment, release)?;
                    Evidence::Started
                }
                Command::Verify => {
                    self.publish_phase(deployment, Phase::Verifying, lock)?;
                    let required = deployment.intent().plan.start.iter().cloned().collect();
                    let observations = progress::phase("verifying_deployment", || {
                        self.verify_deployment(release, deployment, &required)
                    })?;
                    ensure!(
                        verified.set(observations).is_ok(),
                        "duplicate guest verification"
                    );
                    Evidence::Verified
                }
                Command::Reconnect => {
                    self.publish_phase(deployment, Phase::GuiReconnecting, lock)?;
                    let observations = self.gui_verify(deployment.gui_snapshots()?)?;
                    deployment.progress_mut().details.gui_reconnected = Some(observations);
                    Evidence::Reconnected
                }
                Command::BindBoot => {
                    self.invalidate_boot_cache()?;
                    self.publish_phase(deployment, Phase::HostBootSelection, lock)?;
                    release.recheck()?;
                    let guests = verified.get().context("missing verified guests")?;
                    saved = Some(authority.save_host_binding(
                        &self.runner,
                        deployment,
                        release,
                        host.get().context("missing checked host")?,
                        guests,
                    )?);
                    let running = state::host()?;
                    guests.phase(self, release, deployment, &running)?;
                    deployment.progress_mut().host_running = Some(running);
                    deployment.progress_mut().verified_at = Some(state::now());
                    Evidence::Bound
                }
                Command::JournalBinding => {
                    journaled = Some(self.journal_binding(
                        deployment,
                        saved.take().context("missing boot binding")?,
                    )?);
                    Evidence::BindingJournaled
                }
                Command::SelectBoot => {
                    self.runner.select_host_boot(
                        journaled.take().context("boot binding was not journaled")?,
                    )?;
                    Evidence::BootSelected
                }
                Command::Publish => {
                    self.complete_deployment(
                        release,
                        deployment,
                        lock,
                        verified.get().context("missing verified guests")?,
                    )?;
                    Evidence::Published
                }
                Command::Done => return Ok(()),
                Command::RecordFailure | Command::PreserveJournal => {
                    bail!("unexpected deployment evidence")
                }
            };
            authority.observe(evidence);
        }
    }
}
