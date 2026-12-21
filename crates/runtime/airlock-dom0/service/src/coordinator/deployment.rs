//! Freeze the journal inputs after preflight or when reopening an attempt for verification.
//! The context is evidence only. Every effect still requires its own durable authorization.

use super::*;
use airlock_deployment_core::operation::ExecutionContext;

/// One attempt whose progress may advance without changing the inputs to its effect checks.
pub(super) struct Deployment {
    // Keep ownership here so nothing can replace the plan under a cached context.
    record: Record,
    // Derived once from this exact attempt, including its authority and canonical plan digest.
    context: ExecutionContext,
}

impl Deployment {
    pub(super) fn new(record: Record) -> Result<Self> {
        let context = approval::effect_context(&record.intent)?;
        Ok(Self { record, context })
    }

    pub(super) fn intent(&self) -> &DeploymentIntent {
        &self.record.intent
    }

    /// New activations always capture the pre-disruption guest set, even when empty.
    pub(super) fn gui_snapshots(&self) -> Result<&BTreeMap<GuestName, GuiSnapshot>> {
        self.intent()
            .gui_preserved
            .as_ref()
            .context("missing preflight GUI snapshots")
    }

    pub(super) fn context(&self) -> &ExecutionContext {
        &self.context
    }

    pub(super) fn progress_mut(&mut self) -> &mut DeploymentProgress {
        &mut self.record.progress
    }

    pub(super) fn record(&self) -> &Record {
        &self.record
    }

    pub(super) fn into_record(self) -> Record {
        self.record
    }
}

/// A storage acknowledgment whose exact digest has also reached the deployment journal.
/// Only this module can issue the single-use input to the boot selection helper.
pub(crate) struct JournaledBoot<'a> {
    // The command borrows the checked host generation and live guest evidence.
    saved: crate::process::SavedHostBoot<'a>,
}

impl<'a> JournaledBoot<'a> {
    pub(crate) fn into_saved(self) -> crate::process::SavedHostBoot<'a> {
        self.saved
    }
}

impl Coordinator {
    pub(super) fn publish_phase(
        &self,
        deployment: &mut Deployment,
        phase: Phase,
        lock: &mut MachineLock,
    ) -> Result<()> {
        ensure!(
            !phase.verified(),
            "verified phase requires completion evidence"
        );
        self.write_phase(deployment, phase, lock)
    }

    /// Publish success and enable maintenance only after rechecking completion evidence.
    pub(super) fn complete_deployment(
        &self,
        release: &Release,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        verified: &verification::VerifiedDeployment,
    ) -> Result<()> {
        release.recheck()?;
        let phase = verified.observe(self, release, deployment)?;
        self.write_phase(deployment, phase, lock)?;
        self.record_verified(release, deployment, verified)
    }

    fn write_phase(
        &self,
        deployment: &mut Deployment,
        phase: Phase,
        lock: &mut MachineLock,
    ) -> Result<()> {
        deployment.progress_mut().phase = phase;
        lock.update(phase, Some(&deployment.intent().id))?;
        self.journal().persist(deployment.record())
    }

    pub(super) fn save_selection(&self, deployment: &Deployment, release: &Release) -> Result<()> {
        let selection = Selection {
            release: deployment.intent().release.clone(),
            previous: deployment.intent().previous.clone(),
            transaction: deployment.intent().id.clone(),
            profile: release.manifest.profile.clone(),
        };
        state::save(&self.journal().selection_path(), &selection)
    }

    pub(super) fn journal_binding<'a>(
        &self,
        deployment: &mut Deployment,
        saved: crate::process::SavedHostBoot<'a>,
    ) -> Result<JournaledBoot<'a>> {
        ensure!(
            deployment.record().progress.phase == Phase::HostBootSelection
                && deployment.record().progress.details.boot_binding.is_none(),
            "boot selection requires an unarmed deployment journal"
        );
        let digest = saved.digest_for(deployment.intent())?;
        deployment.progress_mut().details.boot_binding = Some(digest);
        self.journal().persist(deployment.record())?;
        Ok(JournaledBoot { saved })
    }

    pub(super) fn record_failure(
        &self,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        error: &anyhow::Error,
    ) -> Result<()> {
        let failed = deployment.record().progress.phase;
        deployment.progress_mut().details.error = Some(format!("{error:#}"));
        deployment.progress_mut().details.failed_phase = Some(failed);
        self.publish_phase(deployment, Phase::Failed, lock)
            .context(format!(
                "activation failed: {error:#}; failed to record failure"
            ))
    }

    pub(super) fn link_recovery(
        &self,
        deployment: &mut Deployment,
        previous: Option<Record>,
    ) -> Result<()> {
        if let Some(mut old) = previous {
            old.progress.details.recovered_by = Some(deployment.intent().id.clone());
            if let Err(error) = state::save(&self.journal().history_path(&old.intent.id), &old) {
                deployment.progress_mut().details.recovery_history_error =
                    Some(Some(format!("{error:#}")));
                self.journal().persist(deployment.record())?;
            }
        }

        Ok(())
    }
}
