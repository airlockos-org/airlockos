//! Both deployment publishers consume the same checked guest observations.

use super::*;
use airlock_deployment_core::completion::{self, VerifiedGuests};

/// Completion for one journal, fingerprinted target and host boot; callers cannot fabricate it.
pub(in crate::coordinator) struct VerifiedDeployment {
    // Proof result for all guest coordinates and original pins.
    evidence: VerifiedGuests,
    // Attempt whose machine observations were collected.
    attempt: TransactionId,
    // Release path and immutable fingerprint checked with those observations.
    target: String,
    // Host boot in which all probes ran.
    boot: BootId,
    // Original status projection, retained rather than independently resupplied by the publisher.
    observed: BTreeMap<GuestName, Observation>,
}

impl VerifiedDeployment {
    /// Bind the observations returned by verification to the booted release and dom0.
    pub(super) fn observe(
        &self,
        coordinator: &Coordinator,
        release: &Release,
        deployment: &mut Deployment,
    ) -> Result<Phase> {
        let host = state::host()?;
        let phase = self.phase(coordinator, release, deployment, &host)?;
        let progress = deployment.progress_mut();
        progress.observed = self.observed.clone();
        progress.host_running = Some(host);
        progress.host_selected = Some(release.manifest.host.clone());
        progress.verified_at = Some(state::now());
        Ok(phase)
    }

    /// Borrow the completed guest checks for binding this deployment's boot entry.
    pub(in crate::coordinator) fn guests(&self) -> &VerifiedGuests {
        &self.evidence
    }

    /// Recheck original bindings and let verified Rust choose complete versus awaiting host reboot.
    pub(in crate::coordinator) fn phase(
        &self,
        coordinator: &Coordinator,
        release: &Release,
        deployment: &Deployment,
        host: &StorePath,
    ) -> Result<Phase> {
        coordinator.check_recorded_release(release, deployment.record())?;
        let target =
            super::super::staging::target(&deployment.intent().release, release.fingerprint())?;
        let boot = state::boot_id()?;
        ensure!(
            deployment.intent().id == self.attempt && target == self.target && boot == self.boot,
            "deployment completion context changed"
        );
        let status = self
            .evidence
            .status(deployment.context(), &target, boot.as_str(), host.as_str())
            .context("deployment completion identity or host boot changed")?;
        Ok(match status {
            completion::Status::Complete => Phase::Complete,
            completion::Status::RebootRequired => Phase::RebootRequired,
        })
    }
}

impl Coordinator {
    /// Collect existing runtime probes and require exact, complete v3 journal correspondence.
    pub(in crate::coordinator) fn verify_deployment(
        &self,
        release: &Release,
        deployment: &mut Deployment,
        required: &BTreeSet<GuestName>,
    ) -> Result<VerifiedDeployment> {
        self.check_recorded_release(release, deployment.record())?;
        let boot = state::boot_id()?;
        let target =
            super::super::staging::target(&deployment.intent().release, release.fingerprint())?;
        let input = completion::Inputs {
            context: super::super::approval::effect_context(deployment.intent())?,
            target: target.clone(),
            boot: boot.as_str().to_owned(),
            host: release.manifest.host.to_string(),
            definitions: crate::setup_config::backend::definitions(
                release.setup_topology(),
                "",
                &release.manifest.staged_generations,
            )?,
            stage: deployment
                .intent()
                .plan
                .stage
                .iter()
                .map(ToString::to_string)
                .collect(),
            running: required.iter().map(ToString::to_string).collect(),
            snapshot: super::super::staging::current_snapshot(deployment.intent())?,
        };

        let (observed, facts) = self.observe_topology(release, required)?;
        let evidence = VerifiedGuests::check(input, &facts).context(
            "deployment guest observations differ from journal selections or required coverage",
        )?;

        // Preserve progress diagnostics, but publish success only through the opaque result below.
        deployment.progress_mut().observed = observed.clone();

        Ok(VerifiedDeployment {
            evidence,
            attempt: deployment.intent().id.clone(),
            target,
            boot,
            observed,
        })
    }

    /// Publish success and enable maintenance only after consuming checked completion evidence.
    pub(in crate::coordinator) fn complete_deployment(
        &self,
        release: &Release,
        deployment: &mut Deployment,
        lock: &mut MachineLock,
        verified: VerifiedDeployment,
    ) -> Result<()> {
        release.recheck()?;
        let phase = verified.observe(self, release, deployment)?;
        self.publish_phase(deployment, phase, lock)?;
        self.record_verified(release, deployment, &verified)
    }
}
