//! A no-op can reverify an existing transaction. Its historical plan and
//! approval describe the original activation. Require the new unit's receipt.

use super::*;
use airlock_machine_core::model::Record;

/// Identity returned by the approved controller job.
pub(super) struct Worker {
    /// Validated systemd service name without suffix.
    unit: String,
    /// Exact candidate selected by this request.
    release: PathBuf,
}

impl Worker {
    pub(super) fn for_plan(plan: &Plan, unit: &str, release: Option<&Path>) -> Option<Self> {
        let mut effects = plan.clone();
        // Reconciliation and desired autostarts remain on an unchanged plan.
        // The caller already checked both lists against the permitted effects.
        effects.configure.clear();
        effects.start.clear();
        if effects.host_reboot_required != Some(false) || !effects.affected_vms().is_empty() {
            return None;
        }
        Some(Self {
            unit: unit.to_owned(),
            release: release?.to_owned(),
        })
    }

    pub(super) fn observe(
        &self,
        instance: &Instance,
        record: &InstanceRecord,
        status: &Activation,
        revision: &GitRevision,
        evidence: &Path,
    ) -> Result<Option<Phase>> {
        if !matches!(
            status.phase,
            MachineStatusPhase::Deployment(Phase::Complete)
        ) || status.release.as_ref() != Some(&self.release)
        {
            return Ok(None);
        }
        let filter = format!("_SYSTEMD_UNIT={}.service", self.unit);
        let bytes = observe(
            instance,
            record,
            &[
                "sudo",
                "-n",
                "journalctl",
                "--quiet",
                "--no-pager",
                "-o",
                "cat",
                &filter,
            ],
        )?
        .checked("detached verification evidence")?;
        if bytes.trim_ascii().is_empty() {
            return Ok(None);
        }
        support::atomic(&evidence.join("worker.json"), &bytes)?;
        let receipt: Record = serde_json::from_slice(&bytes)?;
        // Verification may have completed between sampling status and reading
        // the journal. Wait for a matching status on the next bounded poll.
        if status.verified_at < receipt.progress.verified_at {
            return Ok(None);
        }
        self.confirm(status, revision, &receipt)?;
        Ok(Some(Phase::Complete))
    }

    fn confirm(&self, status: &Activation, revision: &GitRevision, receipt: &Record) -> Result<()> {
        let intent = &receipt.intent;
        let progress = &receipt.progress;
        ensure!(
            matches!(
                status.phase,
                MachineStatusPhase::Deployment(Phase::Complete)
            ) && status.release.as_ref() == Some(&self.release)
                && intent.release.as_path() == self.release
                && &intent.revision == revision
                && status.revision.as_ref() == Some(revision)
                && status.id.as_ref() == Some(&intent.id)
                && status.operation.as_ref() == Some(&intent.operation)
                && progress.phase == Phase::Complete
                && progress.verified_at.is_some()
                && status.verified_at == progress.verified_at
                && status.host_matches_selection == Some(true)
                && progress.host_running.is_some()
                && progress.host_running == progress.host_selected
                && status.host_running == progress.host_running,
            "detached verification and current dom0 status disagree"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_reconciliation_can_reuse_a_transaction() -> Result<()> {
        let mut plan = Plan::default();
        plan.start.push("usr-home".parse()?);
        plan.configure.clone_from(&plan.start);
        let release = Some(Path::new("/candidate"));
        assert!(Worker::for_plan(&plan, "unit", release).is_some());
        assert!(Worker::for_plan(&plan, "unit", None).is_none());
        plan.stop.clone_from(&plan.start);
        assert!(Worker::for_plan(&plan, "unit", release).is_none());
        plan.stop.clear();
        plan.host_reboot_required = Some(true);
        assert!(Worker::for_plan(&plan, "unit", release).is_none());
        Ok(())
    }

    #[test]
    fn worker_receipt_must_match_current_verification() -> Result<()> {
        let revision = "a".repeat(40).parse::<GitRevision>()?;
        let host = format!("/nix/store/{}-host", "0".repeat(32));
        let wire = json!({
            "id": "42", "boot_id": "38a4eb12-7197-4a9e-b357-6a17e1d1ee08",
            "release": "/candidate", "previous": "/baseline", "revision": revision,
            "release_fingerprint": "a".repeat(64), "previous_fingerprint": "b".repeat(64),
            "plan": Plan::default(), "native_coordinator": "airlock-dom0-service-v3",
            "guest_generations": [], "operation": {"id": "42", "authority": {
                "kind": "reviewed", "request_id": "3".repeat(64),
                "decision": "4".repeat(64), "release": "/candidate", "fingerprint": "a".repeat(64)
            }},
            "phase": "complete", "verified_at": 111.5, "host_running": host,
            "host_selected": host, "host_matches_selection": true
        });
        let mut status: Activation = serde_json::from_value(wire.clone())?;
        let receipt: Record = serde_json::from_value(wire)?;
        let worker = Worker {
            unit: "unit".into(),
            release: "/candidate".into(),
        };
        worker.confirm(&status, &revision, &receipt)?;
        status.verified_at = Some(111.4);
        assert!(worker.confirm(&status, &revision, &receipt).is_err());
        status.verified_at = Some(111.5);
        status.id = Some("41".to_owned().try_into()?);
        assert!(worker.confirm(&status, &revision, &receipt).is_err());
        Ok(())
    }
}
