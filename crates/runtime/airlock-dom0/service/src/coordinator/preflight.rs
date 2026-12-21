//! Resolve the requested endpoints under the machine lock. Both normal activation and
//! recovery must authorize a freshly observed plan before publishing an attempt.

use super::*;
use crate::store::HostReceiptExt;
use airlock_deployment_core::{
    recovery::{Action, Mode, RecoveryDecision},
    storage::staging::persistence::PinnedGenerations,
};

/// Complete inputs to the durable handoff. No executor is available during planning.
pub(super) struct Prepared {
    // Target and prior topology authenticated before planning.
    pub(super) release: Release,
    // Retained source of rollback and retirement identities.
    pub(super) baseline: Release,
    // Private disks whose identity and copy history were checked.
    pub(super) copies: Vec<migration::PrivateCopy>,
    // Superseded attempt to link after successful recovery.
    pub(super) previous: Option<Record>,
    // Immutable journal intent and initial progress.
    pub(super) deployment: Deployment,
    // Approval bound to the same plan and attempt.
    pub(super) authorization: approval::AuthorizedDeployment,
    // Generations fixed before approval consumption.
    pub(super) pinned: PinnedGenerations,
}

impl Coordinator {
    pub(super) fn supported_apply(&self, r: &Release) -> Result<()> {
        if r.manifest.guest_transport == Some(GuestTransport::DirectPoolV1) {
            ensure!(
                r.manifest
                    .staged_generations
                    .keys()
                    .collect::<BTreeSet<_>>()
                    == r.topology
                        .domains
                        .iter()
                        .filter(|(_, domain)| domain.backend.hermit().is_none())
                        .map(|(name, _)| name)
                        .collect(),
                "direct release is missing admitted generations"
            );
        }

        let transport = r
            .manifest
            .source_release
            .as_ref()
            .unwrap_or(&r.manifest.host);
        ensure!(
            Path::new(transport.as_str()).is_dir() && Path::new(r.manifest.host.as_str()).is_dir(),
            "candidate host and transport must already exist; dom0 does not build them"
        );

        self.ensure_no_pruning()?;
        for (name, generation) in &r.manifest.staged_generations {
            self.validate_generation(r, name, *generation, false)?;
        }

        if let Some(expected) = &r.manifest.host_pool {
            let actual = self.store().validate_host(&r.manifest.host)?;
            ensure!(
                expected.binding()? == actual.binding()?,
                "prepared host view differs from release"
            );
        }
        Ok(())
    }

    /// Activate an admitted, source-approved release under the whole-machine lock.
    ///
    /// Record durable phases before disruption; return a journal outcome without rebooting the host.
    pub fn apply(
        &self,
        path: &Path,
        expected: Option<&str>,
        administrative: bool,
    ) -> Result<Record> {
        let mut lock = MachineLock::acquire(
            &self.state,
            "Deployment",
            "Activate approved machine configuration",
            MachineOperation::Apply,
        )?;
        if let Some(expected) = expected {
            ensure!(
                self.preparation_state()?.as_str() == expected,
                "prepared candidate is stale; run machine-plan again"
            );
        }
        if administrative {
            ensure!(
                rustix::process::geteuid().is_root()
                    && Path::new("/etc/airlock/dev-mode").is_file(),
                "administrative repair requires dom0 root in development mode"
            );
        }
        let path = if administrative && path.starts_with("/nix/store") {
            self.local_candidate(path)?
        } else {
            path.to_owned()
        };
        lock.update(Phase::Preflight, None)?;
        let r = self.target(&path, false)?;
        let latest = self.journal().current()?;
        if let Some(record) = &latest
            && record.progress.phase.verified()
            && record.intent.release.as_path() == r.path
        {
            ensure!(
                self.journal()
                    .selection()?
                    .as_ref()
                    .is_some_and(|s| record.intent.id == s.transaction),
                "older deployment is unfinished; resume or roll back the interrupted update"
            );
            return self.verify_locked(&mut lock);
        }
        if let Some(record) = &latest {
            ensure!(
                record.progress.phase == Phase::Complete,
                "older deployment is unfinished or requires reboot; resolve it before a new apply"
            );
        }

        let baseline = self.baseline()?;
        baseline.trust()?;
        ensure!(
            state::host()? == baseline.manifest.host,
            "baseline host is not running; verify the older deployment first"
        );
        if let Some(selected) = self.journal().selection()? {
            ensure!(
                latest
                    .as_ref()
                    .is_some_and(|r| r.intent.id == selected.transaction
                        && r.intent.release == selected.release),
                "selected and latest transaction differ"
            );
            self.check_recorded_release(
                &baseline,
                latest.as_ref().context("missing baseline journal")?,
            )?;
        }
        self.verify_topology(&baseline, &self.deployment_running()?)?;
        let prepared = self.prepare_attempt(r, baseline, administrative, None)?;
        self.run_attempt(prepared, &mut lock)
    }

    /// Lock before selecting the recorded native transaction, then resume it or restore its baseline.
    pub fn recover(&self, mode: Mode) -> Result<Record> {
        let mut lock = MachineLock::acquire(
            &self.state,
            "Deployment recovery",
            "Recover the recorded machine transaction",
            MachineOperation::Recover,
        )?;

        let latest = self
            .journal()
            .current()?
            .context("no transaction to recover")?;
        let decision = self.recovery_decision(&latest, mode)?;
        if matches!(decision.action(), Action::Verify) {
            return self.verify_locked(&mut lock);
        }
        ensure!(
            latest.progress.phase != Phase::Complete,
            "no unfinished deployment to recover"
        );

        let administrative = latest.intent.administrative.unwrap_or(false);
        if administrative {
            ensure!(
                Path::new("/etc/airlock/dev-mode").is_file(),
                "administrative recovery requires development mode"
            );
        }
        lock.update(Phase::Preflight, None)?;
        let (target, baseline) = decision.releases();
        let r = self.target(Path::new(target.path()), true)?;
        ensure!(
            target.matches(&recovery::release(&r)?),
            "recovery target differs from recorded release"
        );
        let loaded = Release::load(Path::new(baseline.path()))?;
        loaded.trust()?;
        ensure!(
            baseline.matches(&recovery::release(&loaded)?),
            "recovery baseline changed"
        );
        self.check_recorded_release(
            match mode {
                Mode::Resume => &r,
                Mode::Rollback => &loaded,
            },
            &latest,
        )?;
        let prepared =
            self.prepare_attempt(r, loaded, administrative, Some((latest, decision, mode)))?;
        self.run_attempt(prepared, &mut lock)
    }

    fn target(&self, path: &Path, recovering: bool) -> Result<Release> {
        let r = Release::load(path)?;
        r.trust()?;
        self.ensure_available(&r)?;
        ensure!(
            r.path.starts_with(self.state.join("candidates"))
                || (recovering && r.path == self.state.join("baseline")),
            "native activation requires a root-owned local candidate"
        );

        Ok(r)
    }

    fn prepare_attempt(
        &self,
        r: Release,
        baseline: Release,
        administrative: bool,
        recovery: Option<(Record, RecoveryDecision, Mode)>,
    ) -> Result<Prepared> {
        let previous_attempt = recovery.as_ref().map(|(record, _, _)| record);
        let rollback = matches!(recovery, Some((_, _, Mode::Rollback)));
        ensure!(
            r.manifest.profile == state::profile()?
                && baseline.manifest.profile == r.manifest.profile,
            "deployment profile differs from booted profile"
        );
        let mut running = self.deployment_running()?;
        if let Some(previous) = previous_attempt {
            running.extend(previous.intent.plan.start.iter().cloned());
        }
        let mut plan = self.base_plan(&baseline, &r, &running, rollback)?;
        let actual = self.deployment_running()?;
        plan.stop.retain(|n| actual.contains(n));
        self.supported_apply(&r)?;
        let copies = self.plan_copies(&mut plan, &baseline, &r, previous_attempt)?;
        self.check_restores(&r, &plan)?;
        if let Some(handoff) = &plan.pci_handoff {
            self.check_pci_handoff(handoff, recovery.is_some())?;
        }
        let fingerprint = r.fingerprint();

        if let Some(repair) = &r.manifest.host_repair {
            ensure!(
                administrative
                    && repair.baseline_host == state::host()?
                    && repair.topology_hash.as_str() == baseline.topology_digest()?
                    && baseline.same_topology(&r),
                "host repair requires administrative access and an unchanged live baseline"
            );
            plan.start.retain(|n| actual.contains(n));
        }

        let authorization =
            self.authorize(&r, &baseline, &plan, previous_attempt, administrative)?;
        let previous_gui = if !rollback {
            previous_attempt.and_then(|r| r.intent.gui_preserved.as_ref())
        } else {
            None
        };

        let snapshots = self.gui_snapshot(&plan, previous_gui)?;
        let id = TransactionId::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_nanos()
                .to_string(),
        )?;
        let (authorization, previous) = match recovery {
            Some((record, decision, _)) => (authorization.recover(&id, decision)?, Some(record)),
            None => (authorization.operation(&id)?, None),
        };
        let operation = authorization.record()?;

        let mut intent = DeploymentIntent {
            id,
            boot_id: state::boot_id()?,
            release: ReleasePath::from_path(&r.path)?,
            previous: ReleasePath::from_path(&baseline.path)?,
            revision: r.manifest.revision.clone(),
            plan,
            native_coordinator: NativeVersion::V3,
            release_fingerprint: fingerprint.clone(),
            previous_fingerprint: baseline.fingerprint().clone(),
            administrative: administrative.then_some(true),
            operation,
            gui_preserved: Some(snapshots),
            recovery_of: previous.as_ref().map(|r| r.intent.id.clone()),
            guest_generations: Vec::new(),
        };
        let pinned = self.pin_images(
            &r,
            &mut intent,
            previous.as_ref().map(|r| &r.intent),
            authorization.storage_plan(),
        )?;
        let deployment = Deployment::new(Record {
            intent,
            progress: DeploymentProgress::preflight(),
        })?;
        Ok(Prepared {
            release: r,
            baseline,
            copies,
            previous,
            deployment,
            authorization,
            pinned,
        })
    }
}
