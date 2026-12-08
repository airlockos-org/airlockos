use super::*;

mod completion;

pub(super) use completion::VerifiedDeployment;

/// Verification evidence for the initial image or a completed deployment.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum VerificationReply {
    /// Initial image verified before a release has been selected.
    Image(Box<super::baseline::BaselineVerification>),
    /// Selected deployment checked against its journal and running guests.
    Deployment(Box<Record>),
}

impl Coordinator {
    pub(super) fn check_recorded_release(&self, r: &Release, record: &Record) -> Result<()> {
        ensure!(
            record.release.as_path() == r.path && record.revision == r.manifest.revision,
            "release source differs from journal"
        );
        ensure!(
            &record.metadata.origin.release_fingerprint == r.fingerprint()
                && (!record.phase.verified()
                    || record.host_selected.as_ref() == Some(&r.manifest.host)),
            "selected release changed since activation"
        );
        Ok(())
    }

    pub(super) fn generation(
        &self,
        name: &GuestName,
        generation: GenerationId,
    ) -> Result<GenerationInfo> {
        let info = self.store().describe(name, generation)?;
        ensure!(
            info.status == CheckStatus::Passed,
            "{name}: invalid generation description"
        );
        Ok(info)
    }

    /// Retain the legacy validation API for admission and boot callers.
    pub(super) fn validate_generation(
        &self,
        r: &Release,
        name: &GuestName,
        generation: GenerationId,
        selected: bool,
    ) -> Result<()> {
        self.checked_generation(r, name, generation, selected)
            .map(|_| ())
    }

    fn checked_generation(
        &self,
        r: &Release,
        name: &GuestName,
        generation: GenerationId,
        selected: bool,
    ) -> Result<GenerationInfo> {
        let info = self.generation(name, generation)?;
        let b = &r.topology.domains[name].backend;
        ensure!(
            info.domain.as_str() == crate::store::runtime_namespace(name.as_str())
                && info.generation == generation,
            "{name}: generation identity differs"
        );
        ensure!(
            info.system == b.system.source,
            "{name}: generation system differs"
        );
        ensure!(
            info.root_source == b.nixos()?.root.source,
            "{name}: generation root differs"
        );
        ensure!(
            info.kernel_name == b.nixos()?.kernel.name,
            "{name}: generation kernel differs"
        );
        ensure!(
            info.closure_source == b.nixos()?.store.source,
            "{name}: generation closure differs"
        );
        ensure!(
            info.store.mountpoint == b.nixos()?.store.mountpoint
                && info.store.device == b.nixos()?.store.device
                && info.store.blob_device == b.nixos()?.store.blob_device
                && info.store.view_backend == b.nixos()?.store.view_backend,
            "{name}: storage configuration differs"
        );
        ensure!(
            info.verification.status == CheckStatus::Passed,
            "{name}: pool generation is not verified"
        );

        if let Some(artifact) = r.manifest.guest_root_artifacts.get(name) {
            ensure!(
                info.evidence.root_artifact.as_ref() == Some(artifact),
                "{name}: selected root artifact differs from release"
            );
        }

        if selected {
            ensure!(info.selected, "{name}: pool generation is not selected");
        } else {
            ensure!(
                info.retention.as_ref().is_some_and(|r| r.retain),
                "{name}: staged generation is not retained"
            );

            let artifact = r
                .manifest
                .guest_root_artifacts
                .get(name)
                .context("missing staged root artifact")?;
            ensure!(
                info.evidence.root_artifact.as_ref() == Some(artifact),
                "{name}: root artifact differs"
            );

            let (_, source) = info
                .evidence
                .approval
                .as_ref()
                .context("missing generation approval")?
                .transferred()?;
            ensure!(
                source == b.nixos()?.store.source,
                "{name}: generation approval differs"
            );

            let actual = info
                .evidence
                .provenance
                .as_ref()
                .context("missing generation provenance")?;
            let expected = r
                .manifest
                .guest_provenance
                .get(name)
                .cloned()
                .unwrap_or(Provenance {
                    revision: r.manifest.revision.clone(),
                    lock_hash: r.manifest.lock_hash.clone(),
                });
            ensure!(
                actual.source_revision == expected.revision
                    && actual.lock_hash == expected.lock_hash,
                "{name}: generation provenance differs"
            );
        }
        Ok(info)
    }

    pub(super) fn wait_guest(&self, name: &GuestName, domain: &Domain) -> Result<StorePath> {
        let expected = &domain.backend.system.source;
        domain.features.check_role(true)?;
        domain.prefs.check_readiness()?;
        let health = crate::readiness::guest_health(
            name,
            expected.as_str(),
            domain.features.role(),
            domain.prefs.provides_network(),
        )?;
        let deadline = Instant::now() + Duration::from_secs(180);
        let mut error = "guest is not running".to_owned();
        // Include the Xen ID in the existing running-state query when a second Linux
        // probe is required. Recheck that row before accepting the combined observations.
        let check_instance = domain.backend.hermit().is_none() && !health.is_empty();
        let fields = if check_instance {
            "NAME,STATE,XID"
        } else {
            "NAME,STATE"
        };
        let state = || {
            self.runner.run(
                "qvm-ls",
                &[
                    "--raw-data".into(),
                    "--fields".into(),
                    fields.into(),
                    name.as_str().into(),
                ],
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(10)),
                &[],
            )
        };
        let running = format!("{name}|Running");
        let is_running = |row: &str| {
            if check_instance {
                row.rsplit_once('|').is_some_and(|(state, xid)| {
                    state == running && xid.parse::<u32>().is_ok_and(|id| id > 0)
                })
            } else {
                row == running
            }
        };
        while Instant::now() < deadline {
            match state() {
                Ok(row) if is_running(&row) => {
                    if let Some(artifact) = domain.backend.hermit() {
                        let readiness = (|| -> Result<()> {
                            let xid: u32 = self
                                .runner
                                .text("qvm-prefs", &[name.as_str(), "xid"])?
                                .parse()?;
                            crate::hermit::ready(name.as_str(), artifact, xid)?;
                            if domain
                                .features
                                .contains_key(airlock_firewall_parameters::FEATURE)
                            {
                                ensure!(
                                    crate::hermit::parameter_observation(name.as_str(), Some(xid))?
                                        == domain.firewall_parameters()?,
                                    "firewall effective parameters differ from the selected release"
                                );
                            }
                            let after: u32 = self
                                .runner
                                .text("qvm-prefs", &[name.as_str(), "xid"])?
                                .parse()?;
                            ensure!(
                                xid == after,
                                "Hermit domain changed during readiness observation"
                            );
                            Ok(())
                        })();
                        match readiness {
                            Ok(()) => return Ok(expected.clone()),
                            Err(failure) => error = failure.to_string(),
                        }
                        thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                    let args = [
                        "-d".into(),
                        name.as_str().into(),
                        "user:readlink -f /run/current-system".into(),
                    ];
                    match self.runner.run(
                        "qrexec-client",
                        &args,
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_secs(10)),
                        &[],
                    ) {
                        Ok(s) => {
                            let actual: StorePath = s.parse()?;
                            ensure!(
                                &actual == expected,
                                "{name}: running generation differs from selected release: {actual}"
                            );
                            let healthy = (|| -> Result<()> {
                                for command in &health {
                                    self.runner.run(
                                        "qrexec-client",
                                        &["-d".into(), name.as_str().into(), command.into()],
                                        deadline
                                            .saturating_duration_since(Instant::now())
                                            .min(Duration::from_secs(15)),
                                        &[],
                                    )?;
                                }
                                ensure!(
                                    !check_instance || state()? == row,
                                    "{name} restarted or stopped during guest health checks"
                                );
                                Ok(())
                            })();
                            match healthy {
                                Ok(()) => return Ok(actual),
                                Err(failure) => error = failure.to_string(),
                            }
                        }
                        Err(e) => error = e.to_string(),
                    }
                }
                Ok(_) => {}
                Err(e) => error = e.to_string(),
            }
            thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(1)),
            );
        }

        bail!("{name}: readiness timed out: {error}")
    }

    pub(super) fn verify_topology(
        &self,
        r: &Release,
        required: &BTreeSet<GuestName>,
    ) -> Result<BTreeMap<GuestName, Observation>> {
        self.observe_topology(r, required)
            .map(|(observed, _)| observed)
    }

    /// Gather the original status projection and full numeric/storage facts from the same probes.
    fn observe_topology(
        &self,
        r: &Release,
        required: &BTreeSet<GuestName>,
    ) -> Result<(
        BTreeMap<GuestName, Observation>,
        Vec<airlock_deployment_core::completion::Observation>,
    )> {
        use airlock_deployment_core::completion::{
            NativeObservation, Observation as GuestObservation,
        };
        let mut facts = Vec::new();
        let mut observed = BTreeMap::new();
        for (name, d) in &r.topology.domains {
            let selected: StorePath = self
                .runner
                .text("qvm-features", &[name.as_str(), "airlock-system-source"])?
                .parse()?;
            ensure!(
                selected == d.backend.system.source,
                "{name}: selected system differs from release"
            );

            if let Some(artifact) = d.backend.hermit() {
                let descriptor = serde_json::to_string(artifact)?;
                let configured = self
                    .runner
                    .text("qvm-features", &[name.as_str(), "airlock-hermit-artifact"])?;
                ensure!(
                    configured == descriptor,
                    "{name}: selected Hermit artifact differs from release"
                );
                let actual = if required.contains(name) {
                    Some(self.wait_guest(name, d)?)
                } else {
                    None
                };
                facts.push(GuestObservation::Hermit {
                    name: name.to_string(),
                    system: selected.to_string(),
                    descriptor,
                    running_system: actual.as_ref().map(ToString::to_string),
                });
                observed.insert(
                    name.clone(),
                    Observation {
                        selected,
                        running: actual,
                    },
                );
                continue;
            }
            let text = self
                .runner
                .text("qvm-features", &[name.as_str(), "airlock-store-generation"])?;
            let generation: GenerationId = text
                .parse()
                .context("invalid selected storage generation")?;
            if let Some(expected) = r.manifest.staged_generations.get(name) {
                ensure!(
                    generation == *expected,
                    "{name}: selected pool generation differs from staged generation"
                );
            }
            let info = self.checked_generation(r, name, generation, true)?;

            let actual = if required.contains(name) {
                Some(self.wait_guest(name, d)?)
            } else {
                None
            };
            facts.push(GuestObservation::Native(Box::new(NativeObservation {
                selection: crate::store::handoff::described(&info)?,
                feature_system: selected.to_string(),
                feature_generation: generation.get(),
                pool_selected: info.selected,
                running_system: actual.as_ref().map(ToString::to_string),
            })));
            observed.insert(
                name.clone(),
                Observation {
                    selected,
                    running: actual,
                },
            );
        }

        Ok((observed, facts))
    }

    pub(super) fn expected_running(
        &self,
        r: &Release,
        record: &Record,
    ) -> Result<BTreeSet<GuestName>> {
        let mut required: BTreeSet<_> = if record.boot_id == state::boot_id()? {
            record.plan.start.iter().cloned().collect()
        } else {
            planning::plan(&r.topology, &r.topology, &BTreeSet::new(), &[], false)?
                .start
                .into_iter()
                .collect()
        };
        required.extend(
            self.running()?
                .into_iter()
                .filter(|n| r.topology.domains.contains_key(n)),
        );

        Ok(required)
    }

    /// Verify image generations or the selected deployment under exclusion.
    /// Image verification reports observations without creating a deployment transaction.
    pub fn verify(&self) -> Result<impl serde::Serialize> {
        let mut guard = MachineLock::acquire(
            &self.state,
            "Deployment verification",
            "Verify selected and running generations",
            MachineOperation::Verify,
        )?;
        if self.selection()?.is_none() {
            return Ok(VerificationReply::Image(Box::new(
                self.verify_image_baseline()?,
            )));
        }
        Ok(VerificationReply::Deployment(Box::new(
            self.verify_locked(&mut guard)?,
        )))
    }

    pub(super) fn verify_locked(&self, guard: &mut MachineLock) -> Result<Record> {
        let selected = self.selection()?.context("no selected deployment")?;
        let mut record: Record = state::read(&self.state.join("latest.json"))?;
        ensure!(
            record.id == selected.transaction
                && record.phase.verified()
                && record.release == selected.release
                && record.previous == selected.previous,
            "unfinished or inconsistent selected deployment; inspect recovery state"
        );
        Self::same_intent(&self.record(&selected.transaction)?, &record)?;
        let current = self.current()?.context("missing deployment journal")?;

        let r = Release::load(selected.release.as_path())?;
        r.trust()?;
        self.ensure_available(&r)?;
        ensure!(
            selected.profile == r.manifest.profile
                && selected.profile == state::profile()?
                && record.revision == r.manifest.revision,
            "selected source/profile differs from journal"
        );
        self.check_recorded_release(&r, &record)?;

        guard.update(Phase::Verifying, Some(&record.id))?;
        let required = self.expected_running(&r, &record)?;
        let verified = self.verify_deployment(&r, &mut record, &required)?;
        self.enforce_trash(&r.topology)?;
        r.recheck()?;

        if airlock_deployment_core::recovery::verifies_current(
            current.id.as_str(),
            record.id.as_str(),
        ) {
            self.complete_deployment(&r, &mut record, guard, verified)?;
        } else {
            ensure!(
                verified.observe(self, &r, &mut record)? == Phase::Complete,
                "booted deployment does not match running dom0"
            );
            record.phase = Phase::Complete;
        }

        Ok(record)
    }
}
