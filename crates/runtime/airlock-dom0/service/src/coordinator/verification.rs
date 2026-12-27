use super::*;
use crate::readiness::poll::{self, Deadline};
use std::task::Poll;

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

/// Bind the dependency graph to the same selected domains used for live probes.
/// The graph is reusable. A successful probe belongs only to the current dispatch.
pub(super) struct Providers<'a> {
    /// Immutable selection containing each local provider's expected generation.
    topology: &'a Topology,
    /// Resolved dependencies, excluding display edges only in split foreground boot.
    dependencies: BTreeMap<GuestName, BTreeSet<GuestName>>,
}

impl<'a> Providers<'a> {
    /// Resolve the graph once per operation, independently of scheduling preferences.
    pub(super) fn new(topology: &'a Topology, omit_display: bool) -> Result<Self> {
        Ok(Self {
            topology,
            dependencies: planning::dependencies(topology, omit_display)?,
        })
    }

    /// Probe local providers again even when an earlier batch or phase succeeded.
    pub(super) fn require(&self, coordinator: &Coordinator, guest: &GuestName) -> Result<()> {
        self.check(guest, |name, domain| {
            coordinator.wait_guest(name, domain).map(drop)
        })
    }

    /// External references have no generation contract in this machine.
    pub(super) fn check(
        &self,
        guest: &GuestName,
        mut probe: impl FnMut(&GuestName, &Domain) -> Result<()>,
    ) -> Result<()> {
        let parents = self
            .dependencies
            .get(guest)
            .with_context(|| format!("undeclared startup target {guest}"))?;
        for name in parents {
            if let Some(domain) = self.topology.domains.get(name) {
                probe(name, domain)
                    .with_context(|| format!("{guest}: provider {name} is not ready"))?;
            }
        }
        Ok(())
    }
}

impl Coordinator {
    /// Bind a fresh boot record to the selected release, independent of any newer pending intent.
    pub(super) fn selected_release(
        &self,
        selected: &Selection,
        record: &Record,
    ) -> Result<Release> {
        ensure!(
            record.intent.id == selected.transaction
                && record.progress.phase.verified()
                && record.intent.release == selected.release,
            "interrupted or inconsistent deployment selection"
        );
        state::same_intent(&self.journal().record(&selected.transaction)?, record)?;
        ensure!(
            selected.profile == state::profile()?,
            "selected deployment belongs to another boot profile"
        );
        let release = Release::load(selected.release.as_path())?;
        release.trust()?;
        self.check_recorded_release(&release, record)?;
        ensure!(
            release.manifest.profile == selected.profile,
            "selected profile differs"
        );
        Ok(release)
    }

    pub(super) fn check_recorded_release(&self, r: &Release, record: &Record) -> Result<()> {
        ensure!(
            record.intent.release.as_path() == r.path
                && record.intent.revision == r.manifest.revision,
            "release source differs from journal"
        );
        ensure!(
            &record.intent.release_fingerprint == r.fingerprint()
                && (!record.progress.phase.verified()
                    || record.progress.host_selected.as_ref() == Some(&r.manifest.host)),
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

    pub(super) fn checked_generation(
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

            if info
                .evidence
                .approval
                .as_ref()
                .is_some_and(|a| a.transport.is_none())
            {
                self.check_image_generation(r, name, &info)?;
                return Ok(info);
            }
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
        let mut error = "guest is not running".to_owned();
        // Even a generation-only check must still describe the live provider at dispatch.
        // Hermit uses its own XID checks below.
        let check_instance = domain.backend.hermit().is_none();
        let state = |deadline: &Deadline| {
            self.runner.guest_state(
                name,
                check_instance,
                deadline.command_timeout(Duration::from_secs(10))?,
            )
        };
        let running = format!("{name}|Running");
        let is_running = |row: &str| {
            if check_instance {
                crate::readiness::running_xid(name.as_str(), row).is_some()
            } else {
                row == running
            }
        };
        poll::wait(
            Duration::from_secs(airlock_machine_core::boot::GUEST_READY_SECONDS),
            |deadline| {
                let row = match state(deadline) {
                    Ok(row) if is_running(&row) => row,
                    Ok(_) => return Ok(Poll::Pending),
                    Err(failure) => {
                        error = failure.to_string();
                        return Ok(Poll::Pending);
                    }
                };

                if let Some(artifact) = domain.backend.hermit() {
                    let readiness = (|| -> Result<()> {
                        let xid = || -> Result<u32> {
                            Ok(self
                                .runner
                                .xen_id(name, deadline.command_timeout(Duration::from_secs(60))?)?
                                .parse()?)
                        };
                        let before = xid()?;
                        crate::hermit::ready(name.as_str(), artifact, before)?;
                        if domain
                            .features
                            .contains_key(airlock_firewall_parameters::FEATURE)
                        {
                            ensure!(
                                crate::hermit::parameter_observation(name.as_str(), Some(before))?
                                    == domain.firewall_parameters()?,
                                "firewall effective parameters differ from the selected release"
                            );
                        }
                        ensure!(
                            before == xid()?,
                            "Hermit domain changed during readiness observation"
                        );
                        Ok(())
                    })();
                    return match readiness {
                        Ok(()) => Ok(Poll::Ready(expected.clone())),
                        Err(failure) => {
                            error = failure.to_string();
                            Ok(Poll::Pending)
                        }
                    };
                }

                let actual: StorePath = match self.runner.guest_probe(
                    name,
                    crate::process::GuestProbe::Generation,
                    deadline.command_timeout(Duration::from_secs(10))?,
                ) {
                    Ok(s) => s.parse()?,
                    Err(failure) => {
                        error = failure.to_string();
                        return Ok(Poll::Pending);
                    }
                };
                ensure!(
                    &actual == expected,
                    "{name}: running generation differs from selected release: {actual}"
                );
                let healthy = (|| -> Result<()> {
                    for command in &health {
                        self.runner.guest_probe(
                            name,
                            *command,
                            deadline.command_timeout(Duration::from_secs(15))?,
                        )?;
                    }
                    ensure!(
                        !check_instance || state(deadline)? == row,
                        "{name} restarted or stopped during guest health checks"
                    );
                    Ok(())
                })();
                match healthy {
                    Ok(()) => Ok(Poll::Ready(actual)),
                    Err(failure) => {
                        error = failure.to_string();
                        Ok(Poll::Pending)
                    }
                }
            },
        )?
        .with_context(|| format!("{name}: readiness timed out: {error}"))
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
                .feature(name.as_str(), "airlock-system-source")?
                .parse()?;
            ensure!(
                selected == d.backend.system.source,
                "{name}: selected system differs from release"
            );

            if let Some(artifact) = d.backend.hermit() {
                let descriptor = serde_json::to_string(artifact)?;
                let configured = self
                    .runner
                    .feature(name.as_str(), "airlock-hermit-artifact")?;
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
                .feature(name.as_str(), "airlock-store-generation")?;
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
                let running = self.wait_guest(name, d)?;
                if crate::store::applications::personal(info.domain.as_str()) {
                    let profile = info
                        .store
                        .application_profile
                        .as_ref()
                        .filter(|path| path.is_applications())
                        .context("missing or invalid committed application profile")?;
                    let active = self.runner.guest_probe(
                        name,
                        crate::process::GuestProbe::Applications,
                        Duration::from_secs(30),
                    )?;
                    ensure!(
                        active == profile.as_str(),
                        "{name}: active application profile differs from selection"
                    );
                }
                Some(running)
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
        let mut required: BTreeSet<_> = if record.intent.boot_id == state::boot_id()? {
            record.intent.plan.start.iter().cloned().collect()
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
        if self.journal().selection()?.is_none() {
            return Ok(VerificationReply::Image(Box::new(
                self.verify_image_baseline()?,
            )));
        }
        Ok(VerificationReply::Deployment(Box::new(
            self.verify_locked(&mut guard)?,
        )))
    }

    pub(super) fn verify_locked(&self, guard: &mut MachineLock) -> Result<Record> {
        let selected = self
            .journal()
            .selection()?
            .context("no selected deployment")?;
        let record: Record = state::read(&self.journal().latest_path())?;
        ensure!(
            record.intent.previous == selected.previous,
            "unfinished or inconsistent selected deployment; inspect recovery state"
        );
        let r = self.selected_release(&selected, &record)?;
        self.ensure_available(&r)?;
        let current = self
            .journal()
            .current()?
            .context("missing deployment journal")?;

        guard.update(Phase::Verifying, Some(&record.intent.id))?;
        let required = self.expected_running(&r, &record)?;
        let mut deployment = Deployment::new(record)?;
        let verified = self.verify_deployment(&r, &mut deployment, &required)?;
        self.enforce_trash(&r.topology)?;
        r.recheck()?;

        if airlock_deployment_core::recovery::verifies_current(
            current.intent.id.as_str(),
            deployment.intent().id.as_str(),
        ) {
            self.complete_deployment(&r, &mut deployment, guard, &verified)?;
        } else {
            ensure!(
                verified.observe(self, &r, &mut deployment)? == Phase::Complete,
                "booted deployment does not match running dom0"
            );
            deployment.progress_mut().phase = Phase::Complete;
        }

        Ok(deployment.into_record())
    }
}
