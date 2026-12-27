//! Coordinate a whole-machine release through existing Qubes and NixOS helpers.
//! Selections and journal entries preserve recovery context across interruption.

use crate::{
    lock::{self, MachineLock},
    model::*,
    planning,
    process::Runner,
    process::storage::Store,
    state::{self, Release},
};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Dom0 state directory and helper runner for machine planning, activation and verification.
pub struct Coordinator {
    /// Trusted dom0 directory holding selections, journal entries and lock metadata.
    pub state: PathBuf,
    /// Bounded helper runner owning subprocess and descendant cleanup.
    runner: Runner,
}

mod firewall_parameters;

mod topology_edit;

mod preflight;

mod activation;

mod applications;

mod lifecycle;

mod deployment;
use deployment::Deployment;
pub(crate) use deployment::JournaledBoot;

mod staging;

mod host;

mod admission;

mod build_cache;

pub(crate) mod approval;

pub(crate) mod boot;

mod candidates;
pub(crate) use candidates::PreparedCheck;

pub(crate) mod reviews;

mod retirement;

mod gui;

mod maintenance;
pub(crate) use maintenance::{Profiles, UnsharedHost};

mod migration;

mod verification;

mod recovery;

mod baseline;

impl Coordinator {
    /// Keep observation failures separate from storage and source-approval decisions.
    fn progress(&self, name: &str) -> Option<airlock_nix_core::runtime::progress::Recording> {
        match airlock_nix_core::runtime::progress::record_to(
            &self.state.join("progress").join(name),
        ) {
            Ok(recording) => Some(recording),
            Err(error) => {
                eprintln!("preparation progress unavailable: {error}");
                None
            }
        }
    }

    fn store(&self) -> Store<'_> {
        Store::new(&self.runner)
    }

    /// Select the state directory without creating state or starting helper processes.
    pub fn new(state: PathBuf) -> Self {
        Self {
            state,
            runner: Runner::default(),
        }
    }

    fn journal(&self) -> state::Journal<'_> {
        state::Journal::new(&self.state)
    }

    /// Report the selected release, current transaction and machine-lock diagnostics.
    pub fn status(&self) -> Result<MachineStatus> {
        let journal = self.journal();
        let latest = journal.current()?;
        let current = state::host()?;
        let selection = journal.selection()?;
        let matches_selection = selection
            .as_ref()
            .map(|s| -> Result<_> {
                let record = journal.record(&s.transaction)?;
                Ok(record.progress.host_selected.as_ref() == Some(&current))
            })
            .transpose()?;
        let mut observation = MachineStatusObservations {
            selection: Some(selection),
            lock: Some(lock::status(&self.state.join("lock"))?.map(Into::into)),
            host_running_now: Some(current),
            progress: None,
            progress_error: None,
            lock_hash: None,
            host_matches_baseline: None,
            baseline: None,
            firewall_parameters: None,
            firewall_parameters_error: None,
        };
        let (phase, revision) = if let Some(record) = &latest {
            match airlock_nix_core::runtime::progress::status(
                &self.state.join("progress").join(record.intent.id.as_str()),
            ) {
                Ok(progress) => observation.progress = progress,
                Err(error) => observation.progress_error = Some(error.to_string()),
            }
            (
                MachineStatusPhase::Deployment(record.progress.phase),
                record.intent.revision.clone(),
            )
        } else {
            let summary = self.image_baseline()?.summary();
            let revision = summary.revision.clone();
            observation.lock_hash = Some(summary.lock_hash.clone());
            observation.host_matches_baseline = Some(summary.host_matches_baseline);
            observation.baseline = Some(summary);
            (MachineStatusPhase::Other("image-baseline".into()), revision)
        };

        match self.firewall_parameters_status() {
            Ok(parameters) => {
                observation.firewall_parameters = Some(parameters.firewall_parameters)
            }
            Err(error) => observation.firewall_parameters_error = Some(error.to_string()),
        }
        Ok(MachineStatus {
            phase,
            revision: Some(revision),
            host_matches_selection: matches_selection,
            observations: observation,
            journal: latest.map(Into::into).unwrap_or_default(),
        })
    }

    fn baseline(&self) -> Result<Release> {
        if self.journal().selection()?.is_none()
            && !self.state.join("baseline/release.json").try_exists()?
        {
            self.initialize_baseline()?;
        }
        let path = self
            .journal()
            .selection()?
            .map(|s| s.release)
            .map(Ok)
            .unwrap_or_else(|| ReleasePath::from_path(&self.state.join("baseline")))?;
        Release::load(path.as_path())
    }

    fn initialize_baseline(&self) -> Result<()> {
        let source = baseline::installed_source()?;
        let revision = source.revision;
        let lock_hash = source.lock_hash;
        let raw: Value = state::read(Path::new("/var/lib/airlock/system/current-topology.json"))?;
        let topology: Topology = serde_json::from_value(raw.clone())?;
        topology.validate()?;
        let host = state::host()?;
        let host_pool = self.image_host(&host)?;
        let setup = fs::canonicalize("/run/current-system/sw/bin/airlock-setup-config")?;
        let coordinator = fs::canonicalize("/run/current-system/sw/bin/airlock-dom0-service")?;
        let store_file = |path: PathBuf| -> Result<StoreFile> {
            Ok(StoreFile::try_from(
                path.into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("invalid UTF-8 in baseline executable path"))?,
            )?)
        };
        let mut manifest = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            profile: state::profile()?,
            host,
            setup: store_file(setup)?,
            revision,
            lock_hash,
            coordinator: Some(store_file(coordinator)?),
            staged_generations: BTreeMap::new(),
            retire_domains: Vec::new(),
            trash_retention_days: Some(30),
            private_volume_copies: BTreeMap::new(),
            guest_root_artifacts: BTreeMap::new(),
            guest_provenance: BTreeMap::new(),
            guest_transport: None,
            source_release: None,
            base_release: None,
            guest_admission: None,
            host_pool: Some(host_pool),
            host_repair: None,
            timestamp: None,
            extra: BTreeMap::new(),
        };
        self.capture_image_generations(&topology, &mut manifest)?;
        let parent = self.state.join("baseline");
        state::directory(&parent)?;
        self.pin("baseline-host", Path::new(manifest.host.as_str()))?;
        state::save(&parent.join("topology.json"), &raw)?;
        state::save(&parent.join("staged.json"), &manifest.staged_generations)?;
        state::save(&parent.join("release.json"), &manifest)
    }

    fn ensure_available(&self, release: &Release) -> Result<()> {
        for domain in release.topology.domains.values() {
            if let Some(artifact) = domain.backend.hermit() {
                crate::hermit::verify(artifact, domain.prefs.hermit_boot()?.memory_mib())?;
            }
        }
        ensure!(
            !crate::retention::prune_started(&self.state, &release.path)?,
            "release was pruned or is being pruned"
        );
        Ok(())
    }

    fn ensure_no_pruning(&self) -> Result<()> {
        crate::retention::ensure_no_pruning(&self.state)
    }

    fn trash(&self) -> Result<Vec<TrashRecord>> {
        let dir = self.state.join("trash");
        let mut records = Vec::new();
        if !dir.try_exists()? {
            return Ok(records);
        }

        for e in fs::read_dir(dir)? {
            let p = e?.path();
            if p.extension().is_some_and(|s| s == "json") {
                let r: TrashRecord = state::read(&p)?;
                ensure!(
                    Some(r.id.as_str()) == p.file_stem().and_then(|s| s.to_str()),
                    "invalid trash journal identity"
                );
                records.push(r);
            }
        }

        Ok(records)
    }

    fn enforce_trash(&self, topology: &Topology) -> Result<()> {
        let registered = self.registered()?;
        for t in self.trash()? {
            if t.status.is_active() {
                let name = &t.domain;
                ensure!(
                    !topology.domains.contains_key(name),
                    "selected topology declares trashed guest {name}"
                );
                if !registered.contains(name) {
                    ensure!(
                        t.status == TrashStatus::Purging,
                        "trashed VM is missing: {name}"
                    );
                    continue;
                }
                ensure!(
                    t.uuid == self.vm_uuid(name)?
                        && !t.storage.volumes.is_empty()
                        && t.storage.volumes == crate::qubes::volumes(name)?,
                    "trash registration or storage changed: {name}"
                );
                let power = self.operation_power(name)?;
                ensure!(
                    power.is_known(),
                    "trashed VM power state is unknown: {name}"
                );
                if !power.is_halted() {
                    self.runner.stop_trashed(name)?;
                    bail!("trashed VM was running and has been stopped: {name}");
                }
                self.runner.mark_trashed(name)?;
            }
        }
        Ok(())
    }

    /// Query Qubes for the set of currently running non-dom0 guests.
    pub fn running(&self) -> Result<BTreeSet<GuestName>> {
        let output = self.runner.power_states()?;
        let mut result = BTreeSet::new();
        for line in output.lines() {
            let (name, status) = line
                .split_once('|')
                .context("invalid Qubes runtime inventory")?;
            if name != "dom0" && status == "Running" {
                result.insert(name.parse()?);
            }
        }

        Ok(result)
    }

    /// Require stable power observations before selecting deployment lifecycle effects.
    /// General status and boot operations retain their separate Running-only interpretation.
    fn deployment_running(&self) -> Result<BTreeSet<GuestName>> {
        let output = self.runner.power_states()?;
        deployment_running(&output)
    }

    /// Compare this release against the selected baseline and observed running guests.
    pub fn plan(&self, release: &Release) -> Result<Plan> {
        let baseline = self.baseline()?;
        self.plan_from(&baseline, release)
    }

    /// Keep the baseline used to compute effects available for the dispatch binding.
    fn plan_from(&self, baseline: &Release, release: &Release) -> Result<Plan> {
        self.ensure_available(release)?;
        ensure!(
            baseline.manifest.profile == release.manifest.profile
                && release.manifest.profile == state::profile()?,
            "deployment profile differs from booted profile"
        );

        self.make_plan(baseline, release, &self.deployment_running()?, false)
    }

    /// Inspect a candidate under exclusion, including initial image-baseline creation when necessary.
    pub fn inspect(&self, path: &Path) -> Result<Plan> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Deployment planning",
            "Inspect candidate effects against the deployed baseline",
            MachineOperation::Candidate,
        )?;
        let release = Release::load(path)?;
        release.trust()?;
        self.plan(&release)
    }

    /// Compute and validate candidate effects against the supplied baseline and running set.
    pub fn make_plan(
        &self,
        baseline: &Release,
        release: &Release,
        running: &BTreeSet<GuestName>,
        rollback: bool,
    ) -> Result<Plan> {
        let mut plan = self.base_plan(baseline, release, running, rollback)?;
        self.plan_copies(&mut plan, baseline, release, None)?;
        Ok(plan)
    }

    fn plan_copies(
        &self,
        plan: &mut Plan,
        baseline: &Release,
        release: &Release,
        previous: Option<&Record>,
    ) -> Result<Vec<migration::PrivateCopy>> {
        let copies = self.private_copy_plan(baseline, release, previous)?;
        plan.private_copies = copies
            .iter()
            .map(migration::PrivateCopy::reviewed)
            .collect();
        Ok(copies)
    }

    // Activation observes copy resources after storage preflight, with its recovery journal.
    fn base_plan(
        &self,
        baseline: &Release,
        release: &Release,
        running: &BTreeSet<GuestName>,
        rollback: bool,
    ) -> Result<Plan> {
        ensure!(
            baseline.manifest.profile == release.manifest.profile,
            "release profiles differ"
        );

        if !rollback {
            self.check_saved_guest_account(baseline, release)?;
        }
        let mut p = planning::plan(
            &baseline.topology,
            &release.topology,
            running,
            &release.manifest.retire_domains,
            rollback,
        )?;
        if let Some(live) = self.application_plan(baseline, release, running)? {
            p = live;
        }
        // Recheck prepared candidates before any disruption. A failed attempt
        // can already have selected a new release without switching its disks,
        // so recovery to the previous release uses its pinned observations.
        if !rollback {
            for (name, generation) in &release.manifest.staged_generations {
                if running.contains(name)
                    && !p.stop.contains(name)
                    && !(p.live_applications && p.stage.contains(name))
                {
                    ensure!(
                        baseline
                            .manifest
                            .staged_generations
                            .get(name)
                            .is_none_or(|g| g == generation),
                        "{name}: storage generation differs without a planned stop"
                    );
                }
            }
        }
        let trash = self.active_trash()?;
        p.restore = Self::restore_targets(release, &trash);
        for (name, record) in &trash {
            if !release.topology.domains.contains_key(name) {
                ensure!(
                    !planning::references_domain(&release.topology, &record.domain)?,
                    "topology references a retired VM"
                );
            }
        }
        p.host_reboot_required = Some(state::host()? != release.manifest.host);
        p.revision = Some(release.manifest.revision.clone());
        Ok(p)
    }

    fn restore_targets(
        release: &Release,
        trash: &BTreeMap<GuestName, TrashRecord>,
    ) -> Vec<GuestName> {
        release
            .topology
            .domains
            .keys()
            .filter(|n| trash.contains_key(*n))
            .cloned()
            .collect()
    }

    fn check_restores(&self, release: &Release, plan: &Plan) -> Result<()> {
        let trash = self.active_trash()?;
        ensure!(
            Self::restore_targets(release, &trash) == plan.restore,
            "restore candidates changed during preflight"
        );
        for name in &plan.restore {
            self.validate_restore(&trash[name], &release.topology.domains[name])?;
        }
        Ok(())
    }

    fn record_verified(
        &self,
        r: &Release,
        deployment: &mut Deployment,
        verified: &verification::VerifiedDeployment,
    ) -> Result<()> {
        let record = deployment.record();
        ensure!(
            verified.phase(
                self,
                r,
                deployment,
                record
                    .progress
                    .host_running
                    .as_ref()
                    .context("missing verified host observation")?
            )? == record.progress.phase,
            "verified deployment phase differs"
        );
        if record.progress.phase != Phase::Complete {
            return Ok(());
        }

        let first_verified_at = *deployment
            .progress_mut()
            .generation_verified_at
            .get_or_insert(state::now());
        self.journal().persist(deployment.record())?;

        let maintenance = self.schedule_maintenance(r, first_verified_at);
        if let Err(error) = maintenance {
            deployment.progress_mut().details.maintenance_error = Some(Some(format!("{error:#}")));
        } else {
            deployment.progress_mut().details.maintenance_error = None;
        }

        self.journal().persist(deployment.record())
    }

    /// Observe retired VM records without taking a writer lock or repairing data.
    pub fn trash_list(&self) -> Result<TrashInventory> {
        Ok(TrashInventory {
            schema: TrashSchema::V1,
            records: self.trash()?,
        })
    }
}

/// Inventory of retired guests and their retained records.
#[derive(serde::Serialize)]
pub(crate) struct TrashInventory {
    /// Version of the retired VM inventory.
    schema: TrashSchema,
    /// Retained records reported without updating lifecycle state.
    records: Vec<TrashRecord>,
}

/// Decode all inventory rows before accepting a stable deployment-planning observation.
/// Qubes is trusted to supply a complete snapshot; duplicate rows and unsupported states fail closed.
fn deployment_running(output: &str) -> Result<BTreeSet<GuestName>> {
    let mut seen = BTreeSet::new();
    let mut running = BTreeSet::new();
    for line in output.lines() {
        let (name, state) = line
            .split_once('|')
            .context("invalid Qubes runtime inventory")?;
        ensure!(
            seen.insert(name),
            "duplicate Qubes runtime identity: {name}"
        );
        let active = airlock_machine_planning::deployment::running(state)
            .with_context(|| format!("{name}: unsupported deployment power state {state:?}"))?;
        if name != "dom0" {
            let name = name.parse::<GuestName>()?;
            if active {
                running.insert(name);
            }
        }
    }
    Ok(running)
}

#[cfg(test)]
mod planning_observation_tests {
    use super::*;

    #[test]
    fn deployment_inventory_requires_stable_unique_observations() {
        let running =
            deployment_running("dom0|Running\nusr-home|Running\nsys-net|Halted\n").unwrap();
        assert_eq!(running, BTreeSet::from(["usr-home".parse().unwrap()]));
        for inventory in [
            "usr-home|Paused\n",
            "usr-home|Unknown\n",
            "usr-home|Transient\n",
            "usr-home|\n",
            "usr-home\n",
            "bad/name|Halted\n",
            "usr-home|Running\nusr-home|Halted\n",
        ] {
            assert!(deployment_running(inventory).is_err(), "{inventory:?}");
        }
    }
}
