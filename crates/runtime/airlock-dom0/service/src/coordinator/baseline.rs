//! Observe the initial USB image without inventing a completed deployment transaction.

use super::*;
use crate::store::{HostReceipt, HostReceiptExt};
use airlock_nix_core::identity::{GitRevision, LockHash};
use serde::Serialize;

/// Installed source and optional boot-created snapshot for a machine with no deployment selection.
pub(super) struct ImageBaseline {
    /// Active host closure, sampled before reading its immutable source metadata.
    pub(super) host: StorePath,
    /// Active boot profile, checked against the saved image manifest during verification.
    pub(super) profile: MachineProfile,
    /// Source identity embedded in the active host generation.
    pub(super) source: Provenance,
    /// Snapshot created by successful topology setup; absence means bootstrap is incomplete.
    pub(super) release: Option<Release>,
}

/// Observations verified against the active initial image.
#[derive(Serialize)]
pub(super) struct BaselineVerification {
    /// Wire format for machine verification.
    schema: &'static str,
    /// Outcome of the baseline verification.
    status: CheckStatus,
    /// Baseline phase reported before the first release.
    phase: &'static str,
    /// Image source and host identity checked in this call.
    baseline: ImageBaselineSummary,
    /// No deployment selection exists on an unmodified image.
    selection: Option<Selection>,
    /// Revision associated with the retained release.
    revision: GitRevision,
    /// Dependency lock used to produce the retained release.
    lock_hash: LockHash,
    /// Host system named by the retained release.
    host_selected: StorePath,
    /// Host system observed on the running image.
    host_running: StorePath,
    /// Whether the running host matched the retained release.
    host_matches_baseline: bool,
    /// Boot identity rechecked after inspecting the baseline.
    boot_id: BootId,
    /// Verified guest runtime observations.
    observed: BTreeMap<GuestName, Observation>,
}

/// Read the running image's source identity through NixOS's generation symlinks.
pub(super) fn installed_source() -> Result<Provenance> {
    let source: InstalledMachineSource = state::configuration(Path::new(
        "/run/current-system/etc/airlock/machine-source.json",
    ))?;
    source.into_provenance()
}

impl ImageBaseline {
    /// Describe expected source and host identities without claiming runtime verification.
    pub(super) fn summary(&self) -> ImageBaselineSummary {
        let expected = self.release.as_ref().map(|release| &release.manifest);
        ImageBaselineSummary {
            kind: "image".into(),
            initialized: expected.is_some(),
            release: self.release.as_ref().map(|release| release.path.clone()),
            revision: expected
                .map_or(&self.source.revision, |manifest| &manifest.revision)
                .clone(),
            lock_hash: expected
                .map_or(&self.source.lock_hash, |manifest| &manifest.lock_hash)
                .clone(),
            host: expected
                .map_or(&self.host, |manifest| &manifest.host)
                .clone(),
            profile: expected
                .map_or(&self.profile, |manifest| &manifest.profile)
                .clone(),
            host_matches_baseline: expected.map(|manifest| manifest.host == self.host),
            source_matches_image: expected.map(|manifest| {
                manifest.revision == self.source.revision
                    && manifest.lock_hash == self.source.lock_hash
            }),
        }
    }
}

impl Coordinator {
    /// Preserve the verified image handoff as the first rollback target. A
    /// prepared generation is local image evidence, never a controller receipt.
    pub(super) fn capture_image_generations(
        &self,
        topology: &Topology,
        manifest: &mut Manifest,
    ) -> Result<()> {
        let Some(mapping) = self.image_generations(topology)? else {
            return Ok(());
        };
        for (name, id) in &mapping {
            let backend = &topology
                .domains
                .get(name)
                .context("undeclared image guest")?
                .backend;
            let info = self.generation(name, *id)?;
            let expected = crate::store::handoff::expected(name, backend, *id)?;
            let observed = crate::store::handoff::described(&info)?;
            airlock_deployment_core::boot::SelectedGeneration::check(expected, &observed)
                .context("image generation differs from boot handoff")?;
            ensure!(
                info.selected && image_evidence(&info),
                "{name}: unverified image selection"
            );
            let artifact = info
                .evidence
                .root_artifact
                .context("missing image root artifact")?;
            artifact.validate()?;
            manifest.guest_root_artifacts.insert(name.clone(), artifact);
            manifest.guest_provenance.insert(
                name.clone(),
                Provenance {
                    revision: manifest.revision.clone(),
                    lock_hash: manifest.lock_hash.clone(),
                },
            );
        }
        // A complete image handoff already uses the direct pool. Individual
        // generation approvals still distinguish image and qrexec origins.
        if mapping.len()
            == topology
                .domains
                .values()
                .filter(|d| d.backend.hermit().is_none())
                .count()
        {
            manifest.guest_transport = Some(GuestTransport::DirectPoolV1);
        }
        manifest.staged_generations = mapping;
        Ok(())
    }

    /// Match the guest to the boot-created snapshot, including its original
    /// provenance. A local approval label alone cannot authorize activation.
    pub(super) fn check_image_generation(
        &self,
        r: &Release,
        name: &GuestName,
        info: &GenerationInfo,
    ) -> Result<()> {
        let original = Release::load(&self.state.join("baseline"))?;
        original.trust()?;
        let initial = &original.manifest;
        let source = r
            .manifest
            .guest_provenance
            .get(name)
            .context("missing factory provenance")?;
        ensure!(
            image_evidence(info)
                && initial.staged_generations.get(name) == Some(&info.generation)
                && initial.guest_root_artifacts.get(name) == info.evidence.root_artifact.as_ref()
                && initial.revision == source.revision
                && initial.lock_hash == source.lock_hash
                && original.topology.domains.get(name).map(|d| &d.backend)
                    == Some(&r.topology.domains[name].backend),
            "{name}: local generation is not the original image admission"
        );
        Ok(())
    }

    /// Boot already selected a retained host, including any recovery specialisations.
    /// Republishing from today's live roots can produce a different registration for
    /// that same system. Bind the boot observation to the validated pool record instead.
    pub(super) fn image_host(&self, host: &StorePath) -> Result<HostReceipt> {
        let running = state::read(Path::new(
            "/var/lib/airlock/closure-store/host/running.json",
        ))?;
        self.store().validate_host(host, &running)
    }

    /// Read provenance and any saved image snapshot without initializing or pinning state.
    pub(super) fn image_baseline(&self) -> Result<ImageBaseline> {
        let host = state::host()?;
        let source = installed_source()?;
        let path = self.state.join("baseline");
        let release = if state::optional::<Manifest>(&path.join("release.json"))?.is_some() {
            state::trusted(&path)?;
            let release = Release::load(&path)?;
            release.trust()?;
            Some(release)
        } else {
            None
        };
        ensure!(
            state::host()? == host,
            "running host changed while reading image baseline"
        );
        Ok(ImageBaseline {
            host,
            profile: state::profile()?,
            source,
            release,
        })
    }

    /// Verify a boot-created image snapshot without creating deployment history or initializing state.
    pub(super) fn verify_image_baseline(&self) -> Result<BaselineVerification> {
        self.journal().current()?;
        ensure!(
            state::optional::<Record>(&self.journal().latest_path())?.is_none()
                && self.journal().selection()?.is_none(),
            "deployment history exists without a selection; inspect recovery state before verifying the image baseline"
        );
        let boot = state::boot_id()?;
        let image = self.image_baseline()?;
        let release = image.release.as_ref().context(
            "image baseline is not initialized; finish startup before verifying the machine",
        )?;
        ensure!(
            release.manifest.host == image.host && release.manifest.profile == image.profile,
            "image baseline differs from the running host or profile"
        );
        let expected = release
            .manifest
            .host_pool
            .as_ref()
            .context("image baseline lacks its host receipt")?;
        ensure!(
            expected.binding()? == self.image_host(&image.host)?.binding()?,
            "image baseline differs from the retained host"
        );
        ensure!(
            release.manifest.revision == image.source.revision
                && release.manifest.lock_hash == image.source.lock_hash,
            "image baseline source differs from the running image"
        );
        ensure!(
            Path::new(release.manifest.setup.as_str())
                == fs::canonicalize("/run/current-system/sw/bin/airlock-setup-config")?,
            "image baseline setup differs from the running image"
        );
        let topology_path = Path::new("/var/lib/airlock/system/current-topology.json");
        let applied: Value = state::read(topology_path)?;
        ensure!(
            release.matches_topology(&applied),
            "applied topology differs from the image baseline"
        );
        let mut required: BTreeSet<_> = planning::plan(
            &release.topology,
            &release.topology,
            &BTreeSet::new(),
            &[],
            false,
        )?
        .start
        .into_iter()
        .collect();
        required.extend(
            self.running()?
                .into_iter()
                .filter(|name| release.topology.domains.contains_key(name)),
        );
        let observed = self.verify_topology(release, &required)?;

        release.recheck()?;
        let current_source = installed_source()?;
        ensure!(
            state::host()? == image.host
                && state::profile()? == image.profile
                && state::boot_id()? == boot
                && current_source.revision == image.source.revision
                && current_source.lock_hash == image.source.lock_hash
                && state::read::<Value>(topology_path)? == applied,
            "image baseline changed during verification"
        );
        Ok(BaselineVerification {
            schema: "airlock.machine-verification.v1",
            status: CheckStatus::Passed,
            phase: "image-baseline",
            baseline: image.summary(),
            selection: None,
            revision: release.manifest.revision.clone(),
            lock_hash: release.manifest.lock_hash.clone(),
            host_selected: release.manifest.host.clone(),
            host_running: image.host.clone(),
            host_matches_baseline: true,
            boot_id: boot,
            observed,
        })
    }
}

fn image_evidence(info: &GenerationInfo) -> bool {
    info.verification.status == CheckStatus::Passed
        && info.retention.as_ref().is_some_and(|pin| pin.retain)
        && info.evidence.provenance.is_none()
        && info
            .evidence
            .approval
            .as_ref()
            .is_some_and(|approval| approval.prepared_image(info.closure_source.as_str()))
}
