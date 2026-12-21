//! Remove obsolete recovery choices only after checking every live reference.
//! Durable journals retain exact root and profile targets across interrupted pruning.

use super::{build_cache::CacheMaintenance, *};
use airlock_deployment_core::retention::inventory::{
    EffectiveSystem, GuestPin, JournalSource, ProtectionInventory, ReleaseSource, ReleaseState,
};
use airlock_nix_core::identity::ConfigurationHash;
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
#[serde(untagged)]
enum ReleaseInventoryEntry {
    Preview(Box<PrunePreview>),
    Recorded(Box<Pruning>),
}

#[derive(Serialize)]
struct ReleaseInventory {
    /// Machine release inventory protocol.
    schema: &'static str,
    /// Available release choices and durable prune observations.
    releases: Vec<ReleaseInventoryEntry>,
}

#[derive(Serialize)]
struct RetentionSelection {
    /// Release whose explicit retention was updated.
    release: ReleasePath,
    /// Whether this release is now retained by explicit selection.
    retain: bool,
}

#[derive(Serialize)]
struct IdleMaintenance {
    /// Current state when maintenance had no work to perform.
    status: &'static str,
}

#[derive(Serialize, Deserialize)]
struct PrunePreview {
    // Pruning journal format, checked before resuming any deletion.
    schema: String,
    // Canonical local release whose retention roots are being removed.
    release: ReleasePath,
    // Host view whose boot generations may become unreferenced.
    host: StorePath,
    // Original manifest retained after its transport is collected.
    manifest: Manifest,
    // Exact root names and targets authorized before deletion began.
    roots: BTreeMap<String, String>,
    // Exact numeric system-profile generations that refer to this host.
    profile_generations: Vec<u64>,
    // Current reasons preventing deletion, recalculated on every retry.
    blockers: Vec<String>,
    // Explicitly waived trash expiry blockers; other references remain protected.
    waived_blockers: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Pruning {
    // Exact preview captured before deletion started, in the existing flat wire format.
    #[serde(flatten)]
    preview: PrunePreview,
    // Durable deletion state, distinct from deployment verification.
    status: PruneState,
    // First deletion attempt, for operator diagnostics.
    started_at: f64,
    // Completion time published only after all cleanup succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finished_at: Option<f64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PruneState {
    Pruning,
    Pruned,
}

/// Typed deletion candidates; serialization is reserved for reports and durable journals.
#[derive(Serialize, Deserialize)]
struct GenerationPlan {
    // Existing external report format.
    schema: String,
    // Exact policy digests retained for diagnostics.
    keep_keys: BTreeSet<String>,
    // Policy-protected releases; execution still rechecks independent references.
    keep_generations: Vec<crate::retention::KeptRelease>,
    // Exact release targets eligible after all independent blocker checks.
    prune: BTreeSet<ReleasePath>,
    // Releases with current independent blockers.
    protected: Vec<ProtectedRelease>,
    // Recorded releases lacking successful verification evidence.
    unverified: Vec<ReleasePath>,
    // Exact guest coordinates from eligible release manifests.
    storage_candidates: BTreeSet<(GuestName, GenerationId)>,
}

#[derive(Serialize, Deserialize)]
struct ProtectedRelease {
    // Exact release withheld from this pruning plan.
    release: ReleasePath,
    // Independent protection reasons observed at planning time.
    blockers: Vec<String>,
}

#[derive(Serialize)]
struct IdleCollection {
    /// Collection completed successfully.
    status: &'static str,
    /// Build-cache maintenance that triggered this pass.
    build_cache: CacheMaintenance,
    /// Collection report when build-cache maintenance requested GC.
    #[serde(skip_serializing_if = "Option::is_none")]
    gc: Option<crate::store::CollectionReport>,
}

/// Result of a scheduled maintenance pass.
#[derive(Serialize)]
#[serde(untagged)]
enum MaintenanceReply {
    /// No generation or build cache required maintenance.
    Idle(IdleMaintenance),
    /// Maintenance was limited to the build cache and pool.
    Collection(Box<IdleCollection>),
    /// Generation pruning ran and wrote a durable journal.
    Generation(Box<MaintenanceJournal>),
}

/// Only successful collection suppresses retrying the saved plan.
#[derive(Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum MaintenanceStatus {
    #[default]
    // No completed pass is available.
    Running,
    // Every pruning and collection operation returned successfully.
    Passed,
    // An interrupted or failed pass must be reconsidered against fresh protections.
    Failed,
}

/// Verified release identity requested for cleanup, also retained after completion.
#[derive(Clone, Deserialize, Serialize)]
struct MaintenanceRequest {
    /// Canonical digest of the host, setup program and topology.
    key: ConfigurationHash,
    /// Wall-clock time at which cleanup was requested, omitted by older writers.
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_at: Option<f64>,
}

/// Durable maintenance intent and progress used when resuming interrupted collection.
#[derive(Default, Deserialize, Serialize)]
struct MaintenanceJournal {
    // Required in a persisted record; default applies only when no record exists.
    status: MaintenanceStatus,
    // An interrupted single release whose deletion must recheck fresh blockers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pruning: Option<ReleasePath>,
    // Previous proposal, never sufficient authority to delete by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<GenerationPlan>,
    // Previously published guest candidates retained across interruptions.
    #[serde(default)]
    storage_candidates: BTreeSet<(GuestName, GenerationId)>,
    // Requested verified generation when this pass began.
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<MaintenanceRequest>,
    // First durable stage of this attempt, for display and diagnosis.
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<f64>,
    // Time at which all operations completed successfully.
    #[serde(skip_serializing_if = "Option::is_none")]
    finished_at: Option<f64>,
    // Result of ending scratch build ownership, retained for diagnostics.
    #[serde(skip_serializing_if = "Option::is_none")]
    build_cache: Option<CacheMaintenance>,
    // Pool collector's diagnostic report. Recovery never uses its fields to authorize effects.
    #[serde(skip_serializing_if = "Option::is_none")]
    gc: Option<crate::store::CollectionReport>,
    // Informational failure from the most recent attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn entries(path: &Path) -> Result<Vec<PathBuf>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    state::trusted(path)?;
    let mut entries = fs::read_dir(path)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    Ok(entries)
}

fn path_text(path: &Path) -> Result<String> {
    Ok(path.to_str().context("non-UTF-8 state path")?.into())
}

fn resolved(path: &Path) -> Result<String> {
    path_text(&fs::canonicalize(path)?)
}

// A single locked inventory for read-only previews. Never reused after mutation.
struct PreviewInventory {
    // All recorded releases, including entries with a pruning journal.
    roots: BTreeMap<String, Vec<String>>,
    // Only unpruned releases have loadable, validated contents.
    live: BTreeMap<String, Release>,
    // Number of unpruned owners of each host.
    owners: BTreeMap<StorePath, usize>,
}

impl Coordinator {
    /// Record the first verification and request cleanup only after deployment is durable.
    pub(super) fn schedule_maintenance(&self, r: &Release, first_verified_at: f64) -> Result<()> {
        if let Some(policy) = state::optional_configuration::<RetentionPolicy>(Path::new(
            "/etc/airlock/generation-retention.json",
        ))? && policy.enabled
        {
            let key = state::release_key(r)?;
            let path = self.state.join("maintenance/verified-generations.json");
            let mut history =
                state::optional::<BTreeMap<String, VerifiedGeneration>>(&path)?.unwrap_or_default();
            crate::retention::validate_history(&history)?;

            history.entry(key.clone()).or_insert(VerifiedGeneration {
                release: ReleasePath::from_path(&r.path)?,
                first_verified_at,
            });
            state::save(&path, &history)?;

            let cleaned: Option<MaintenanceRequest> =
                state::optional(&self.state.join("maintenance/last-cleaned-generation.json"))?;
            let key = key.parse()?;
            if cleaned.is_none_or(|request| request.key != key) {
                state::save(
                    &self.state.join("maintenance/pending.json"),
                    &MaintenanceRequest {
                        key,
                        requested_at: Some(state::now()),
                    },
                )?;
            }
        }
        Ok(())
    }

    fn preview_inventory(&self) -> Result<PreviewInventory> {
        let roots = self.release_inventory()?;
        let mut live = BTreeMap::new();
        let mut owners = BTreeMap::new();
        for path in roots.keys() {
            if self.prune_path(path)?.try_exists()? {
                continue;
            }
            let release = Release::load(Path::new(path))?;
            *owners.entry(release.manifest.host.clone()).or_default() += 1;
            live.insert(path.clone(), release);
        }
        Ok(PreviewInventory {
            roots,
            live,
            owners,
        })
    }

    /// Treat only completed pruning as permission to omit a release's references.
    fn protection_state(&self, release: &str) -> Result<ReleaseState> {
        let path = self.prune_path(release)?;
        Ok(
            if path.try_exists()? && self.pruning_record(&path)?.status == PruneState::Pruned {
                ReleaseState::Pruned
            } else {
                ReleaseState::Present
            },
        )
    }

    /// Decode complete source groups; verified interpretation chooses every protection.
    fn protected_generations(&self) -> Result<ProtectionInventory> {
        let mut releases = Vec::new();
        let mut journals = Vec::new();
        for release in self.release_inventory()?.keys() {
            let state = self.protection_state(release)?;
            let (systems, pins) = if matches!(state, ReleaseState::Pruned) {
                (Vec::new(), Vec::new())
            } else {
                let r = Release::load(Path::new(release))?;
                (
                    r.topology
                        .domains
                        .iter()
                        .map(|(name, domain)| EffectiveSystem {
                            domain: name.to_string(),
                            system: domain.backend.system.source.to_string(),
                        })
                        .collect(),
                    r.manifest
                        .staged_generations
                        .iter()
                        .map(|(name, generation)| GuestPin {
                            guest: name.to_string(),
                            number: generation.get(),
                        })
                        .collect(),
                )
            };
            releases.push(ReleaseSource {
                state,
                systems,
                pins,
            });
        }

        for record in self.deployment_records()? {
            for saved in staging::retained_snapshots(&record.intent)? {
                let state = self.protection_state(saved.release.as_str())?;
                if matches!(state, ReleaseState::Present) {
                    let release = Release::load(saved.release.as_path())?;
                    ensure!(
                        &saved.fingerprint == release.fingerprint(),
                        "protected journal release changed"
                    );
                    let mut names = BTreeSet::new();
                    for entry in &saved.entries {
                        let domain = match entry {
                            GuestGenerationEntry::Retained { domain, .. }
                            | GuestGenerationEntry::Existing { domain }
                            | GuestGenerationEntry::NonNative { domain } => domain,
                        };
                        ensure!(
                            names.insert(domain.clone())
                                && release.topology.domains.contains_key(domain),
                            "invalid protected journal coordinates"
                        );
                    }
                    ensure!(
                        names == release.topology.domains.keys().cloned().collect(),
                        "incomplete protected journal coordinates"
                    );
                }
                journals.push(JournalSource {
                    state,
                    entries: staging::snapshot(saved)?.entries,
                });
            }
        }

        ProtectionInventory::machine(&releases, &journals)
            .context("invalid machine generation protections")?
            .with_references(self.build_cache_protections()?)
            .context("invalid build preparation protections")
    }

    /// Include current intent even when its historical projection was not published.
    fn deployment_records(&self) -> Result<Vec<Record>> {
        let current = self.current()?;
        let mut records = Vec::new();
        for path in entries(&self.state.join("transactions"))? {
            if current.as_ref().is_some_and(|r| {
                path.file_name().and_then(|n| n.to_str()) == Some(r.intent.id.as_str())
            }) {
                continue;
            }
            let record: Record = state::read(&path.join("status.json"))?;
            ensure!(
                path.file_name().and_then(|n| n.to_str()) == Some(record.intent.id.as_str()),
                "transaction identity differs from history filename"
            );
            records.push(record);
        }
        records.extend(current);
        Ok(records)
    }

    pub(super) fn prune_path(&self, path: &str) -> Result<PathBuf> {
        absolute(path)?;
        Ok(crate::retention::prune_journal(
            &self.state,
            Path::new(path),
        ))
    }

    fn pruning_record(&self, path: &Path) -> Result<Pruning> {
        let r: Pruning = state::read(path)?;
        let preview = &r.preview;
        ensure!(
            preview.schema == "airlock.machine-release-prune.v1"
                && self.prune_path(preview.release.as_str())? == path
                && preview.host == preview.manifest.host
                && preview.profile_generations.iter().all(|n| *n > 0)
                && r.started_at.is_finite()
                && r.started_at > 0.0,
            "invalid release pruning journal"
        );
        for (name, target) in &preview.roots {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    && name != "."
                    && name != "..",
                "invalid retention root name"
            );
            absolute(target)?;
        }
        Ok(r)
    }

    pub(super) fn release_inventory(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let mut releases: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for record in self.deployment_records()? {
            releases
                .entry(record.intent.release.to_string())
                .or_default();
            releases
                .entry(record.intent.previous.to_string())
                .or_default();
            if let OperationAuthority::Reviewed { release, .. } = &record.intent.operation.authority
            {
                releases.entry(release.to_string()).or_default();
            }
        }
        for record in self.trash()? {
            releases
                .entry(record.source_release.to_string())
                .or_default();
        }
        if self.state.join("baseline/release.json").try_exists()? {
            releases
                .entry(path_text(&self.state.join("baseline"))?)
                .or_default();
        }
        for root in entries(&self.state.join("roots"))? {
            let name = root
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid root name")?;
            ensure!(
                fs::symlink_metadata(&root)?.file_type().is_symlink(),
                "machine retention root is not a symlink"
            );
            use crate::retention::Pin;
            match Pin::parse(name) {
                Some((Pin::Candidate, id)) => {
                    let candidate = self.state.join("candidates").join(id);
                    if candidate.join("release.json").is_file() {
                        releases
                            .entry(path_text(&candidate)?)
                            .or_default()
                            .push(name.into());
                    }
                }
                Some((Pin::Host | Pin::Transport, id)) => {
                    let status = self.state.join("transactions").join(id).join("status.json");
                    if let Some(record) = state::optional::<Record>(&status)? {
                        releases
                            .entry(record.intent.release.to_string())
                            .or_default()
                            .push(name.into());
                    }
                }
                None => {
                    let target = fs::canonicalize(&root)?;
                    if target.join("release.json").is_file() {
                        releases
                            .entry(path_text(&target)?)
                            .or_default()
                            .push(name.into());
                    }
                }
            }
        }
        Ok(releases)
    }

    pub(super) fn host_profiles(&self) -> Result<BTreeMap<String, String>> {
        fn collect(path: &Path, result: &mut BTreeMap<String, String>) -> Result<()> {
            if !path.try_exists()? {
                return Ok(());
            }
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let p = entry.path();
                if entry.file_type()?.is_symlink() {
                    result.insert(path_text(&p)?, resolved(&p)?);
                } else if entry.file_type()?.is_dir() {
                    collect(&p, result)?;
                }
            }
            Ok(())
        }
        let root = Path::new("/nix/var/nix/profiles");
        let mut result = BTreeMap::new();
        for p in entries(root)? {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid profile name")?;
            let generation = name
                .strip_prefix("system-")
                .and_then(|s| s.strip_suffix("-link"))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
            if (name == "system" || generation)
                && fs::symlink_metadata(&p)?.file_type().is_symlink()
            {
                result.insert(path_text(&p)?, resolved(&p)?);
            }
        }
        collect(&root.join("system-profiles"), &mut result)?;
        Ok(result)
    }

    pub(super) fn running_hosts(&self) -> Result<BTreeSet<String>> {
        ["/run/current-system", "/run/booted-system"]
            .into_iter()
            .map(|p| resolved(Path::new(p)))
            .collect()
    }

    fn prune_preview(
        &self,
        release: &str,
        saved: Option<&Pruning>,
        overrides: &[String],
    ) -> Result<PrunePreview> {
        self.preview_from(&self.preview_inventory()?, release, saved, overrides)
    }

    fn preview_from(
        &self,
        inventory: &PreviewInventory,
        release: &str,
        saved: Option<&Pruning>,
        overrides: &[String],
    ) -> Result<PrunePreview> {
        absolute(release)?;
        let loaded = inventory.live.get(release);
        ensure!(
            loaded.is_some() || saved.is_some(),
            "release is not a recorded machine deployment"
        );
        let manifest = saved
            .map(|r| &r.preview.manifest)
            .or(loaded.map(|r| &r.manifest))
            .context("missing prune manifest")?;
        let mut blockers = BTreeSet::new();
        let mut waived = BTreeSet::new();
        let trash: BTreeMap<_, _> = self
            .active_trash()?
            .into_values()
            .filter(|r| r.source_release.as_str() == release)
            .map(|r| (r.id.clone(), r))
            .collect();
        ensure!(
            overrides.iter().all(|id| trash.contains_key(id)),
            "early purge override does not match active trash from release"
        );
        if saved.is_none()
            && state::optional_configuration::<RetentionPolicy>(Path::new(
                "/etc/airlock/generation-retention.json",
            ))?
            .is_some_and(|p| p.enabled)
        {
            let retained = crate::retention::plan(&self.state)?;
            let r = loaded.context("missing release")?;
            let key = state::release_key(r)?;
            if retained.keep_generations.iter().any(|v| v.key == key) {
                blockers.insert(
                    "machine generation retention: newest two, weekly anchor or aging successor"
                        .into(),
                );
            }
        }
        if let Some(selection) = self.selection()? {
            for (label, path) in [
                ("release", selection.release),
                ("previous", selection.previous),
            ] {
                if path.as_str() == release {
                    blockers.insert(format!("selected {label}"));
                }
            }
        }
        if self.running_hosts()?.contains(manifest.host.as_str()) {
            blockers.insert("running or booted host".into());
        }
        let profiles = self.host_profiles()?;
        let mut generations = Vec::new();
        for (path, target) in &profiles {
            if target != manifest.host.as_str() {
                continue;
            }
            let path = Path::new(path);
            if path.parent() == Some(Path::new("/nix/var/nix/profiles")) {
                let name = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .context("invalid profile")?;
                if name == "system" {
                    blockers.insert("selected Nix system profile".into());
                } else {
                    generations.push(
                        name.strip_prefix("system-")
                            .and_then(|s| s.strip_suffix("-link"))
                            .context("invalid system generation")?
                            .parse::<u64>()?,
                    );
                }
            } else {
                blockers.insert(format!("recovery profile {}", path.display()));
            }
        }
        if state::optional::<BTreeSet<ReleasePath>>(&self.state.join("retained-releases.json"))?
            .unwrap_or_default()
            .iter()
            .any(|p| p.as_str() == release)
        {
            blockers.insert("explicitly retained rollback choice".into());
        }
        for record in self.deployment_records()? {
            let reviewed = matches!(&record.intent.operation.authority, OperationAuthority::Reviewed { release: approved, .. } if approved.as_str() == release);
            if !record.progress.phase.verified()
                && record.progress.details.recovered_by.is_none()
                && (record.intent.release.as_str() == release
                    || record.intent.previous.as_str() == release
                    || reviewed)
            {
                blockers.insert(format!(
                    "unfinished transaction {}",
                    record.intent.id.as_str()
                ));
            }
        }
        for record in trash.values() {
            if record.purge_after > state::now() {
                let reason = format!("unexpired trash {}", record.id);
                if overrides.contains(&record.id) {
                    waived.insert(reason);
                } else {
                    blockers.insert(reason);
                }
            }
            if record.status == TrashStatus::Purging {
                blockers.insert(format!("unfinished purge {}", record.id));
            }
        }
        // A saved pruning record is already excluded from live ownership.
        let owners = inventory
            .owners
            .get(&manifest.host)
            .copied()
            .unwrap_or_default();
        if owners > usize::from(loaded.is_some()) {
            generations.clear();
        }
        let mut roots = BTreeMap::new();
        for name in inventory.roots.get(release).into_iter().flatten() {
            roots.insert(
                name.clone(),
                resolved(&self.state.join("roots").join(name))?,
            );
        }
        if release == path_text(&self.state.join("baseline"))?
            && self.state.join("roots/baseline-host").is_symlink()
        {
            roots.insert(
                "baseline-host".into(),
                resolved(&self.state.join("roots/baseline-host"))?,
            );
        }
        Ok(PrunePreview {
            schema: "airlock.machine-release-prune.v1".into(),
            release: release.parse()?,
            host: manifest.host.clone(),
            manifest: manifest.clone(),
            roots,
            profile_generations: generations,
            blockers: blockers.into_iter().collect(),
            waived_blockers: waived.into_iter().collect(),
        })
    }

    /// Inspect all retained release choices and their current deletion blockers.
    pub fn release_list(&self) -> Result<impl Serialize> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Release inventory",
            "Inspect recorded machine releases",
            MachineOperation::Prune,
        )?;
        let mut releases = Vec::new();
        let inventory = self.preview_inventory()?;
        for release in inventory.roots.keys() {
            if !inventory.live.contains_key(release) {
                let p = self.prune_path(release)?;
                releases.push(ReleaseInventoryEntry::Recorded(Box::new(
                    self.pruning_record(&p)?,
                )));
            } else {
                releases.push(ReleaseInventoryEntry::Preview(Box::new(
                    self.preview_from(&inventory, release, None, &[])?,
                )));
            }
        }
        Ok(ReleaseInventory {
            schema: "airlock.machine-release-inventory.v1",
            releases,
        })
    }

    /// Set an explicit retained rollback choice under machine exclusion.
    pub fn release_retain(&self, path: &Path, retain: bool) -> Result<impl Serialize> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Release retention",
            "Update explicit retention of a machine release",
            MachineOperation::Retain,
        )?;
        self.ensure_no_pruning()?;
        let release = Release::load(path)?;
        self.ensure_available(&release)?;
        let release = ReleasePath::from_path(&release.path)?;
        ensure!(
            self.release_inventory()?.contains_key(release.as_str()),
            "release is not a recorded machine deployment"
        );
        let path = self.state.join("retained-releases.json");
        let mut kept: BTreeSet<ReleasePath> = state::optional(&path)?.unwrap_or_default();
        if retain {
            kept.insert(release.clone());
        } else {
            kept.remove(&release);
        }
        state::save(&path, &kept)?;
        Ok(RetentionSelection { release, retain })
    }

    /// Report or resume deletion of a confirmed release after rechecking every blocker.
    pub fn release_prune(
        &self,
        path: &Path,
        confirmation: Option<&str>,
        overrides: &[String],
    ) -> Result<impl Serialize> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Release pruning",
            "Inspect or remove an explicitly confirmed obsolete release",
            MachineOperation::Prune,
        )?;
        let release = path_text(path)?;
        let journal = self.prune_path(&release)?;
        let saved = if journal.try_exists()? {
            Some(self.pruning_record(&journal)?)
        } else {
            None
        };
        let saved = match saved {
            Some(record) if record.status == PruneState::Pruned => {
                if let Some(confirmation) = confirmation {
                    ensure!(
                        confirmation == release,
                        "release pruning confirmation must match full path"
                    );
                }
                return Ok(ReleaseInventoryEntry::Recorded(Box::new(record)));
            }
            pending => pending,
        };
        let preview = self.prune_preview(&release, saved.as_ref(), overrides)?;
        if confirmation.is_none() {
            return Ok(ReleaseInventoryEntry::Preview(Box::new(preview)));
        }
        ensure!(
            confirmation == Some(release.as_str()),
            "release pruning confirmation must match full path"
        );
        Ok(ReleaseInventoryEntry::Recorded(Box::new(
            self.prune_locked(&release, overrides)?,
        )))
    }

    fn prune_locked(&self, release: &str, overrides: &[String]) -> Result<Pruning> {
        let path = self.prune_path(release)?;
        let saved = if path.try_exists()? {
            Some(self.pruning_record(&path)?)
        } else {
            None
        };
        let saved = match saved {
            Some(record) if record.status == PruneState::Pruned => return Ok(record),
            pending => pending,
        };
        let preview = self.prune_preview(release, saved.as_ref(), overrides)?;
        ensure!(
            preview.blockers.is_empty(),
            "cannot prune release: {blockers}",
            blockers = serde_json::to_string(&preview.blockers)?
        );
        let mut record = if let Some(saved) = saved {
            saved
        } else {
            self.ensure_no_pruning()?;
            let record = Pruning {
                preview,
                status: PruneState::Pruning,
                started_at: state::now(),
                finished_at: None,
            };
            state::save(&path, &record)?;
            record
        };
        for (name, target) in &record.preview.roots {
            let root = self.state.join("roots").join(name);
            match fs::symlink_metadata(&root) {
                Ok(m) => ensure!(
                    m.file_type().is_symlink() && resolved(&root)? == *target,
                    "release retention root changed during pruning"
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut generations = Vec::new();
        for number in &record.preview.profile_generations {
            let link = Path::new("/nix/var/nix/profiles").join(format!("system-{number}-link"));
            if fs::symlink_metadata(&link).is_ok() {
                ensure!(
                    link.is_symlink() && resolved(&link)? == record.preview.host.as_str(),
                    "Nix profile generation changed during pruning"
                );
                generations.push(number.to_string());
            }
        }
        if !generations.is_empty() {
            let mut args: Vec<OsString> =
                ["-p", "/nix/var/nix/profiles/system", "--delete-generations"]
                    .into_iter()
                    .map(Into::into)
                    .collect();
            args.extend(generations.into_iter().map(Into::into));
            self.runner
                .run("nix-env", &args, Duration::from_secs(600), &[])?;
        }
        if !record.preview.profile_generations.is_empty()
            && let Some(selected) = self.selection()?
        {
            let host = Release::load(selected.release.as_path())?.manifest.host;
            self.store().install_host_boot(&host)?;
            self.store().seal_host_boot(false)?;
        }
        for name in record.preview.roots.keys() {
            state::unlink(&self.state.join("roots").join(name))?;
        }
        let mut shared = false;
        for other in self
            .release_inventory()?
            .keys()
            .filter(|p| p.as_str() != release)
        {
            if !self.prune_path(other)?.try_exists()?
                && Release::load(Path::new(other))?.manifest.host == record.preview.host
            {
                shared = true;
            }
        }
        if !shared {
            self.store().retire_host(&record.preview.host)?;
        }
        record.status = PruneState::Pruned;
        record.finished_at = Some(state::now());
        state::save(&path, &record)?;
        Ok(record)
    }

    /// Compute policy-eligible releases while preserving all independent pruning blockers.
    pub fn generation_plan(&self) -> Result<impl Serialize> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Retention planning",
            "Inspect generation retention policy",
            MachineOperation::Maintenance,
        )?;
        self.generation_plan_locked()
    }

    fn generation_plan_locked(&self) -> Result<GenerationPlan> {
        let policy = crate::retention::plan(&self.state)?;
        let keep: BTreeSet<_> = policy
            .keep_generations
            .iter()
            .map(|v| v.key.clone())
            .collect();
        let verified: BTreeSet<_> = policy
            .keep_generations
            .iter()
            .map(|v| v.key.clone())
            .chain(policy.prune_candidates.iter().map(|v| v.key.clone()))
            .collect();
        let mut prune = Vec::new();
        let mut protected = Vec::new();
        let mut unverified = Vec::new();
        let mut storage = BTreeSet::new();
        let inventory = self.preview_inventory()?;
        for (release, r) in &inventory.live {
            let key = state::release_key(r)?;
            if !verified.contains(&key) {
                unverified.push(release.parse()?);
                continue;
            }
            let preview = self.preview_from(&inventory, release, None, &[])?;
            if keep.contains(&key) || !preview.blockers.is_empty() {
                protected.push(ProtectedRelease {
                    release: preview.release,
                    blockers: preview.blockers,
                });
            } else {
                prune.push(release.parse()?);
                storage.extend(r.manifest.staged_generations.clone());
            }
        }
        Ok(GenerationPlan {
            schema: "airlock.machine-generation-retention.v1".into(),
            keep_keys: keep,
            keep_generations: policy.keep_generations,
            prune: prune.into_iter().collect(),
            protected,
            unverified,
            storage_candidates: storage,
        })
    }

    /// Resume journalled background pruning and pool GC only for the verified selected generation.
    pub fn generation_maintenance(&self) -> Result<impl Serialize> {
        // Wait outside machine exclusion so a reviewed build can finish all phases.
        let _preparation = crate::lock::PreparationLock::acquire(&self.state, true)?;
        let mut guard = MachineLock::acquire(
            &self.state,
            "Automatic generation maintenance",
            "Remove unused generations and collect unused pool artifacts",
            MachineOperation::Maintenance,
        )?;
        ensure!(
            state::optional_configuration::<RetentionPolicy>(Path::new(
                "/etc/airlock/generation-retention.json"
            ))?
            .is_some_and(|p| p.enabled),
            "machine generation retention is disabled"
        );
        let directory = self.state.join("maintenance");
        let pending = directory.join("pending.json");
        let Some(request): Option<MaintenanceRequest> = state::optional(&pending)? else {
            let cache = self.maintain_build_cache()?;
            let CacheMaintenance::Passed { collect, .. } = &cache else {
                return Ok(MaintenanceReply::Idle(IdleMaintenance { status: "idle" }));
            };
            let gc = if *collect {
                Some(
                    self.store()
                        .collect_protected(&self.protected_generations()?)?,
                )
            } else {
                None
            };
            return Ok(MaintenanceReply::Collection(Box::new(IdleCollection {
                status: "passed",
                build_cache: cache,
                gc,
            })));
        };
        let selected = self
            .selection()?
            .context("no selected machine generation")?;
        let status = self.current()?.context("missing deployment journal")?;
        let r = Release::load(selected.release.as_path())?;
        ensure!(
            status.intent.id == selected.transaction
                && status.progress.phase == Phase::Complete
                && status.intent.release == selected.release
                && state::host()? == r.manifest.host
                && request.key.as_str() == state::release_key(&r)?,
            "cleanup must wait for selected generation verification"
        );
        self.check_recorded_release(&r, &status)?;
        guard.update(Phase::Preflight, Some(&selected.transaction))?;
        let journal = directory.join("latest.json");
        let previous: MaintenanceJournal = state::optional(&journal)?.unwrap_or_default();
        let mut result = MaintenanceJournal {
            started_at: Some(state::now()),
            request: Some(request.clone()),
            ..MaintenanceJournal::default()
        };
        let outcome = (|| -> Result<()> {
            // Validate authority and original snapshots before resuming even a partial pruning journal.
            self.protected_generations()?;
            if let Some(target) = &previous.pruning {
                self.prune_locked(target.as_str(), &[])?;
            }
            let mut plan = self.generation_plan_locked()?;
            let mut prune = plan.prune.clone();
            if previous.status != MaintenanceStatus::Passed {
                for target in previous.plan.as_ref().into_iter().flat_map(|p| &p.prune) {
                    if !self.prune_path(target.as_str())?.try_exists()?
                        && self
                            .prune_preview(target.as_str(), None, &[])?
                            .blockers
                            .is_empty()
                    {
                        prune.insert(target.clone());
                    }
                }
            }
            let mut storage = plan.storage_candidates.clone();
            storage.extend(previous.storage_candidates.clone());
            plan.prune = prune.clone();
            result.plan = Some(plan);
            result.storage_candidates = storage.clone();
            state::save(&journal, &result)?;
            for target in prune {
                result.pruning = Some(target.clone());
                state::save(&journal, &result)?;
                self.prune_locked(target.as_str(), &[])?;
                result.pruning = None;
                state::save(&journal, &result)?;
            }
            result.build_cache = Some(self.maintain_build_cache()?);
            let protected = self.protected_generations()?;
            for (name, generation) in storage {
                let Some((candidate, pin)) = self.store().retention_candidate(&name, generation)?
                else {
                    continue;
                };
                if let Some(request) = protected.release(candidate, pin) {
                    self.store().release_retention(&request)?;
                }
            }
            self.ensure_no_pruning()?;
            result.gc = Some(self.store().collect_protected(&protected)?);
            result.status = MaintenanceStatus::Passed;
            result.finished_at = Some(state::now());
            state::save(&journal, &result)?;
            state::save(&directory.join("last-cleaned-generation.json"), &request)?;
            state::unlink(&pending)?;
            Ok(())
        })();
        if let Err(error) = outcome {
            result.status = MaintenanceStatus::Failed;
            result.error = Some(format!("{error:#}"));
            if result.plan.is_none() {
                // An early validation failure must not lose the prior cleanup backlog.
                result.plan = previous.plan;
                result.storage_candidates = previous.storage_candidates;
                result.pruning = previous.pruning;
            }
            state::save(&journal, &result)?;
            return Err(error);
        }
        Ok(MaintenanceReply::Generation(Box::new(result)))
    }
}
