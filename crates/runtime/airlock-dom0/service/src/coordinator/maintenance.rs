//! Remove obsolete recovery choices only after checking every live reference.
//! Durable journals retain exact root and profile targets across interrupted pruning.

use super::{build_cache::CacheMaintenance, *};
use airlock_deployment_core::retention::inventory::{
    EffectiveSystem, GuestPin, JournalSource, ProtectionInventory, ReleaseSource, ReleaseState,
};
use airlock_nix_core::identity::ConfigurationHash;
use serde::{Deserialize, Serialize};

mod inventory;
mod journal;
mod preview;
mod prune;

use journal::Pruning;
pub(crate) use prune::{Profiles, UnsharedHost};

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

fn path_text(path: &Path) -> Result<String> {
    Ok(path.to_str().context("non-UTF-8 state path")?.into())
}

fn resolved(path: &Path) -> Result<String> {
    path_text(&fs::canonicalize(path)?)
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
            .journal()
            .selection()?
            .context("no selected machine generation")?;
        let status = self
            .journal()
            .current()?
            .context("missing deployment journal")?;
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
                self.prune_locked(&guard, target.as_str(), &[])?;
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
                self.prune_locked(&guard, target.as_str(), &[])?;
                result.pruning = None;
                state::save(&journal, &result)?;
            }
            result.build_cache = Some(self.maintain_build_cache()?);
            let protected = self.protected_generations()?;
            for (name, generation) in storage {
                let Some((candidate, pin)) = crate::store::retention_candidate(&name, generation)?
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
