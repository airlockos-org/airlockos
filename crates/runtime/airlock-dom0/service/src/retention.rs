//! Propose which old releases and retired VM data policy permits removing.
//! These advisory plans do not prune storage or run garbage collection.

use crate::{
    model::{Phase, PruneRecord, PruneStatus, Record, ReleasePath, VerifiedGeneration},
    state::{self, Release},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Advisory retention choices, kept typed until the user-facing JSON boundary.
#[derive(Serialize)]
pub(crate) struct RetentionPlan {
    /// Stable report format, not execution authority.
    schema: &'static str,
    /// This report proposes removals but cannot execute them.
    authority: &'static str,
    /// Policy-protected releases and the reasons for keeping them.
    pub(crate) keep_generations: Vec<KeptRelease>,
    /// Older verified releases still requiring independent blocker checks.
    pub(crate) prune_candidates: Vec<PruneCandidate>,
}

/// One policy-protected verified release.
#[derive(Serialize, Deserialize)]
pub(crate) struct KeptRelease {
    /// Stable digest of the admitted release.
    pub(crate) key: String,
    /// Canonical release retained for rollback or policy.
    pub(crate) release: ReleasePath,
    /// Earliest successful verification, used for aging decisions.
    first_verified_at: f64,
    /// Policy and runtime reasons for preserving this release.
    reasons: Vec<String>,
}

/// Advisory candidate; absence of policy protection does not authorize pruning.
#[derive(Serialize)]
pub(crate) struct PruneCandidate {
    /// Stable digest of the verified release.
    pub(crate) key: String,
    /// Canonical release considered for pruning.
    pub(crate) release: ReleasePath,
    /// Explicit reminder that runtime blockers still apply.
    requires_existing_prune_blocker_checks: bool,
}

/// The same label identifies the publisher and the record that owns a retention root.
#[derive(Clone, Copy)]
pub(crate) enum Pin {
    Candidate,
    Host,
    Transport,
}

impl Pin {
    fn prefix(self) -> &'static str {
        match self {
            Self::Candidate => "pending-",
            Self::Host => "host-",
            Self::Transport => "transport-",
        }
    }

    pub(crate) fn name(self, id: &str) -> String {
        format!("{prefix}{id}", prefix = self.prefix())
    }

    pub(crate) fn parse(name: &str) -> Option<(Self, &str)> {
        [Self::Candidate, Self::Host, Self::Transport]
            .into_iter()
            .find_map(|pin| name.strip_prefix(pin.prefix()).map(|id| (pin, id)))
    }
}

/// Compare the published candidate pin independently with the imported transport.
pub(crate) fn check_candidate_pin(
    state: &Path,
    candidate: &ReleasePath,
    transport: &Path,
) -> Result<()> {
    let id = candidate
        .as_path()
        .file_name()
        .context("candidate has no name")?
        .to_str()
        .context("non-UTF-8 candidate")?;
    let root = state.join("roots").join(Pin::Candidate.name(id));
    ensure!(
        fs::canonicalize(root)? == transport,
        "pending candidate root differs from imported release"
    );
    Ok(())
}

fn journal_directory(root: &Path) -> PathBuf {
    root.join("pruned-releases")
}

pub(crate) fn prune_journal(root: &Path, release: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(release.as_os_str().as_encoded_bytes());
    journal_directory(root).join(format!("{digest:x}.json"))
}

/// Even an unfinished journal blocks use of its release.
pub(crate) fn prune_started(root: &Path, release: &Path) -> Result<bool> {
    Ok(prune_journal(root, release).try_exists()?)
}

pub(crate) fn ensure_no_pruning(root: &Path) -> Result<()> {
    let dir = journal_directory(root);
    if !dir.try_exists()? {
        return Ok(());
    }

    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.extension().is_some_and(|e| e == "json") {
            let r: PruneRecord = state::read(&p)?;
            ensure!(
                r.status == PruneStatus::Pruned,
                "unfinished or damaged release pruning; use existing recovery first"
            );
        }
    }
    Ok(())
}

fn pruned(root: &Path, release: &ReleasePath) -> Result<bool> {
    let record: Option<PruneRecord> = state::optional(&prune_journal(root, release.as_path()))?;
    if let Some(r) = record {
        ensure!(r.release == *release, "invalid release pruning record");
        return Ok(true);
    }
    Ok(false)
}

fn validate_entry(key: &str, first_verified_at: f64, now: f64) -> Result<()> {
    ensure!(
        key.len() == 64
            && key
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && first_verified_at.is_finite()
            && first_verified_at > 0.0
            && first_verified_at <= now + 60.0,
        "invalid verified-generation history"
    );
    Ok(())
}

/// Reject malformed verification history before using it to choose recovery points.
pub fn validate_history(history: &BTreeMap<String, VerifiedGeneration>) -> Result<()> {
    for (key, entry) in history {
        validate_entry(key, entry.first_verified_at, state::now())?;
    }
    Ok(())
}

/// Read retained generations and retired data to propose policy-permitted removals.
///
/// This does not apply the proposal or invoke garbage collection.
pub(crate) fn plan(root: &Path) -> Result<RetentionPlan> {
    let mut history = state::optional::<BTreeMap<String, VerifiedGeneration>>(
        &root.join("maintenance/verified-generations.json"),
    )?
    .unwrap_or_default();

    let mut available = BTreeMap::new();
    for (key, entry) in history {
        if !pruned(root, &entry.release)? {
            available.insert(key, entry);
        }
    }
    history = available;

    let now = state::now();
    for (key, entry) in &history {
        validate_entry(key, entry.first_verified_at, now)?;
    }

    let directory = root.join("transactions");
    if directory.try_exists()? {
        for entry in fs::read_dir(directory)? {
            let p = entry?.path().join("status.json");
            let record: Record = state::read(&p)?;
            if record.progress.phase != Phase::Complete || pruned(root, &record.intent.release)? {
                continue;
            }

            let r = Release::load(record.intent.release.as_path())?;
            if record.progress.host_running.as_ref() != Some(&r.manifest.host) {
                continue;
            }

            let stamp = record
                .progress
                .generation_verified_at
                .or(record.progress.verified_at)
                .context("complete transaction has no verification timestamp")?;
            ensure!(
                stamp.is_finite() && stamp > 0.0 && stamp <= now + 60.0,
                "invalid verification timestamp"
            );

            let key = state::release_key(&r)?;
            if history
                .get(&key)
                .is_none_or(|e| stamp < e.first_verified_at)
            {
                history.insert(
                    key,
                    VerifiedGeneration {
                        release: record.intent.release,
                        first_verified_at: stamp,
                    },
                );
            }
        }
    }

    let mut order: Vec<_> = history.keys().cloned().collect();
    order.sort_by(|a, b| {
        history[b]
            .first_verified_at
            .total_cmp(&history[a].first_verified_at)
            .then(b.cmp(a))
    });

    let mut keep: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for key in order.iter().take(2) {
        keep.entry(key.clone()).or_default().push("newest-two");
    }
    if let Some(anchor) = order
        .iter()
        .find(|k| history[*k].first_verified_at <= now - 7.0 * 86400.0)
        .or_else(|| order.last())
    {
        keep.entry(anchor.clone()).or_default().push(
            if history[anchor].first_verified_at <= now - 7.0 * 86400.0 {
                "weekly-anchor"
            } else {
                "oldest-verified-fallback"
            },
        );
        if let Some(successor) = order
            .iter()
            .filter(|k| history[*k].first_verified_at > history[anchor].first_verified_at)
            .min_by(|a, b| {
                history[*a]
                    .first_verified_at
                    .total_cmp(&history[*b].first_verified_at)
                    .then(a.cmp(b))
            })
        {
            keep.entry(successor.clone())
                .or_default()
                .push("aging-weekly-successor");
        }
    }

    let selection: Option<crate::model::Selection> = state::optional(&root.join("selection.json"))?;
    let current = state::host()?;
    let mut retained = Vec::new();
    let mut candidates = Vec::new();
    for (key, entry) in &history {
        let r = Release::load(entry.release.as_path())?;
        let mut reasons = keep.get(key).cloned().unwrap_or_default();
        if r.manifest.host == current {
            reasons.push("running-host");
        }
        if selection
            .as_ref()
            .is_some_and(|s| s.release == entry.release || s.previous == entry.release)
        {
            reasons.push("selected-or-rollback");
        }

        if !reasons.is_empty() {
            retained.push(KeptRelease {
                key: key.clone(),
                release: entry.release.clone(),
                first_verified_at: entry.first_verified_at,
                reasons: reasons.into_iter().map(str::to_owned).collect(),
            });
        } else {
            candidates.push(PruneCandidate {
                key: key.clone(),
                release: entry.release.clone(),
                requires_existing_prune_blocker_checks: true,
            });
        }
    }

    Ok(RetentionPlan {
        schema: "airlock.dom0-retention-plan.v1",
        authority: "planning-only",
        keep_generations: retained,
        prune_candidates: candidates,
    })
}

#[test]
fn history_rejects_invalid_keys_and_verification_times() {
    let key = "a".repeat(64);
    assert!(validate_entry(&key, 160.0, 100.0).is_ok());
    assert!(validate_entry(&key.to_uppercase(), 100.0, 100.0).is_err());
    for invalid in [0.0, f64::NAN, 160.1] {
        assert!(validate_entry(&key, invalid, 100.0).is_err());
    }
}
