//! Reconcile journals first. Only confirmed aborted admissions can lose their
//! incomplete generations, and current or running ones always retain protection.
use super::inventory::transactions;
use crate::{
    fs::*,
    records::{self, GenerationRecovery, transaction::Status as TransactionStatus},
    relocation, runtime, segments,
};
use airlock_deployment_core::retention::runtime::Context as ReleaseContext;
use airlock_deployment_core::storage::generation::Step;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// State repaired or discarded by one recovery pass.
#[derive(Serialize)]
pub(crate) struct RecoveryReport {
    /// Version of the recovery report.
    schema: &'static str,
    /// Successful completion of the pass.
    status: &'static str,
    /// Pool inspected and repaired.
    pool_root: PathBuf,
    /// Preparing transactions marked aborted.
    aborted_transactions: Vec<PathBuf>,
    /// Prepared manifests finalized from committed transactions.
    finalized_generations: Vec<PathBuf>,
    /// Unprotected generation directories discarded after incomplete admission.
    removed_incomplete_generations: Vec<PathBuf>,
    /// Runtime references released after reconciling attachment state.
    removed_runtime_refs: Vec<PathBuf>,
    /// Completed seals and bytes preserved outside the published membership.
    #[serde(flatten)]
    segments: segments::SegmentRecovery,
    /// Objects whose published fragment metadata was reconciled.
    reconciled_objects: Vec<String>,
    /// Canonical view maps refreshed after repair.
    refreshed_blob_maps: Vec<PathBuf>,
}

#[derive(Default)]
struct Reconciled {
    // Exact directories with a durable cancellation and no protection.
    discard: Vec<(String, u64, PathBuf)>,
    // Both previously and newly aborted admissions can require cleanup.
    aborted_ids: BTreeSet<String>,
    // Journals newly transitioned to aborted.
    aborted: Vec<PathBuf>,
    // Prepared manifests backed by a committed journal.
    finalized: Vec<PathBuf>,
}

pub(super) fn recover(root: &Path) -> Result<RecoveryReport> {
    let protected = protected_generations(root)?;
    let journal = reconcile_transactions(root, &protected)?;
    for path in children(&root.join("tmp"))? {
        remove(&path)?;
    }
    let removed_runtime = release_runtime(root)?;
    let segments = segments::recover_segments(root, &journal.aborted_ids)?;
    let removed = remove_incomplete(root, journal.discard)?;
    let reconciled = reconcile_fragments(root)?;
    let refreshed = relocation::refresh_maps(root)?;
    Ok(RecoveryReport {
        schema: "airlock.closure-store.recovery.v1",
        status: "passed",
        pool_root: root.to_path_buf(),
        aborted_transactions: journal.aborted,
        finalized_generations: journal.finalized,
        removed_incomplete_generations: removed,
        removed_runtime_refs: removed_runtime,
        segments,
        reconciled_objects: reconciled,
        refreshed_blob_maps: refreshed,
    })
}

fn protected_generations(root: &Path) -> Result<BTreeSet<(String, u64)>> {
    let mut protected: BTreeSet<(String, u64)> = records::running_refs(root)?
        .into_iter()
        .map(|(_, value)| (value.domain, value.generation.get()))
        .collect();
    for domain in children(&root.join("domains"))? {
        pool_path(root, &domain)?;
        let name = domain
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid domain directory")?;
        if let Some(generation) = records::current(root, name)? {
            protected.insert((name.to_owned(), generation));
        }
    }

    Ok(protected)
}

fn reconcile_transactions(root: &Path, protected: &BTreeSet<(String, u64)>) -> Result<Reconciled> {
    // Read every owner and check the entire namespace before the first mutation.
    let mut owners = BTreeSet::new();
    let mut plans = Vec::new();
    for item in transactions(root)? {
        let (path, tx) = item?;
        let generation = if let (Some(domain), Some(number)) = (&tx.domain, tx.generation) {
            let key = (domain.clone(), number.get());
            let plan = GenerationRecovery::inspect(root, &tx, protected.contains(&key))?;
            ensure!(
                owners.insert(plan.directory()?.to_owned()),
                "duplicate generation owner"
            );
            Some(plan)
        } else {
            None
        };
        plans.push((path, tx, generation));
    }
    for domain in children(&root.join("domains"))? {
        let directory = domain.join("generations");
        pool_path(root, &directory)?;
        for path in children(&directory)? {
            ensure!(
                owners.contains(&path),
                "generation directory has no journal"
            );
        }
    }
    for (domain, number) in protected {
        let path = records::manifest_path(root, domain, *number)?;
        ensure!(
            owners.contains(path.parent().context("missing generation directory")?),
            "protected generation has no journal"
        );
    }

    let mut result = Reconciled::default();
    for (path, mut tx, generation) in plans {
        if let Some(mut plan) = generation {
            if plan.step() == Step::Abort {
                plan.cancel(&path, &mut tx)?;
                result.aborted.push(path.clone());
            }
            match plan.step() {
                Step::Discard => {
                    let directory = plan.directory()?;
                    if directory.try_exists()? {
                        result.discard.push((
                            tx.domain.context("missing namespace")?,
                            tx.generation.context("missing generation")?.get(),
                            directory.to_owned(),
                        ));
                    }
                }
                Step::Published | Step::Finalize => {
                    if let Some(manifest) = plan.finish(root, &path, &mut tx)? {
                        result.finalized.push(manifest);
                    }
                }
                Step::Retired => {}
                _ => anyhow::bail!("invalid generation recovery step"),
            }
        } else if tx.status == TransactionStatus::Preparing {
            // Compaction has no generation or selection to recover.
            tx.abort()?;
            write(&path, &tx, 0o644)?;
            result.aborted.push(path);
        }
        if tx.status == TransactionStatus::Aborted {
            result.aborted_ids.insert(tx.id);
        }
    }
    Ok(result)
}

fn release_runtime(root: &Path) -> Result<Vec<PathBuf>> {
    let mut removed_runtime = Vec::new();
    for path in children(&root.join("runtime"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let reference = runtime::load(root, &path)?;
        if let Some(request) = runtime::observe(&reference.name).release(
            root.to_str().context("non-UTF-8 pool path")?.to_owned(),
            reference.phase,
            ReleaseContext::Reconciliation,
        ) {
            runtime::release(request)?;
            removed_runtime.push(path);
        }
    }

    Ok(removed_runtime)
}

fn remove_incomplete(root: &Path, discard: Vec<(String, u64, PathBuf)>) -> Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    for domain in children(&root.join("domains"))? {
        pool_path(root, &domain.join("generations"))?;
        for path in children(&domain)? {
            if path
                .file_name()
                .is_some_and(|s| s.to_string_lossy().starts_with(".current.tmp-"))
            {
                remove(&path)?;
            }
        }
    }
    for (name, number, path) in discard {
        records::forget(root, &name, number, "incomplete-admission")?;
        removed.push(path);
    }
    Ok(removed)
}

fn reconcile_fragments(root: &Path) -> Result<Vec<String>> {
    let mut reconciled = Vec::new();
    for path in children(&root.join("objects/blob-metadata"))? {
        if path.extension().is_none_or(|s| s != "json")
            || path.file_stem().is_some_and(|s| s == ".tar-eof")
        {
            continue;
        }
        let owner: segments::FragmentOwner = read(&path)?;
        let name = owner.name()?;
        ensure!(
            path == segments::object_metadata(root, name)?,
            "recovery object filename identity mismatch"
        );
        if relocation::reconcile(root, name)? {
            reconciled.push(name.to_owned());
        }
    }

    Ok(reconciled)
}
