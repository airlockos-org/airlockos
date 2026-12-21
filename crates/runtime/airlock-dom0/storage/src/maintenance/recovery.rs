//! Reconcile journals first. Only confirmed aborted admissions can lose their
//! incomplete generations, and current or running ones always retain protection.
use super::inventory::transactions;
use crate::{
    fs::*,
    records::{
        self,
        manifest::{GenerationManifest, Status as ManifestStatus},
        transaction::Status as TransactionStatus,
    },
    relocation, runtime, segments,
};
use airlock_deployment_core::retention::runtime::Context as ReleaseContext;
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
    /// Open segments sealed after their owning transaction aborted.
    sealed_aborted_segments: Vec<String>,
    /// Objects whose published fragment metadata was reconciled.
    reconciled_objects: Vec<String>,
    /// Canonical view maps refreshed after repair.
    refreshed_blob_maps: Vec<PathBuf>,
}

/// An uncommitted directory may predate its manifest. Once present, the manifest
/// must identify this exact abandoned admission before recovery can remove it.
fn incomplete_generation<'a>(
    root: &Path,
    domain: &'a Path,
    path: &Path,
    protected: &BTreeSet<(String, u64)>,
    aborted_ids: &BTreeSet<String>,
) -> Result<Option<(&'a str, u64)>> {
    let manifest_path = path.join("manifest.json");
    let manifest = if manifest_path.try_exists()? {
        let manifest: GenerationManifest = read(&manifest_path)?;
        if records::checked_commit(root, &manifest)? {
            return Ok(None);
        }
        Some(manifest)
    } else {
        None
    };
    let name = domain
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid generation domain")?;
    let generation = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid generation id")?
        .parse()?;
    ensure!(
        !protected.contains(&(name.to_owned(), generation)),
        "recovery cannot discard a selected or running generation"
    );
    if let Some(manifest) = &manifest {
        ensure!(
            manifest.status == ManifestStatus::Prepared
                && manifest.domain == name
                && manifest.generation.get() == generation
                && aborted_ids.contains(&manifest.transaction),
            "damaged generation is not an unfinished admission"
        );
    }
    Ok(Some((name, generation)))
}

struct Reconciled {
    // Both previously and newly aborted admissions can require cleanup.
    aborted_ids: BTreeSet<String>,
    // Journals newly transitioned to aborted.
    aborted: Vec<PathBuf>,
    // Prepared manifests backed by a committed journal.
    finalized: Vec<PathBuf>,
}

pub(super) fn recover(root: &Path) -> Result<RecoveryReport> {
    let protected = protected_generations(root)?;
    let journal = reconcile_transactions(root)?;
    for path in children(&root.join("tmp"))? {
        remove(&path)?;
    }
    let removed_runtime = release_runtime(root)?;
    let sealed = seal_aborted(root, &journal.aborted_ids)?;
    let removed = remove_incomplete(root, &protected, &journal.aborted_ids)?;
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
        sealed_aborted_segments: sealed,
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

fn reconcile_transactions(root: &Path) -> Result<Reconciled> {
    // Validate every journal before changing the first one.
    let transactions = transactions(root)?.collect::<Result<Vec<_>>>()?;
    let mut aborted = Vec::new();
    let mut finalized = Vec::new();
    let mut aborted_ids = BTreeSet::new();
    for (path, mut tx) in transactions {
        if tx.status == TransactionStatus::Committed {
            if let Some(path) = tx.manifest.as_deref() {
                pool_path(root, path)?;
                if path.try_exists()? {
                    let mut manifest: GenerationManifest = read(path)?;
                    tx.check_generation(
                        &manifest.transaction,
                        &manifest.domain,
                        manifest.generation.get(),
                    )?;
                    if manifest.status == ManifestStatus::Prepared {
                        manifest.status = ManifestStatus::Committed;
                        ensure!(
                            records::checked_commit(root, &manifest)?,
                            "recovery transaction is not committed"
                        );
                        manifest.recovered_at = Some(now());
                        write(path, &manifest, 0o644)?;
                        finalized.push(path.to_path_buf());
                    }
                }
            }
        } else {
            aborted_ids.insert(tx.id.clone());
            if tx.status == TransactionStatus::Preparing {
                tx.abort()?;
                write(&path, &tx, 0o644)?;
                aborted.push(path);
            }
        }
    }
    Ok(Reconciled {
        aborted_ids,
        aborted,
        finalized,
    })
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

fn seal_aborted(root: &Path, aborted_ids: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut sealed = Vec::new();
    for id in segments::ids(root)? {
        let value = segments::SegmentRecord::load(root, &id)?;
        if !value.header.sealed
            && let Some(transaction) = value.details.created_by_transaction
            && aborted_ids.contains(&transaction)
        {
            let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
            segments::seal(
                root,
                &id,
                &transaction,
                "recovery-after-aborted-transaction",
            )?;
            sealed.push(id);
        }
    }

    Ok(sealed)
}

fn remove_incomplete(
    root: &Path,
    protected: &BTreeSet<(String, u64)>,
    aborted_ids: &BTreeSet<String>,
) -> Result<Vec<PathBuf>> {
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
        for path in children(&domain.join("generations"))? {
            pool_path(root, &path)?;
            if let Some((name, generation)) =
                incomplete_generation(root, &domain, &path, protected, aborted_ids)?
            {
                records::forget(root, name, generation, "incomplete-admission")?;
                removed.push(path);
            }
        }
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
