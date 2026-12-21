//! Committed generations select software views; running references pin physical storage.
//! A transaction must commit before its generation or current pointer becomes usable.

use super::{fs::*, root, views};
use airlock_deployment_core::storage::generation::{self, Document, Journal, Mode, Step};
use airlock_nix_core::identity::GenerationId;
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(super) mod manifest;

pub(super) mod running;

pub(super) mod transaction;

use manifest::{GenerationManifest, GenerationRoot, Status};
use running::RunningRef;
use serde::{Deserialize, Serialize};

pub(super) fn manifest_path(root: &Path, domain: &str, generation: u64) -> Result<PathBuf> {
    ensure!(generation > 0, "generation must be positive");
    Ok(root
        .join("domains")
        .join(component(domain)?)
        .join("generations")
        .join(generation.to_string())
        .join("manifest.json"))
}

mod publication;

mod recovery;

pub(super) use recovery::GenerationRecovery;

pub(super) use publication::GenerationPublication;

/// Match the typed manifest to the exact committed transaction that owns it.
pub(super) fn checked_commit(root: &Path, manifest: &GenerationManifest) -> Result<bool> {
    if manifest.status != Status::Committed {
        return Ok(false);
    }
    let id = component(&manifest.transaction)?;
    let path = root.join("transactions").join(format!("{id}.json"));
    pool_path(root, &path)?;
    if !path.try_exists()? {
        return Ok(false);
    }
    let tx = transaction::PoolTransaction::read(root, &path)?;
    let domain = &manifest.domain;
    let generation = manifest.generation.get();
    tx.check_generation(id, domain, generation)?;
    let expected = manifest_path(root, domain, generation)?;
    if generation::decide(
        tx.status.into(),
        manifest.status.into(),
        Mode::Publish,
        false,
        false,
    ) != Some(Step::Published)
    {
        return Ok(false);
    }
    check_location(root, &expected, &tx, manifest)?;
    Ok(true)
}

fn check_location(
    root: &Path,
    expected: &Path,
    tx: &transaction::PoolTransaction,
    manifest: &GenerationManifest,
) -> Result<()> {
    // Image seeds record installed paths even while validated in a build directory.
    // Their transaction and canonical view must agree on that installed pool.
    let declared = tx.manifest()?;
    let logical = declared
        .ancestors()
        .nth(5)
        .context("invalid transaction manifest path")?;
    ensure!(
        declared.is_absolute()
            && !declared
                .components()
                .any(|c| c == std::path::Component::ParentDir)
            && declared == logical.join(expected.strip_prefix(root)?)
            && manifest
                .store
                .binding
                .canonical_blob_map
                .starts_with(logical.join(super::views::BY_CLOSURE)),
        "transaction names another generation manifest"
    );
    Ok(())
}

/// Read a committed manifest for a caller using the typed storage record.
pub(super) fn load_generation(
    root: &Path,
    domain: &str,
    generation: u64,
) -> Result<GenerationManifest> {
    let path = manifest_path(root, domain, generation)?;
    pool_path(root, &path)?;
    let manifest = read(&path)?;
    validate_generation(root, domain, generation, &manifest)?;
    Ok(manifest)
}

fn validate_generation(
    root: &Path,
    domain: &str,
    generation: u64,
    manifest: &GenerationManifest,
) -> Result<()> {
    ensure!(
        manifest.domain == domain
            && manifest.generation.get() == generation
            && checked_commit(root, manifest)?,
        "generation identity is not committed"
    );
    Ok(())
}

pub(super) fn current(root: &Path, domain: &str) -> Result<Option<u64>> {
    let path = root
        .join("domains")
        .join(component(domain)?)
        .join("current");
    pool_path(root, path.parent().context("missing domain directory")?)?;
    let target = match fs::read_link(path) {
        Ok(target) => target,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("cannot read current selection symlink"),
    };
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid current generation link")?;
    let generation: u64 = name.parse()?;
    ensure!(
        generation > 0 && target == Path::new(&format!("generations/{generation}")),
        "invalid current generation link"
    );
    Ok(Some(generation))
}

pub(super) fn next(root: &Path, domain: &str) -> Result<u64> {
    let directory = root.join("domains").join(component(domain)?);
    pool_path(root, &directory)?;
    let mut maximum = 0;
    for subdir in ["generations", "retired-generations"] {
        for path in children(&directory.join(subdir))? {
            let name = if subdir == "generations" {
                path.file_name()
            } else {
                path.file_stem()
            };
            if let Some(number) = name
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u64>().ok())
            {
                maximum = maximum.max(number);
            }
        }
    }
    // A failed admission can lose its directory during recovery. Its durable
    // transaction still reserves the issued identity, including aborted work.
    for path in children(&root.join("transactions"))? {
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let tx = transaction::PoolTransaction::read(root, &path)?;
        if tx.domain.as_deref() == Some(domain)
            && let Some(generation) = tx.generation
        {
            maximum = maximum.max(generation.get());
        }
    }
    maximum.checked_add(1).context("generation ids exhausted")
}

#[derive(Deserialize, Serialize)]
enum RetirementSchema {
    /// Durable record reserving a generation number after retirement or removal.
    #[serde(rename = "airlock.closure-store.generation-retirement.v1")]
    V1,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum RetirementStatus {
    /// Retirement was recorded before changing the generation's retention and selection.
    Retiring,
    /// The explicit retirement operation completed.
    Retired,
    /// Maintenance reserved the identity before deleting an unneeded generation.
    Discarded,
}

/// Durable identity and outcome shared by explicit retirement and maintenance.
#[derive(Deserialize, Serialize)]
pub(super) struct RetirementReceipt {
    /// Format common to explicit retirement and discarded admissions.
    schema: RetirementSchema,
    /// Phase used to resume an interrupted operation.
    pub(super) status: RetirementStatus,
    /// Pool namespace of the generation.
    domain: String,
    /// Issued number which must not be reused.
    generation: GenerationId,
    /// Paths and observations recorded for retirement or discard.
    #[serde(flatten)]
    pub(super) evidence: RetirementEvidence,
}

/// Diagnostic observations recorded alongside the durable retirement state.
#[derive(Default, Deserialize, Serialize)]
pub(super) struct RetirementEvidence {
    /// Pool containing the generation selected for retirement.
    #[serde(
        default,
        deserialize_with = "manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) pool_root: Option<Option<PathBuf>>,
    /// Manifest present before explicit retirement.
    #[serde(
        default,
        deserialize_with = "manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) manifest: Option<Option<PathBuf>>,
    /// Cause of an admission discard.
    #[serde(
        default,
        deserialize_with = "manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) reason: Option<Option<String>>,
    /// Time at which a discarded admission was recorded.
    #[serde(
        default,
        deserialize_with = "manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) discarded_at: Option<Option<String>>,
}

impl RetirementReceipt {
    /// Take the scope from the caller's validated generation path.
    pub(super) fn new(
        status: RetirementStatus,
        domain: &str,
        generation: u64,
        evidence: RetirementEvidence,
    ) -> Result<Self> {
        Ok(Self {
            schema: RetirementSchema::V1,
            status,
            domain: component(domain)?.to_owned(),
            generation: generation.try_into()?,
            evidence,
        })
    }
}

/// Read prior evidence only from its exact generation and independently checked pool path.
pub(super) fn retirement(
    root: &Path,
    domain: &str,
    generation: u64,
) -> Result<(PathBuf, Option<RetirementReceipt>)> {
    let path = root
        .join("domains")
        .join(component(domain)?)
        .join("retired-generations")
        .join(format!("{generation}.json"));
    pool_path(root, &path)?;
    let prior: Option<RetirementReceipt> = path.try_exists()?.then(|| read(&path)).transpose()?;
    if let Some(prior) = &prior {
        ensure!(
            prior.domain == domain && prior.generation.get() == generation,
            "retirement receipt belongs to another generation"
        );
    }
    Ok((path, prior))
}

pub(super) fn forget(root: &Path, domain: &str, generation: u64, reason: &str) -> Result<()> {
    let path = manifest_path(root, domain, generation)?;
    let (receipt, prior) = retirement(root, domain, generation)?;
    if prior.is_none() {
        let evidence = RetirementEvidence {
            reason: Some(Some(reason.to_owned())),
            discarded_at: Some(Some(now())),
            ..RetirementEvidence::default()
        };
        write(
            &receipt,
            &RetirementReceipt::new(RetirementStatus::Discarded, domain, generation, evidence)?,
            0o644,
        )?;
    }

    let parent = path.parent().context("missing generation directory")?;
    pool_path(root, parent)?;
    remove(parent)?;
    sync_dir(parent.parent().context("missing generations directory")?)
}

pub(super) fn select(root: &Path, domain: &str, selected: u64) -> Result<Option<u64>> {
    load_generation(root, domain, selected)?;
    let directory = root.join("domains").join(component(domain)?);
    airlock_fs::replace_symlink_with(
        &directory.join("current"),
        Path::new(&format!("generations/{selected}")),
        airlock_fs::ParentSymlinks::Reject,
        || failpoint("switch-before-current-replace").map_err(std::io::Error::other),
        || failpoint("switch-before-current-sync").map_err(std::io::Error::other),
    )?;
    failpoint("switch-after-current-replace")?;
    let observed = current(root, domain)?;
    ensure!(
        generation::selected(selected, observed),
        "current generation does not match selection"
    );
    Ok(observed)
}

/// Authenticate the retained disk represented by this generation's root selection.
pub(super) fn verified_root_image(
    root: &Path,
    selection: Option<&GenerationRoot>,
) -> Result<Option<PathBuf>> {
    let Some(selection) = selection else {
        return Ok(None);
    };
    let Some(descriptor) = selection.artifact() else {
        ensure!(
            selection.source.as_deref().unwrap_or("").is_empty(),
            "generation root source has no artifact"
        );
        return Ok(None);
    };
    Ok(Some(
        root::reusable(root, descriptor)?.context("generation root artifact missing")?,
    ))
}

pub(super) fn running_path(
    root: &Path,
    domain: &str,
    generation: u64,
    volume: &str,
) -> Result<PathBuf> {
    ensure!(generation > 0, "generation must be positive");
    Ok(root
        .join("running")
        .join(component(domain)?)
        .join(generation.to_string())
        .join(format!("{}.json", component(volume)?)))
}

/// Result of updating one exact running storage reference.
#[derive(Serialize)]
pub(super) struct RunningReceipt<'a> {
    // Wire version for running reference replies.
    schema: &'static str,
    // Store whose reference directory was updated.
    pool_root: &'a Path,
    // Domain storage namespace.
    domain: &'a str,
    // Generation whose physical storage is pinned or released.
    generation: u64,
    // Volume whose current reference was updated.
    volume: &'a str,
    // Action-specific outcome and evidence.
    #[serde(flatten)]
    outcome: RunningOutcome,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum RunningOutcome {
    Running {
        // Manifest bound to the published physical reference.
        manifest: PathBuf,
    },
    Cleared {
        // Whether a reference existed and was removed.
        removed: bool,
    },
}

pub(super) fn running<'a>(
    root: &'a Path,
    domain: &'a str,
    selected: u64,
    volume: &'a str,
    mark: bool,
) -> Result<RunningReceipt<'a>> {
    let path = running_path(root, domain, selected, volume)?;
    pool_path(root, &path)?;
    let receipt = |outcome| RunningReceipt {
        schema: "airlock.closure-store.running-ref.v1",
        pool_root: root,
        domain,
        generation: selected,
        volume,
        outcome,
    };
    if !mark {
        let removed = path.try_exists()? || path.is_symlink();
        remove(&path)?;
        if removed {
            let parent = path.parent().context("missing reference parent")?;
            let _ = fs::remove_dir(parent);
            let _ = fs::remove_dir(parent.parent().context("missing domain parent")?);
        }
        return Ok(receipt(RunningOutcome::Cleared { removed }));
    }
    let manifest = load_generation(root, domain, selected)?;
    let binding = manifest.store.binding;
    let checked_map = views::verified_attachment(root, &binding)?;
    let references = checked_map.references(&format!("running:{domain}:{selected}:{volume}"))?;
    let manifest_path = manifest_path(root, domain, selected)?;
    let mut pin = RunningRef::new(
        domain,
        selected,
        volume,
        manifest_path.clone(),
        manifest
            .store
            .closure_hash
            .context("missing closure hash")?,
        references,
    )?;
    pin.blob_map = Some(binding.canonical_blob_map);
    pin.started_at = Some(now());
    write(&path, &pin, 0o644)?;
    Ok(receipt(RunningOutcome::Running {
        manifest: manifest_path,
    }))
}

pub(super) fn manifests(root: &Path) -> Result<Vec<PathBuf>> {
    let mut output = Vec::new();
    for domain in children(&root.join("domains"))? {
        pool_path(root, &domain.join("generations"))?;
        for generation in children(&domain.join("generations"))? {
            let path = generation.join("manifest.json");
            pool_path(root, &path)?;
            if path.try_exists()? {
                output.push(path);
            }
        }
    }
    Ok(output)
}

pub(super) fn running_refs(root: &Path) -> Result<Vec<(PathBuf, RunningRef)>> {
    let mut output = Vec::new();
    for domain in children(&root.join("running"))? {
        pool_path(root, &domain)?;
        for generation in children(&domain)? {
            pool_path(root, &generation)?;
            for path in children(&generation)? {
                if path.extension().is_some_and(|s| s == "json") {
                    let pin = RunningRef::read(root, &path)?;
                    output.push((path, pin));
                }
            }
        }
    }
    Ok(output)
}
