//! Builder bases own reusable package bytes while private overlays can reference them.
//! Only temporary admission pins are released here. Existing generation tracing, explicit
//! retention, running references and stopped-VM predecessor handoff still govern collection.

use super::{
    builder,
    fs::*,
    generations,
    records::{self, manifest::GenerationManifest},
};
use airlock_deployment_core::retention::{ProtectedGenerations, Protection};
use airlock_nix_core::{
    build_cache::{
        BuildPublicationReceipt, BuilderDescriptor, BuilderSeed, BuilderSeedProvenance,
        BuilderSeedSchema, DOMAIN,
    },
    identity::{FileHash, GenerationId},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};

/// Counts and coordinates from the scratch-admission retention pass.
#[derive(serde::Deserialize, serde::Serialize)]
pub struct ReleasedBuildCache {
    /// Automatically pinned generations released for later collection.
    released_admission_generations: Vec<airlock_nix_core::identity::GenerationId>,
    /// Generations whose existing protections kept their pins.
    kept_admission_generations: usize,
}

/// Release original scratch-admission pins only after the coordinator ends their ownership.
/// The caller holds the machine lock; pool exclusion covers observation and pin changes.
pub fn release(protections: Vec<Protection>) -> Result<ReleasedBuildCache> {
    let root = Path::new(super::host::POOL);
    ensure_pool(root)?;
    let _lock = PoolLock::acquire(&root.join("admission.lock"))?;
    let protected = ProtectedGenerations::new(protections).context("invalid build protections")?;
    let domain = super::runtime_namespace(DOMAIN);
    let mut released = Vec::new();
    let mut kept = 0;
    for directory in children(&root.join("domains").join(&domain).join("generations"))? {
        let path = directory.join("manifest.json");
        pool_path(root, &path)?;
        if !path.try_exists()? {
            continue;
        }
        let manifest: GenerationManifest = read(&path)?;
        if !records::checked_commit(root, &manifest)? {
            continue;
        }
        let generation = manifest.generation.get();
        ensure!(
            manifest.domain == domain && path == records::manifest_path(root, &domain, generation)?,
            "build admission generation differs"
        );
        let (candidate, pin) = manifest.retention_candidate()?;
        if let Some(request) = protected.release(candidate, pin) {
            generations::retention(root, request.domain(), request.generation(), false)?;
            released.push(manifest.generation);
        } else {
            kept += 1;
        }
    }
    Ok(ReleasedBuildCache {
        released_admission_generations: released,
        kept_admission_generations: kept,
    })
}

/// Original seed inputs summarized without listing individual store roots.
#[derive(Serialize)]
struct SeedInputsSummary {
    /// Count of exact roots checked in the seed registration.
    root_count: usize,
    /// Source and dependency identities measured for the seed.
    #[serde(flatten)]
    provenance: BuilderSeedProvenance,
    /// Remaining source diagnostics from the seed.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

/// Immutable seed accounting attached to a builder's current base.
#[derive(Serialize)]
struct SeedSummary {
    /// Seed record version from the image derivation.
    schema: BuilderSeedSchema,
    /// Original inputs with their roots summarized.
    inputs: SeedInputsSummary,
    /// Digest of the original image seed registration.
    registration_sha256: FileHash,
    /// Logical bytes in the original complete builder base.
    builder_nar_bytes: u64,
    /// Logical bytes in the runtime closure.
    runtime_nar_bytes: u64,
    /// Logical bytes attributable only to build inputs.
    build_only_nar_bytes: u64,
    /// Additional image metadata captured in the seed record.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl From<BuilderSeed> for SeedSummary {
    fn from(seed: BuilderSeed) -> Self {
        let mut details = seed.inputs.details;
        details.remove("root_count");
        Self {
            schema: seed.schema,
            inputs: SeedInputsSummary {
                root_count: seed.inputs.roots.len(),
                provenance: seed.inputs.provenance,
                details,
            },
            registration_sha256: seed.registration_sha256,
            builder_nar_bytes: seed.builder_nar_bytes,
            runtime_nar_bytes: seed.runtime_nar_bytes,
            build_only_nar_bytes: seed.build_only_nar_bytes,
            details: seed.details,
        }
    }
}

#[derive(Serialize)]
pub(super) struct BaseSummary {
    /// Persistent consumers with independent handoff pins.
    consumers: std::collections::BTreeSet<airlock_nix_core::builder_store::Role>,
    /// Committed shared generation.
    generation: GenerationId,
    /// Number of objects in the builder registration.
    object_count: usize,
    /// Logical NAR bytes across the entire shared base.
    nar_bytes: u64,
    /// Digest of the current checked registration.
    registration_sha256: FileHash,
    /// Original seed accounting, if available.
    image_seed: Option<SeedSummary>,
    /// Description of protections applying to the builder's generations.
    retention: &'static str,
}

/// Images without a builder omit the shared base.
pub(super) type CacheSummary = Option<BaseSummary>;

/// Report the shared registration once, independently of the overlay count.
pub(super) fn summary(root: &Path) -> Result<CacheSummary> {
    let path = builder::descriptor_path(root);
    if !path.try_exists()? {
        return Ok(None);
    }
    pool_path(root, &path)?;
    let descriptor: BuilderDescriptor = read(&path)?;
    descriptor.identity.check()?;
    let domain = descriptor.identity.domain.as_str();
    let generation = descriptor.identity.generation.get();
    let manifest = records::load_generation(root, domain, generation)?;
    ensure!(
        manifest.details.builder.as_ref() == Some(&descriptor),
        "builder status descriptor differs"
    );
    let directory = records::manifest_path(root, domain, generation)?;
    let registration = directory
        .parent()
        .context("missing builder directory")?
        .join("registration");
    pool_path(root, &registration)?;
    ensure!(
        descriptor.identity.registration_sha256.as_str() == hash(&registration)?,
        "builder registration changed"
    );
    let entries = crate::registration::parse(&fs::read_to_string(&registration)?)?;
    let nar_bytes = entries.values().try_fold(0u64, |sum, entry| {
        sum.checked_add(entry.nar_size())
            .context("builder NAR accounting overflow")
    })?;
    Ok(Some(BaseSummary {
        consumers: descriptor.consumers,
        generation: descriptor.identity.generation,
        object_count: entries.len(),
        nar_bytes,
        registration_sha256: descriptor.identity.registration_sha256,
        image_seed: manifest.details.build_seed.map(SeedSummary::from),
        retention: "current base and persistent private-overlay dependencies; predecessor views until stopped handoff",
    }))
}

/// Reuse only a committed publication whose exact admission and current builder
/// descriptor still exist. Machine exclusion precedes this pool lock. Missing
/// or superseded evidence is a cache miss; corrupt retained evidence is an error.
/// Filesystem reads and checksum validation remain trusted storage adapters;
/// fresh source authorization is required by the coordinator before this call.
pub fn completed(
    request: &airlock_nix_core::build_cache::Request,
    receipt: &BuildPublicationReceipt,
) -> Result<bool> {
    completed_at(Path::new(super::host::POOL), request, receipt)
}

/// The same storage check with an explicit physical pool for offline validation.
pub(super) fn completed_at(
    root: &Path,
    request: &airlock_nix_core::build_cache::Request,
    receipt: &BuildPublicationReceipt,
) -> Result<bool> {
    let _lock = PoolLock::acquire(&root.join("admission.lock"))?;
    let admitted = &receipt.admission;
    admitted.check_transfer(
        &DOMAIN.parse()?,
        &airlock_nix_core::identity::SourceIdentity {
            revision: request.revision.clone(),
            lock_hash: request.lock_hash.clone(),
        },
    )?;
    ensure!(
        admitted.system == request.derivation,
        "publication result differs from its recipe"
    );
    let namespace = super::runtime_namespace(DOMAIN);
    let path = records::manifest_path(root, &namespace, admitted.generation.get())?;
    ensure!(
        path == admitted.manifest,
        "publication manifest identity differs"
    );
    if !path.try_exists()? {
        return Ok(false);
    }
    let manifest = records::load_generation(root, &namespace, admitted.generation.get())?;
    ensure!(
        manifest.system == request.derivation
            && receipt
                .build_publication
                .matches(&request.fingerprint()?, &request.result),
        "committed publication binding differs"
    );
    request.check_registration(&fs::read_to_string(
        path.parent()
            .context("missing publication directory")?
            .join("registration"),
    )?)?;
    super::views::verified_attachment(root, &manifest.store.binding)?;
    let published = &receipt.build_publication.base;
    let descriptor = builder::descriptor_path(root);
    if !descriptor.try_exists()? {
        return Ok(false);
    }
    pool_path(root, &descriptor)?;
    let current: BuilderDescriptor = read(&descriptor)?;
    current.identity.check()?;
    if &current != published {
        return Ok(false);
    }
    let domain = current.identity.domain.as_str();
    let generation = current.identity.generation.get();
    let builder = records::load_generation(root, domain, generation)?;
    let registration = records::manifest_path(root, domain, generation)?
        .parent()
        .context("missing builder directory")?
        .join("registration");
    ensure!(
        hash(&registration)? == current.identity.registration_sha256.as_str(),
        "builder registration checksum differs"
    );
    builder::verify_base(root, &builder, &current)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{BuilderSeed, SeedSummary};
    use anyhow::Result;
    use serde_json::{Value, json};

    /// The seed attachment exposes the verified root count and retains unrelated diagnostics.
    #[test]
    fn seed_summary_preserves_diagnostics_with_authoritative_root_count() -> Result<()> {
        let mut expected = json!({
            "schema": "airlock.build-seed.v1",
            "registration_sha256": "a".repeat(64),
            "builder_nar_bytes": 70,
            "runtime_nar_bytes": 40,
            "build_only_nar_bytes": 30,
            "inputs": {
                "roots": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-package"],
                "root_count": 9,
                "source": {"label": "fixture"}
            },
            "seed_metadata": ["retained"]
        });
        let seed: BuilderSeed = serde_json::from_value(expected.clone())?;
        let inputs = expected["inputs"].as_object_mut().unwrap();
        inputs.remove("roots");
        inputs.insert("root_count".into(), Value::from(1));
        assert_eq!(serde_json::to_value(SeedSummary::from(seed))?, expected);
        Ok(())
    }
}
