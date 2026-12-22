//! Authenticate local closure inputs before handing them to the shared publication transaction.

use super::{Admission, AdmittedGeneration, PoolNamespace, storage_identity};
use crate::{admission, fs::*, records::manifest::GenerationRoot, root, segments};
use airlock_machine_core::model::{
    AdmissionTimings, GenerationApproval, GenerationMeasurements, StorageReceiptEvidence,
    VerificationEvidence, VerificationReport,
};
use airlock_nix_core::{admission::CheckStatus, configuration::CheckOutcome};
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeMap, path::Path, time::Instant};

fn verification(
    paths: &[String],
    mode: &str,
    recursive: bool,
) -> Result<VerificationReport<CheckOutcome>> {
    let summary = |status, reason: &str| VerificationReport {
        status,
        evidence: VerificationEvidence {
            mode: Some(Some(mode.into())),
            reason: Some(Some(reason.into())),
            ..VerificationEvidence::default()
        },
        diagnostics: Default::default(),
    };
    if paths.is_empty() {
        return Ok(summary(CheckOutcome::Passed, "no new objects"));
    }
    match mode {
        "none" => {
            return Ok(summary(CheckOutcome::Skipped, "verification disabled"));
        }
        "tree" => {
            return Ok(summary(
                CheckOutcome::Passed,
                "deterministic tree hashes computed during admission",
            ));
        }
        "nix-store" | "nix-store-trust" => {}
        _ => anyhow::bail!("unsupported verification mode"),
    }
    failpoint("verification-before-command")?;
    let (args, stdout) = crate::exec::image::verify(paths, recursive, mode == "nix-store")?;
    failpoint("verification-after-command")?;
    Ok(VerificationReport {
        status: CheckOutcome::Passed,
        evidence: VerificationEvidence {
            mode: Some(Some(mode.into())),
            command: Some(Some(args)),
            stdout: Some(Some(stdout)),
            stderr: Some(Some(String::new())),
            ..VerificationEvidence::default()
        },
        diagnostics: Default::default(),
    })
}

pub(crate) fn admit(args: &Admission<'_>) -> Result<AdmittedGeneration> {
    admit_paths(args, store_paths(args.source, args.system)?, None, None)
}

/// Registered local closures supply their validated inventory directly. Publish
/// registration and any host intent while the generation is still private.
pub(crate) fn admit_paths(
    args: &Admission<'_>,
    paths: Vec<String>,
    registration: Option<&str>,
    boot: Option<&crate::host::BootPlan>,
) -> Result<AdmittedGeneration> {
    let namespace = PoolNamespace::new(args.domain)?;
    let verified = verify(args, paths)?;
    let elapsed = verified.seconds;
    let published = publish(args, registration, boot, verified)?;
    receipt(args, namespace, published, elapsed)
}

/// Carry the exact reusable records counted by incremental verification into installation.
struct Verified {
    // Exact sorted membership checked before any root publication.
    paths: Vec<String>,
    // Mandatory system included in this inventory.
    system: airlock_nix_core::store_path::StorePath,
    // Contents reported to the caller and persisted in the generation.
    report: VerificationReport<CheckOutcome>,
    // Already checked objects, consumed once by the admission writer.
    cached: BTreeMap<String, segments::ObjectAdmission>,
    // Wall time including retained object checks.
    seconds: f64,
}

fn verify(args: &Admission<'_>, paths: Vec<String>) -> Result<Verified> {
    let started = Instant::now();
    let root = args.pool;
    ensure!(
        paths.windows(2).all(|pair| pair[0] < pair[1])
            && paths
                .binary_search_by(|item| item.as_str().cmp(args.system))
                .is_ok(),
        "local closure must be ordered, unique and include its system"
    );
    let system = args.system.parse()?;
    let mut cached = BTreeMap::new();
    let report = crate::progress::phase(
        &format!("{domain}: verifying objects", domain = args.domain),
        || {
            if args.verification != "incremental" {
                return verification(&[args.system.to_owned()], args.verification, true);
            }
            let mut additions = Vec::new();
            for path in &paths {
                match segments::reusable(root, path)? {
                    Some(record) => {
                        cached.insert(path.clone(), record);
                    }
                    None => additions.push(path.clone()),
                }
            }
            let mut result = verification(&additions, "nix-store", false)?;
            result.evidence.mode = Some(Some("incremental".into()));
            result.evidence.verified_objects = Some(Some(additions.len()));
            result.evidence.reused_objects = Some(Some(cached.len()));
            Ok(result)
        },
    )?;
    Ok(Verified {
        paths,
        system,
        report,
        cached,
        seconds: started.elapsed().as_secs_f64(),
    })
}

fn publish(
    args: &Admission<'_>,
    registration: Option<&str>,
    boot: Option<&crate::host::BootPlan>,
    verified: Verified,
) -> Result<admission::Published> {
    let root = args.pool;
    let artifact = if args.root_source.is_empty() {
        None
    } else {
        Some(root::admit(
            root,
            Path::new(args.root_source),
            args.physical,
        )?)
    };

    admission::Validated {
        domain: args.domain,
        system: verified.system,
        paths: verified.paths,
        root_source: args.root_source,
        artifact,
        kernel: args.kernel,
        source: args.source_identity,
        approval: GenerationApproval {
            approved_by: args.approved_by.into(),
            source: args.approval_source.into(),
            transport: None,
            diagnostics: Default::default(),
        },
        verification: verified.report,
        registration,
        target: args.segment_target,
        previous_index: args.previous_index,
        device: args.device,
        blob_device: args.blob_device,
        mountpoint: args.mountpoint,
        origin: admission::Origin::Local {
            physical: args.physical,
            boot,
            activate: args.activate,
            retain: args.retain,
            cached: verified.cached,
        },
    }
    .publish(root)
}

/// Report the committed manifest and the selection read back from the pool.
fn receipt(
    args: &Admission<'_>,
    namespace: PoolNamespace,
    published: admission::Published,
    verification_seconds: f64,
) -> Result<AdmittedGeneration> {
    let manifest = published.manifest;
    let identity = storage_identity(&manifest)?;
    let view = &manifest.store;
    let timings = AdmissionTimings {
        preparation: published.preparation,
        object_verification_seconds: verification_seconds,
        object_admission_seconds: published.object_seconds,
        view_preparation_seconds: published.view_seconds,
    };
    let canonical_view_image = view
        .canonical_image
        .clone()
        .context("missing canonical image")?;
    let metadata_image = view
        .metadata_image
        .clone()
        .context("missing metadata image")?;
    let blob_map = view.blob_map.clone().context("missing blob map")?;
    let blob_logical_size = view.blob_logical_size.context("missing blob size")?;
    let image = view.image.clone().context("missing generation image")?;
    let blob_volume = view.blob_volume.clone();

    let admitted = published.admitted;
    let reused = published.reused;
    let total = view
        .object_count
        .context("missing generation object count")?;
    let read_only = manifest.store.read_only;
    let admitted_count = admitted.len().try_into()?;
    let reused_count = reused.len().try_into()?;
    let evidence = StorageReceiptEvidence {
        view: (&manifest.store).into(),
        status: Some(CheckStatus::Passed),
        timings: Some(timings),
        previous_generation: Some(published.previous),
        current_generation: Some(published.current),
        activated: Some(published.activated),
        retained: Some(args.retain),
        verification: Some(manifest.details.verification),
        store: Some(manifest.store),
        admitted: Some(
            admitted
                .into_iter()
                .map(|object| object.into_observation())
                .collect(),
        ),
        reused: Some(
            reused
                .into_iter()
                .map(|object| object.into_observation())
                .collect(),
        ),
        canonical_view_image: Some(Some(canonical_view_image)),
    };

    Ok(crate::model::GenerationReceipt {
        schema: Some(airlock_nix_core::admission::GenerationReceiptSchema::Admission),
        domain: namespace,
        identity,
        manifest: published.path,
        metadata_image,
        blob_map,
        blob_logical_size,
        closure_hash: published.closure,
        approval_source: None,
        view_image: Some(image.clone()),
        image: Some(image),
        blob_volume,
        view_created: published.created,
        measurements: GenerationMeasurements {
            objects: crate::model::GenerationObjectCounts {
                objects_total: Some(Some(total)),
                objects_admitted: Some(admitted_count),
                objects_reused: Some(Some(reused_count)),
            },
            view_size: Some(published.view_size),
            root_image: None,
            root_artifact: Some(
                manifest
                    .details
                    .root
                    .as_ref()
                    .and_then(GenerationRoot::artifact)
                    .cloned(),
            ),
        },
        read_only,
        pool_root: Some(args.pool.to_owned()),
        evidence,
    })
}
