//! Admission commits a verified software view before making it selectable.
//! Retention and retirement are separate from selection so rollback and running guests stay safe.

use super::records::{
    RetirementEvidence, RetirementReceipt, RetirementStatus,
    manifest::{
        GenerationDetails, GenerationKernel, GenerationManifest, GenerationRoot, Retention, Status,
        StoreView,
    },
    transaction::PoolTransaction,
};
use super::{
    GenerationMatch, GenerationMatchOutcome, GenerationMatchSchema, fs::*, records, root, segments,
    views,
};
use airlock_machine_core::model::{
    GenerationApproval, GenerationEvidence, GenerationMeasurements, GenerationObservation,
    GenerationSchema, GenerationStore, VerificationEvidence, VerificationReport,
};
use airlock_nix_core::{
    admission::CheckStatus, configuration::CheckOutcome, identity::GenerationId,
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

/// Inputs fixed by the caller before a new immutable generation is admitted.
pub(super) struct Admission<'a> {
    /// Pool being mutated while the caller holds its admission lock.
    pub(super) pool: &'a Path,
    /// VM or builder whose generation namespace receives the view.
    pub(super) domain: &'a str,
    /// Logical NixOS system included in the frozen closure.
    pub(super) system: &'a str,
    /// Closure metadata or a newline-delimited list of complete Nix store roots.
    pub(super) source: &'a Path,
    /// Logical source identity retained in the generation manifest.
    pub(super) source_identity: &'a str,
    /// Optional immutable guest boot disk source.
    pub(super) root_source: &'a str,
    /// Qubes kernel selection associated with the boot disk.
    pub(super) kernel: &'a str,
    /// Physical directory supplying package bytes during local admission.
    pub(super) physical: &'a Path,
    /// Maximum ordinary segment size before rollover.
    pub(super) segment_target: u64,
    /// Verification policy selected before publication.
    pub(super) verification: &'a str,
    /// Authenticated entity whose approval authorizes this admission.
    pub(super) approved_by: &'a str,
    /// Review or source record explaining the approval.
    pub(super) approval_source: &'a str,
    /// Whether to replace this domain's current selection after commit.
    pub(super) activate: bool,
    /// Whether maintenance must retain the generation independently of selection.
    pub(super) retain: bool,
    /// Authenticated predecessor index for an additive builder transition.
    pub(super) previous_index: Option<&'a views::ViewBinding>,
    /// Guest-visible metadata block device.
    pub(super) device: &'a str,
    /// Guest-visible external package-data block device.
    pub(super) blob_device: &'a str,
    /// Guest filesystem location served by the immutable view.
    pub(super) mountpoint: &'a str,
}

/// Pool namespaces include dom0 and administrative names, not just guest runtime stores.
/// Component validation prevents path traversal; guest attachment requires its stricter type.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(transparent)]
pub(super) struct PoolNamespace {
    /// Validated single path component addressed by the admission operation.
    name: String,
}

impl PoolNamespace {
    /// Preserve the requested namespace after the same path check used by pool operations.
    fn new(name: &str) -> Result<Self> {
        component(name)?;
        Ok(Self { name: name.into() })
    }
}

/// Admission has the same receipt fields for host and guest storage namespaces.
pub(super) type AdmittedGeneration = crate::model::GenerationReceipt<PoolNamespace>;

/// Guest installation cannot consume host or arbitrary administrative admission namespaces.
pub(super) fn guest_receipt(
    receipt: AdmittedGeneration,
) -> Result<crate::model::GenerationReceipt> {
    Ok(crate::model::GenerationReceipt {
        domain: receipt.domain.name.parse()?,
        schema: receipt.schema,
        identity: receipt.identity,
        manifest: receipt.manifest,
        metadata_image: receipt.metadata_image,
        blob_map: receipt.blob_map,
        blob_logical_size: receipt.blob_logical_size,
        closure_hash: receipt.closure_hash,
        approval_source: receipt.approval_source,
        view_image: receipt.view_image,
        image: receipt.image,
        blob_volume: receipt.blob_volume,
        view_created: receipt.view_created,
        measurements: receipt.measurements,
        diagnostics: receipt.diagnostics,
    })
}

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
    let mut args = vec![
        "--extra-experimental-features",
        "nix-command",
        "store",
        "verify",
    ];
    if recursive {
        args.push("--recursive");
    }
    if mode == "nix-store" {
        args.push("--no-trust");
    }
    args.extend(paths.iter().map(String::as_str));
    let stdout = command("nix", &args, None)?;
    failpoint("verification-after-command")?;
    Ok(VerificationReport {
        status: CheckOutcome::Passed,
        evidence: VerificationEvidence {
            mode: Some(Some(mode.into())),
            command: Some(Some(
                std::iter::once("nix")
                    .chain(args)
                    .map(str::to_owned)
                    .collect(),
            )),
            stdout: Some(Some(stdout)),
            stderr: Some(Some(String::new())),
            ..VerificationEvidence::default()
        },
        diagnostics: Default::default(),
    })
}

pub(super) fn admit(args: &Admission<'_>) -> Result<AdmittedGeneration> {
    let started = Instant::now();
    let root = args.pool;
    let namespace = PoolNamespace::new(args.domain)?;
    entry(args.system)?;

    let artifact = if args.root_source.is_empty() {
        None
    } else {
        Some(root::admit(
            root,
            Path::new(args.root_source),
            args.physical,
        )?)
    };

    let generation = records::next(root, args.domain)?;
    let previous = records::current(root, args.domain)?;
    let transaction = transaction(&format!("{}:{generation}:{}", args.domain, args.system))?;
    let tx_path = root
        .join("transactions")
        .join(format!("{transaction}.json"));
    let manifest_path = records::manifest_path(root, args.domain, generation)?;
    let generation_dir = manifest_path
        .parent()
        .context("missing generation parent")?;
    mkdir_all(
        generation_dir
            .parent()
            .context("missing generations directory")?,
    )?;
    mkdir(generation_dir)?;
    let mut journal =
        PoolTransaction::generation_intent(&transaction, args.domain, generation, false)?;
    write(&tx_path, &journal, 0o644)?;
    failpoint("admit-after-tx-create")?;

    let paths = store_paths(args.source, args.system)?;
    let mut cached = std::collections::BTreeMap::new();
    if args.verification == "incremental" {
        for path in &paths {
            if let Some(value) = segments::reusable(root, path)? {
                cached.insert(path.clone(), value);
            }
        }
    }

    let verified = super::progress::phase(
        &format!("{domain}: verifying objects", domain = args.domain),
        || {
            Ok(if args.verification == "incremental" {
                let additions: Vec<_> = paths
                    .iter()
                    .filter(|path| !cached.contains_key(*path))
                    .cloned()
                    .collect();
                let mut result = verification(&additions, "nix-store", false)?;
                result.evidence.mode = Some(Some("incremental".into()));
                result.evidence.verified_objects = Some(Some(additions.len()));
                result.evidence.reused_objects = Some(Some(cached.len()));
                result
            } else {
                verification(&[args.system.to_owned()], args.verification, true)?
            })
        },
    )?;
    let verification_seconds = started.elapsed().as_secs_f64();

    let started = Instant::now();
    let (admitted, reused) = super::progress::phase(
        &format!("{domain}: admitting objects", domain = args.domain),
        || {
            let mut admitted = Vec::new();
            let mut reused = Vec::new();

            for (index, path) in paths.iter().enumerate() {
                super::progress::detail(&format!(
                    "{index}/{total} objects, {added} added, {reused} reused | {path}",
                    total = paths.len(),
                    added = admitted.len(),
                    reused = reused.len()
                ));
                let value = match cached.get(path) {
                    Some(value) => value.clone(),
                    None => segments::admit(
                        root,
                        path,
                        args.physical,
                        &transaction,
                        args.segment_target,
                    )?,
                };
                if value.admitted {
                    admitted.push(value);
                } else {
                    reused.push(value);
                }
            }

            super::progress::detail(&format!(
                "{total}/{total} objects, {added} added, {reused} reused",
                total = paths.len(),
                added = admitted.len(),
                reused = reused.len()
            ));
            Ok((admitted, reused))
        },
    )?;
    let admission_seconds = started.elapsed().as_secs_f64();

    let closure = closure_hash(&paths, args.system, args.root_source, args.kernel);

    let started = Instant::now();
    let views::MaterializedView {
        store: view,
        created: view_created,
        preparation,
    } = super::progress::phase(
        &format!("{domain}: preparing storage index", domain = args.domain),
        || {
            views::materialize(views::ViewRequest {
                root,
                generation_dir,
                paths: &paths,
                closure: &closure,
                transaction: &transaction,
                target: args.segment_target,
                trusted: &cached.keys().cloned().collect(),
                previous: args.previous_index,
                source: args.source_identity,
                device: args.device,
                blob_device: args.blob_device,
                mountpoint: args.mountpoint,
            })
        },
    )?;

    #[derive(Serialize)]
    struct Timings {
        // How much of the index could be reused before generation publication.
        #[serde(flatten)]
        preparation: views::IndexPreparation,
        // Time spent checking source object identities.
        object_verification_seconds: f64,
        // Time spent admitting verified objects to physical storage.
        object_admission_seconds: f64,
        // Total time spent preparing this generation's view.
        view_preparation_seconds: f64,
    }

    let timings = Timings {
        preparation,
        object_verification_seconds: verification_seconds,
        object_admission_seconds: admission_seconds,
        view_preparation_seconds: started.elapsed().as_secs_f64(),
    };
    let mut diagnostics = storage_diagnostics(&view)?;
    let canonical_view_image = view
        .canonical_image
        .clone()
        .context("missing canonical image")?;
    let view_size = fs::metadata(&canonical_view_image)?.len();
    let view_backend = view
        .view_backend
        .clone()
        .context("missing storage backend")?;
    let metadata_image = view
        .metadata_image
        .clone()
        .context("missing metadata image")?;
    let blob_map = view.blob_map.clone().context("missing blob map")?;
    let blob_logical_size = view.blob_logical_size.context("missing blob size")?;
    let image = view.image.clone().context("missing generation image")?;
    let blob_volume = view.blob_volume.clone();

    let details = GenerationDetails {
        root: Some(GenerationRoot {
            source: Some(args.root_source.into()),
            artifact: Some(artifact),
            diagnostics: Default::default(),
        }),
        kernel: Some(GenerationKernel {
            name: args.kernel.into(),
            diagnostics: Default::default(),
        }),
        approval: Some(GenerationApproval {
            approved_by: args.approved_by.into(),
            source: args.approval_source.into(),
            transport: None,
            diagnostics: Default::default(),
        }),
        provenance: None,
        verification: Some(verified),
        builder: None,
        build_seed: None,
        previous_generation: Some(previous.map(TryInto::try_into).transpose()?),
        created_at: Some(Some(now())),
        diagnostics: Default::default(),
    };
    let mut manifest = GenerationManifest::prepared(
        args.domain,
        generation,
        &transaction,
        args.system.parse()?,
        view,
        Retention::new(args.retain),
        details,
    )?;
    failpoint("generation-before-manifest")?;
    write(&manifest_path, &manifest, 0o644)?;
    failpoint("generation-after-manifest")?;
    journal.commit_generation(&manifest_path, args.activate)?;
    write(&tx_path, &journal, 0o644)?;
    failpoint("generation-after-tx-commit")?;

    manifest.status = Status::Committed;
    write(&manifest_path, &manifest, 0o644)?;
    failpoint("generation-after-manifest-commit")?;
    if args.activate {
        records::select(root, args.domain, generation)?;
    }

    #[derive(Serialize)]
    struct AdmissionDiagnostics<'a, T: Serialize> {
        /// Successful local generation admission.
        status: CheckStatus,
        /// Measurements of the view construction.
        timings: Timings,
        /// Pool selected by the local command.
        pool_root: &'a Path,
        /// Selection before admitting this generation.
        previous_generation: Option<u64>,
        /// Selection after this operation, including an absent selection.
        current_generation: Option<u64>,
        /// Whether the command selected the newly committed generation.
        activated: bool,
        /// Whether explicit retention was requested.
        retained: bool,
        /// Verification performed for the source tree.
        verification: &'a Option<VerificationReport<CheckOutcome>>,
        /// The exact committed storage declaration.
        store: &'a StoreView,
        /// Number of paths in the complete closure.
        objects_total: usize,
        /// Number of paths admitted during this operation.
        objects_admitted: usize,
        /// Number of objects reused from the pool.
        objects_reused: usize,
        /// Reports for new objects.
        admitted: &'a [T],
        /// Reports for previously admitted objects.
        reused: &'a [T],
        /// Canonical metadata image measured for this receipt.
        canonical_view_image: &'a Path,
    }
    diagnostics.extend(diagnostic_fields(&AdmissionDiagnostics {
        status: CheckStatus::Passed,
        timings,
        pool_root: root,
        previous_generation: previous,
        current_generation: records::current(root, args.domain)?,
        activated: args.activate,
        retained: args.retain,
        verification: &manifest.details.verification,
        store: &manifest.store,
        objects_total: paths.len(),
        objects_admitted: admitted.len(),
        objects_reused: reused.len(),
        admitted: &admitted,
        reused: &reused,
        canonical_view_image: &canonical_view_image,
    })?);

    Ok(crate::model::GenerationReceipt {
        schema: Some(airlock_nix_core::admission::GenerationReceiptSchema::Admission),
        domain: namespace,
        identity: crate::model::StorageIdentity {
            generation: generation.try_into()?,
            system: args.system.into(),
            root_source: args.root_source.into(),
            source: args.source_identity.into(),
            kernel_name: args.kernel.into(),
            mode: crate::model::StoreMode::SharedClosure,
            device: args.device.into(),
            blob_device: args.blob_device.into(),
            mountpoint: args.mountpoint.into(),
            view_backend,
        },
        manifest: manifest_path,
        metadata_image,
        blob_map,
        blob_logical_size,
        closure_hash: closure,
        approval_source: None,
        view_image: Some(image.clone()),
        image: Some(image),
        blob_volume,
        view_created,
        measurements: GenerationMeasurements {
            view_size: Some(view_size),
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
        diagnostics: diagnostics.into_iter().collect(),
    })
}

fn diagnostic_fields(value: &impl Serialize) -> Result<serde_json::Map<String, Value>> {
    let Value::Object(fields) = serde_json::to_value(value)? else {
        anyhow::bail!("invalid diagnostic report");
    };
    Ok(fields)
}

/// Preserve compatibility fields as diagnostics without shadowing the structured receipt.
fn storage_diagnostics(view: &StoreView) -> Result<serde_json::Map<String, Value>> {
    #[derive(Serialize)]
    struct ViewDiagnostics<'a> {
        /// Canonical files and their integrity binding.
        #[serde(flatten)]
        binding: &'a views::ViewBinding,
        /// Paths retained in this closure.
        #[serde(skip_serializing_if = "Option::is_none")]
        paths: Option<&'a [StorePath]>,
        /// Historical alias for the canonical metadata image.
        #[serde(skip_serializing_if = "Option::is_none")]
        canonical_image: Option<&'a Path>,
        /// Canonical file containing the retained object names.
        #[serde(skip_serializing_if = "Option::is_none")]
        canonical_object_refs: Option<&'a Path>,
        /// Number of objects in the view when recorded.
        #[serde(skip_serializing_if = "Option::is_none")]
        object_count: Option<u64>,
        /// Measurements published by the canonical view adapter.
        #[serde(flatten)]
        observations: &'a super::records::manifest::ViewObservations,
    }
    let mut diagnostics = diagnostic_fields(&ViewDiagnostics {
        binding: &view.binding,
        paths: view.paths.as_deref(),
        canonical_image: view.canonical_image.as_deref(),
        canonical_object_refs: view.canonical_object_refs.as_deref(),
        object_count: view.object_count,
        observations: &view.observations,
    })?;
    diagnostics.extend(view.properties.clone());
    for key in [
        "schema",
        "domain",
        "manifest",
        "approval_source",
        "view_image",
        "view_created",
        "generation",
        "system",
        "root_source",
        "source",
        "kernel_name",
        "mode",
        "device",
        "blob_device",
        "mountpoint",
        "view_backend",
        "metadata_image",
        "blob_map",
        "blob_logical_size",
        "closure_hash",
        "image",
        "blob_volume",
    ] {
        diagnostics.remove(key);
    }
    Ok(diagnostics)
}

pub(super) fn describe(root: &Path, domain: &str, generation: u64) -> Result<Value> {
    /// Pool command response for both guest and administrative generations.
    /// Administrative identities can name an empty root or a locally staged closure.
    #[derive(Serialize)]
    struct Inspection<'a> {
        /// Wire version also recognized by the guest-only coordinator reader.
        schema: GenerationSchema,
        /// Outcome of inspecting the committed generation.
        status: CheckStatus,
        /// Pool namespace as it appears on disk.
        domain: &'a str,
        /// Number read from the committed manifest.
        generation: GenerationId,
        /// Selected generation in the same pool namespace.
        current_generation: Option<u64>,
        /// Whether the requested generation is selected.
        selected: bool,
        /// Filesystem location confirmed against the generation's committed transaction.
        manifest: std::path::PathBuf,
        /// Software root used by the generation.
        system: StorePath,
        /// Configured root disk source if this generation records one.
        root_source: Option<String>,
        /// Kernel selected at admission, if recorded.
        kernel_name: Option<String>,
        /// Original closure source from admission.
        closure_source: Option<String>,
        /// Guest-facing layout of the software view.
        store: GenerationStore,
        /// Original verification, which local administration can disable explicitly.
        verification: Option<VerificationReport<CheckOutcome>>,
        /// Retention protection attached to the generation.
        retention: Option<Retention>,
        /// Optional checked root identity and recorded admission provenance.
        #[serde(flatten)]
        evidence: GenerationEvidence,
    }

    let manifest = records::load_generation(root, domain, generation)?;
    records::verified_root_image(root, manifest.details.root.as_ref())?;
    let selected = records::current(root, domain)?;
    let view = manifest.store;
    let details = manifest.details;
    let (root_source, root_artifact) = details
        .root
        .map(|root| (root.source, root.artifact.flatten()))
        .unwrap_or_default();

    Ok(serde_json::to_value(Inspection {
        schema: GenerationSchema::V1,
        status: CheckStatus::Passed,
        domain,
        generation: manifest.generation,
        current_generation: selected,
        selected: selected == Some(generation),
        manifest: records::manifest_path(root, domain, generation)?,
        system: manifest.system,
        root_source,
        kernel_name: details.kernel.map(|kernel| kernel.name),
        closure_source: view.source,
        store: GenerationStore {
            _mode: view.mode.context("missing storage mode")?,
            closure_hash: view.closure_hash.context("missing closure hash")?,
            mountpoint: view.mountpoint.context("missing storage mountpoint")?,
            device: view.device.context("missing metadata device")?,
            blob_device: view.blob_device.context("missing blob device")?,
            view_backend: view.view_backend.context("missing storage backend")?,
        },
        verification: details.verification,
        retention: manifest.retention,
        evidence: GenerationEvidence {
            root_artifact,
            approval: details.approval,
            provenance: details.provenance,
        },
    })?)
}

/// Selection result and the complete store evidence exposed by the CLI.
#[derive(Serialize)]
struct SelectionReport<'a> {
    /// Wire schema for switching forward or rolling back.
    schema: &'static str,
    /// Successful validation of the requested selection.
    status: CheckStatus,
    /// Namespace root holding both generations.
    pool_root: &'a Path,
    /// Domain whose current pointer will change.
    domain: &'a str,
    /// Previously selected generation, if present.
    previous_generation: Option<u64>,
    /// Generation chosen by this command.
    current_generation: u64,
    /// Path to the selected committed manifest.
    manifest: PathBuf,
    /// Nix system path named in that manifest.
    system: &'a StorePath,
    /// Configured source of the generation's root disk, when recorded.
    root_source: Option<&'a str>,
    /// Kernel selected for the generation, when recorded.
    kernel_name: Option<&'a str>,
    /// Complete view evidence, including store adapter properties.
    store: &'a serde_json::Map<String, Value>,
    /// Generation-local view image if recorded.
    view_image: Option<&'a str>,
    /// Canonical image shared across views if recorded.
    canonical_view_image: Option<&'a Path>,
}

pub(super) fn switch(root: &Path, domain: &str, generation: u64, rollback: bool) -> Result<Value> {
    let manifest = records::load_generation(root, domain, generation)?;
    records::verified_root_image(root, manifest.details.root.as_ref())?;
    let previous = records::current(root, domain)?;

    let mut result = serde_json::to_value(&manifest.store)?;
    let store = result
        .as_object_mut()
        .context("invalid selection store evidence")?;
    let report = SelectionReport {
        schema: if rollback {
            "airlock.closure-store.rollback.v1"
        } else {
            "airlock.closure-store.switch.v1"
        },
        status: CheckStatus::Passed,
        pool_root: root,
        domain,
        previous_generation: previous,
        current_generation: generation,
        manifest: records::manifest_path(root, domain, generation)?,
        system: &manifest.system,
        root_source: manifest.details.root_source(),
        kernel_name: manifest.details.kernel_name(),
        store,
        view_image: manifest.store.image.as_deref(),
        canonical_view_image: manifest.store.canonical_image.as_deref(),
    };
    // Validate serialization before switching the pointer. Fixed report fields
    // take precedence over any same-named fields in the flattened store evidence.
    let Value::Object(fields) = serde_json::to_value(report)? else {
        anyhow::bail!("invalid selection report")
    };
    store.extend(fields);
    records::select(root, domain, generation)?;
    Ok(result)
}

/// Outcome when the protected generation already has the required retention.
#[derive(Serialize)]
pub(super) struct UnchangedRetention<'a> {
    /// Indicates that no automatic pin release was authorized.
    status: &'static str,
    /// Namespace that owns the generation.
    domain: &'a str,
    /// Generation whose protection was checked.
    generation: u64,
}

/// Automatic retention can release a pin or leave existing protection in effect.
#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum AutomaticRetention<'a> {
    /// An existing pin was changed.
    Released(RetentionReport<'a>),
    /// The pin was left as recorded.
    Unchanged(UnchangedRetention<'a>),
}

/// Recheck manual retention under the pool lock before releasing an automatic pin.
pub(super) fn release_automatic<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
    references: Vec<airlock_deployment_core::retention::Protection>,
) -> Result<AutomaticRetention<'a>> {
    use airlock_deployment_core::retention::ProtectedGenerations;
    let manifest = records::load_generation(root, domain, generation)?;
    let (candidate, pin) = manifest.retention_candidate()?;
    let protection = ProtectedGenerations::new(references).context("invalid protection set")?;
    let Some(request) = protection.release(candidate, pin) else {
        return Ok(AutomaticRetention::Unchanged(UnchangedRetention {
            status: "unchanged",
            domain,
            generation,
        }));
    };
    Ok(AutomaticRetention::Released(retention(
        root,
        request.domain(),
        request.generation(),
        false,
    )?))
}

/// Receipt for a durable change to a generation's retention pin.
#[derive(Serialize)]
pub(super) struct RetentionReport<'a> {
    /// Version of the retention receipt.
    schema: &'static str,
    /// Successful pin publication.
    status: CheckStatus,
    /// Pool holding the updated manifest.
    pool_root: &'a Path,
    /// Namespace owning the updated generation.
    domain: String,
    /// Generation whose retention was set.
    generation: u64,
    /// Retention state before the update.
    previous_retain: bool,
    /// Retention state written by this call.
    retain: bool,
    /// Path to the updated manifest.
    manifest: PathBuf,
}

pub(super) fn retention<'a>(
    root: &'a Path,
    domain: &str,
    generation: u64,
    retain: bool,
) -> Result<RetentionReport<'a>> {
    let path = records::manifest_path(root, domain, generation)?;
    let mut manifest = records::load_generation(root, domain, generation)?;
    let retention = manifest
        .retention
        .get_or_insert_with(|| Retention::new(false));
    let previous = retention.retain;
    retention.retain = retain;
    retention.updated_at = Some(now());
    write(&path, &manifest, 0o644)?;
    Ok(RetentionReport {
        schema: "airlock.closure-store.retention.v1",
        status: CheckStatus::Passed,
        pool_root: root,
        domain: domain.to_owned(),
        generation,
        previous_retain: previous,
        retain,
        manifest: path,
    })
}

pub(super) fn retire(root: &Path, domain: &str, generation: u64) -> Result<Value> {
    let path = records::manifest_path(root, domain, generation)?;
    let (receipt, prior) = records::retirement(root, domain, generation)?;
    let current = records::current(root, domain)?;
    ensure!(
        !records::running_refs(root)?
            .iter()
            .any(|(_, value)| value.domain == domain && value.generation.get() == generation),
        "generation still has running references"
    );
    if !path.try_exists()? {
        let mut prior = prior.context("generation missing without retirement receipt")?;
        ensure!(current.is_none(), "another generation is selected");
        prior.status = RetirementStatus::Retired;
        write(&receipt, &prior, 0o644)?;
        return Ok(serde_json::to_value(prior)?);
    }
    let mut manifest = records::load_generation(root, domain, generation)?;
    ensure!(
        current == Some(generation)
            || (current.is_none()
                && (!manifest.retention.as_ref().is_some_and(|pin| pin.retain)
                    || prior
                        .as_ref()
                        .is_some_and(|v| v.status == RetirementStatus::Retiring))),
        "generation is not current"
    );
    let evidence = RetirementEvidence {
        pool_root: Some(Some(root.to_owned())),
        manifest: Some(Some(path.clone())),
        ..RetirementEvidence::default()
    };
    let mut result =
        RetirementReceipt::new(RetirementStatus::Retiring, domain, generation, evidence)?;
    write(&receipt, &result, 0o644)?;
    let retention = manifest
        .retention
        .get_or_insert_with(|| Retention::new(false));
    retention.retain = false;
    retention.updated_at = Some(now());
    retention.retired_at = Some(now());
    write(&path, &manifest, 0o644)?;
    if current == Some(generation) {
        let link = root.join("domains").join(domain).join("current");
        remove(&link)?;
        sync_dir(link.parent().context("missing selection parent")?)?;
    }
    result.status = RetirementStatus::Retired;
    write(&receipt, &result, 0o644)?;
    Ok(serde_json::to_value(result)?)
}

pub(super) fn find(
    root: &Path,
    domain: &str,
    system: &str,
    source: &str,
    root_source: &str,
    kernel: &str,
    approved_by: &str,
) -> Result<GenerationMatch> {
    let mut matches = Vec::new();
    for path in records::manifests(root)? {
        let manifest: GenerationManifest = read(&path)?;
        if records::checked_commit(root, &manifest)?
            && manifest.domain == domain
            && manifest.system.as_str() == system
            && manifest.details.root_source() == Some(root_source)
            && manifest.details.kernel_name() == Some(kernel)
            && manifest.store.source.as_deref() == Some(source)
            && manifest
                .details
                .approval
                .as_ref()
                .is_some_and(|approval| approval.approved_by == approved_by)
        {
            ensure!(
                path == records::manifest_path(root, domain, manifest.generation.get())?,
                "retained manifest names a different generation"
            );
            matches.push((manifest.generation, path, manifest));
        }
    }
    matches.sort_by_key(|(generation, _, _)| *generation);
    let namespace = domain.parse()?;
    let Some((generation, path, manifest)) = matches.pop() else {
        return Ok(GenerationMatch {
            schema: GenerationMatchSchema::V1,
            domain: namespace,
            outcome: GenerationMatchOutcome::Missing,
        });
    };
    records::verified_root_image(root, manifest.details.root.as_ref())?;
    views::verified_attachment(root, &manifest.store.binding)?;
    Ok(GenerationMatch {
        schema: GenerationMatchSchema::V1,
        domain: namespace,
        outcome: GenerationMatchOutcome::Found {
            generation,
            manifest: path,
            closure_hash: manifest
                .store
                .closure_hash
                .context("missing closure hash")?,
        },
    })
}

pub(super) fn resolve_root(
    root: &Path,
    domain: &str,
    source: &str,
    generation: Option<u64>,
) -> Result<super::ResolvedRoot> {
    let mut matches = std::collections::BTreeMap::new();
    for path in records::manifests(root)? {
        let manifest: GenerationManifest = read(&path)?;
        if manifest.domain != domain
            || manifest.details.root_source() != Some(source)
            || generation.is_some_and(|g| manifest.generation.get() != g)
            || !records::checked_commit(root, &manifest)?
        {
            continue;
        }
        ensure!(
            path == records::manifest_path(root, domain, manifest.generation.get())?,
            "retained manifest names a different generation"
        );
        let root_selection = manifest.details.root.context("generation has no root")?;
        let image = records::verified_root_image(root, Some(&root_selection))?
            .context("generation has no root")?;
        matches.insert(
            image,
            root_selection
                .artifact
                .flatten()
                .context("missing root artifact")?,
        );
    }
    ensure!(
        matches.len() == 1,
        "root source has no unique verified artifact for domain"
    );
    let (image, artifact) = matches
        .into_iter()
        .next()
        .context("missing root identity")?;
    Ok(super::ResolvedRoot {
        image,
        artifact,
        domain: domain.parse()?,
        root_source: source.into(),
    })
}

pub(super) fn load(
    root: &Path,
    logical: &Path,
    domain: &str,
    generation: u64,
) -> Result<crate::model::GenerationReceipt> {
    let GenerationObservation {
        mut receipt,
        view_size,
        root_image,
        root_artifact,
    } = observe_generation(root, logical, domain, generation)?;
    for key in ["view_size", "root_image", "root_artifact"] {
        receipt.diagnostics.remove(key);
    }
    receipt.measurements = GenerationMeasurements {
        view_size: Some(view_size),
        root_image: Some(root_image),
        root_artifact: Some(root_artifact),
    };
    Ok(receipt)
}

pub(super) fn observe_generation(
    root: &Path,
    logical: &Path,
    domain: &str,
    generation: u64,
) -> Result<GenerationObservation> {
    let manifest = records::load_generation(root, domain, generation)?;
    let root_image = records::verified_root_image(root, manifest.details.root.as_ref())?;
    let view = manifest.store;
    let details = manifest.details;
    let metadata = view
        .metadata_image
        .as_deref()
        .context("missing metadata image")?;
    let relative = metadata.strip_prefix(logical)?;
    ensure!(
        !relative
            .components()
            .any(|part| part == std::path::Component::ParentDir),
        "metadata image escapes the storage pool"
    );
    let physical = root.join(relative);
    let view_image = metadata
        .to_str()
        .context("invalid metadata image path")?
        .to_owned();
    let view_size = fs::metadata(&physical)?.len();

    let mut diagnostics = storage_diagnostics(&view)?;
    for field in ["root_artifact", "root_image", "view_size"] {
        diagnostics.remove(field);
    }
    #[derive(Serialize)]
    struct RetainedViewDiagnostics<'a> {
        /// Selection before the recorded admission, if any.
        previous_generation: Option<GenerationId>,
        /// Historical alias for the canonical metadata image.
        canonical_view_image: Option<&'a Path>,
        /// Canonical metadata image for this view.
        canonical_metadata_image: Option<&'a Path>,
        /// Total objects when the manifest recorded a count.
        objects_total: Option<u64>,
        /// Reading a retained view admits no objects.
        objects_admitted: u64,
        /// Objects reused with the retained view when counted.
        objects_reused: Option<u64>,
    }
    diagnostics.extend(diagnostic_fields(&RetainedViewDiagnostics {
        previous_generation: details.previous_generation.flatten(),
        canonical_view_image: view.binding.canonical_metadata_image.as_deref(),
        canonical_metadata_image: view.binding.canonical_metadata_image.as_deref(),
        objects_total: view.object_count,
        objects_admitted: 0,
        objects_reused: view.object_count,
    })?);

    let root_artifact = details
        .root
        .as_ref()
        .and_then(GenerationRoot::artifact)
        .cloned();
    let receipt = crate::model::GenerationReceipt {
        schema: None,
        domain: domain.parse()?,
        identity: crate::model::StorageIdentity {
            generation: manifest.generation,
            system: manifest.system.to_string(),
            root_source: details
                .root
                .and_then(|root| root.source)
                .context("missing root source")?,
            source: view.source.context("missing closure source")?,
            kernel_name: details.kernel.context("missing kernel selection")?.name,
            mode: view.mode.context("missing storage mode")?,
            device: view.device.context("missing metadata device")?,
            blob_device: view.blob_device.context("missing blob device")?,
            mountpoint: view.mountpoint.context("missing storage mountpoint")?,
            view_backend: view.view_backend.context("missing storage backend")?,
        },
        manifest: records::manifest_path(logical, domain, generation)?,
        metadata_image: view.metadata_image.context("missing metadata image")?,
        blob_map: view.blob_map.context("missing blob map")?,
        blob_logical_size: view.blob_logical_size.context("missing blob size")?,
        closure_hash: view
            .closure_hash
            .context("missing closure hash")?
            .to_string(),
        approval_source: details.approval.map(|approval| approval.source),
        view_image: Some(view_image),
        image: view.image,
        blob_volume: view.blob_volume,
        view_created: false,
        measurements: GenerationMeasurements::default(),
        diagnostics: diagnostics.into_iter().collect(),
    };
    Ok(GenerationObservation {
        receipt,
        view_size,
        root_image,
        root_artifact,
    })
}
