//! Build-time seeds contain already admitted views, so first boot need not retain source packages.
//! Descriptor checks bind every required metadata file to the selected configuration.

use super::{
    builder,
    fs::*,
    generations::{self, Admission},
    host, progress, records,
    records::manifest::GenerationManifest,
    runtime_namespace, segments,
};
use airlock_machine_core::boot::PreparedIdentity;
use airlock_machine_core::model::guest_store_layout;
use airlock_nix_core::{build_cache::BuilderSeed, identity::ClosureHash, store_path::StorePath};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Visit every value, including siblings after the first match. Keys are identifiers.
pub(super) fn relocate(value: &mut Value, old: &str, new: &str) -> bool {
    let mut changed = false;
    match value {
        Value::String(text) => {
            if old != new
                && (text == old || text.strip_prefix(old).is_some_and(|s| s.starts_with('/')))
            {
                text.replace_range(..old.len(), new);
                changed = true;
            }
        }
        Value::Array(values) => {
            for value in values {
                changed |= relocate(value, old, new);
            }
        }
        Value::Object(values) => {
            for value in values.values_mut() {
                changed |= relocate(value, old, new);
            }
        }
        _ => {}
    }
    changed
}

fn json_files(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(descendants(root)?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|s| s == "json") && !p.is_symlink())
        .collect())
}

pub(super) fn relocate_pool(root: &Path, old: &str, new: &str) -> Result<()> {
    for path in json_files(root)? {
        // Parse every record, including path-free indexes. Escaped JSON strings must
        // relocate correctly and malformed metadata must still fail the build.
        let mut value: Value = serde_json::from_slice(&fs::read(&path)?)
            .with_context(|| format!("read {path}", path = path.display()))?;
        if relocate(&mut value, old, new) {
            write(&path, &value, 0o644)?;
        }
    }
    Ok(())
}

pub(super) fn seal(root: &Path) -> Result<()> {
    for id in segments::ids(root)? {
        segments::seal(root, &id, "image-build", "image-seed")?;
    }
    remove(&root.join("objects/current-segment"))
}

/// Exact inventories written by prepared image assembly and consumed by boot verification.
pub(super) type Fingerprints = BTreeMap<String, Fingerprint>;

/// Initial guest or builder generation selected by a prepared image.
#[derive(Deserialize, Serialize)]
pub(super) struct PreparedDescriptor {
    /// Boot coordinates also read by generation discovery without inspecting fingerprints.
    #[serde(flatten)]
    pub(super) binding: PreparedBinding,
    /// Relative file inventory that protects the generation and its required metadata.
    pub(super) files: Fingerprints,
}

/// Boot coordinates that must match the committed generation.
#[derive(Deserialize, Serialize)]
pub(super) struct PreparedBinding {
    /// Storage namespace, generation and descriptor protocol.
    #[serde(flatten)]
    pub(super) identity: PreparedIdentity,
    /// Pool path expected after the image boots.
    pub(super) pool_root: PathBuf,
    /// Software root selected for this generation.
    pub(super) system: StorePath,
    /// Expected root image source, or an empty path for a builder namespace.
    pub(super) root_source: String,
    /// Kernel bound to the generation.
    pub(super) kernel_name: String,
    /// Exact closure identity expected from the selected generation.
    pub(super) closure_hash: ClosureHash,
}

pub(super) fn verify_files(
    root: &Path,
    files: &Fingerprints,
    trust_payload: bool,
) -> Result<usize> {
    progress::phase("Verifying prepared file checksums", || {
        let root_canonical = fs::canonicalize(root)?;
        let total = files.iter().try_fold(0u64, |total, (relative, expected)| {
            let path = Path::new(relative);
            if trust_payload
                && path.parent() == Some(Path::new("objects/segments"))
                && path.extension().is_some_and(|s| s == "blob")
            {
                return Ok(total);
            }
            total
                .checked_add(expected.size)
                .context("verification byte total overflow")
        })?;
        progress::bytes(total);

        for (index, (relative, expected)) in files.iter().enumerate() {
            progress::detail(&format!(
                "{index}/{total} files | {relative}",
                total = files.len()
            ));
            let relative_path = Path::new(relative);
            ensure!(
                !relative_path.is_absolute()
                    && !relative_path
                        .components()
                        .any(|c| c == std::path::Component::ParentDir),
                "prepared checksum path escapes pool"
            );
            let path = root.join(relative);
            ensure!(
                fs::canonicalize(&path)?.starts_with(&root_canonical),
                "prepared checksum symlink escapes pool"
            );
            ensure!(
                fs::metadata(&path)?.len() == expected.size,
                "prepared file missing or size mismatch: {relative}"
            );
            if !(trust_payload
                && relative_path.parent() == Some(Path::new("objects/segments"))
                && relative_path.extension().is_some_and(|s| s == "blob"))
            {
                ensure!(
                    hash(&path)? == expected.sha256.as_str(),
                    "prepared integrity check failed: {relative}"
                );
            }
        }

        progress::detail(&format!("{total}/{total} files", total = files.len()));
        Ok(files.len())
    })
}

fn fingerprint(root: &Path, relative: &str) -> Result<Fingerprint> {
    let path = root.join(relative);
    Ok(Fingerprint {
        size: fs::metadata(&path)?.len(),
        sha256: hash(&path)?.try_into()?,
    })
}

/// Evaluated guest or builder input produced by the image's Nix configuration.
#[derive(Deserialize)]
pub(super) struct PreparedSpec {
    /// Directory name assigned to this prepared descriptor.
    name: String,
    /// Pool namespace of the guest or builder generation.
    domain: String,
    /// Immutable software root included in the source closure.
    system: StorePath,
    /// Source boot disk, or an empty string for builder generations.
    root_source: String,
    /// Kernel installed for this generation, empty for builder generations.
    kernel_name: String,
    /// Directory providing closure files and optional builder registration.
    closure_source: PathBuf,
    /// Physical source store used by callers outside the ordinary Nix build.
    physical_store_root: Option<PathBuf>,
    /// Whether to seed the persisted builder as well as its immutable closure view.
    builder: Option<bool>,
}

/// Members of the canonical map required by an immutable prepared generation.
#[derive(Deserialize)]
struct PreparedMembers {
    /// Segment files named by the map.
    segments: Vec<PreparedSegment>,
    /// Object names with retained metadata and optional builder indexes.
    objects: Vec<String>,
}

#[derive(Deserialize)]
struct PreparedSegment {
    /// Pool-local identity used to name the segment and its metadata file.
    id: String,
}

/// Successful preparation of the guest pool and its descriptors.
#[derive(Serialize)]
pub(super) struct PreparedPoolReport {
    /// Completion state of the guest preparation operation.
    status: &'static str,
}

pub(super) fn prepare_pool(
    root: &Path,
    descriptors: &Path,
    specs: &[PreparedSpec],
    runtime: &Path,
) -> Result<PreparedPoolReport> {
    mkdir_all(descriptors)?;
    ensure_pool(root)?;
    super::image_cache::install_segments(root, || {
        let mut paths = BTreeSet::new();
        for spec in specs {
            paths.extend(store_paths(&spec.closure_source, spec.system.as_str())?);
        }
        Ok(paths)
    })?;

    let mut prepared = Vec::new();
    for spec in specs {
        let name = component(&spec.name)?;
        let domain = component(&spec.domain)?;
        let target = descriptors.join(name);
        mkdir(&target)?;
        let source = &spec.closure_source;
        for name in ["store-paths", "manifest.json"] {
            fs::copy(source.join(name), target.join(name))?;
        }

        let preflight = source.join("boot-preflight.json");
        if preflight.is_file() {
            fs::copy(preflight, target.join("boot-preflight.json"))?;
        }

        eprintln!("Preparing guest configuration: {name}");
        let physical = spec
            .physical_store_root
            .as_deref()
            .unwrap_or(Path::new("/nix/store"));

        let result = generations::admit(&Admission {
            pool: root,
            domain,
            system: spec.system.as_str(),
            source: &target,
            source_identity: &target.to_string_lossy(),
            root_source: &spec.root_source,
            kernel: &spec.kernel_name,
            physical,
            segment_target: SEGMENT_TARGET,
            verification: "tree",
            approved_by: "image-build",
            approval_source: &target.to_string_lossy(),
            activate: false,
            retain: true,
            previous_index: None,
            device: guest_store_layout::DEVICE,
            blob_device: guest_store_layout::BLOB_DEVICE,
            mountpoint: guest_store_layout::MOUNTPOINT,
        })?;

        if spec.builder == Some(true) {
            builder::prepare(
                root,
                &result.manifest,
                &source.join("registration"),
                Some(&source.join("flake-inputs.json")),
                None,
            )?;
        }
        prepared.push((target, result));
    }
    seal(root)?;
    relocate_pool(root, &root.to_string_lossy(), &runtime.to_string_lossy())?;
    let mut fingerprints = BTreeMap::new();
    for (target, result) in prepared {
        let path = result.manifest;
        let manifest: GenerationManifest = read(&path)?;
        let store = &manifest.store;
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("invalid manifest path")?
            .to_owned();
        let mut files = BTreeSet::from([
            relative,
            format!("transactions/{}.json", component(&manifest.transaction)?),
        ]);
        if let Some(artifact) = manifest
            .details
            .root
            .as_ref()
            .and_then(|root| root.artifact())
        {
            let digest = &artifact.sha256;
            files.insert(format!("root-artifacts/{digest}/artifact.json"));
        }
        for path in [
            store
                .binding
                .canonical_metadata_image
                .as_deref()
                .context("missing metadata image")?,
            store.binding.canonical_blob_map.as_path(),
            store
                .canonical_object_refs
                .as_deref()
                .context("missing canonical object references")?,
        ] {
            files.insert(
                path.strip_prefix(runtime)?
                    .to_str()
                    .context("invalid view path")?
                    .to_owned(),
            );
        }
        files.insert(
            super::views::admission_path(&store.binding.canonical_blob_map)
                .strip_prefix(runtime)?
                .to_str()
                .context("invalid admission path")?
                .to_owned(),
        );
        if let Some(builder) = &manifest.details.builder {
            files.insert(
                builder
                    .metadata_image
                    .strip_prefix(runtime)?
                    .to_str()
                    .context("invalid builder path")?
                    .to_owned(),
            );
            let domain = &manifest.domain;
            let generation = manifest.generation;
            let role = domain
                .strip_suffix("-build-store")
                .context("invalid builder domain")?;
            files.insert(format!("builders/{role}.json"));
            if path
                .parent()
                .context("missing builder directory")?
                .join("build-seed.json")
                .is_file()
            {
                files.insert(format!(
                    "domains/{domain}/generations/{generation}/build-seed.json"
                ));
            }
            files.insert(format!(
                "running/{domain}/{generation}/builder-persistent.json"
            ));
        }
        let map: PreparedMembers =
            read(&root.join(store.binding.canonical_blob_map.strip_prefix(runtime)?))?;
        for segment in &map.segments {
            let id = segments::segment_id(&segment.id)?;
            files.insert(format!("objects/segments/{id}.blob"));
            files.insert(format!("objects/segments/{id}.json"));
        }
        for name in map
            .objects
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(".tar-eof"))
        {
            component(name)?;
            files.insert(format!("objects/blob-metadata/{name}.json"));
            if name != ".tar-eof" {
                files.insert(format!("objects/file-indexes/{name}.json"));
                files.insert(format!("objects/metadata/{name}.json"));
            }
        }
        let mut selected = Fingerprints::new();
        for relative in files {
            if !fingerprints.contains_key(&relative) {
                fingerprints.insert(relative.clone(), fingerprint(root, &relative)?);
            }
            selected.insert(relative.clone(), fingerprints[&relative].clone());
        }
        write(
            &target.join("prepared.json"),
            &PreparedDescriptor {
                binding: PreparedBinding {
                    identity: PreparedIdentity::new(manifest.domain, manifest.generation),
                    pool_root: runtime.to_owned(),
                    system: manifest.system,
                    root_source: manifest
                        .details
                        .root_source()
                        .context("missing prepared root source")?
                        .into(),
                    kernel_name: manifest
                        .details
                        .kernel_name()
                        .context("missing prepared kernel")?
                        .into(),
                    closure_hash: manifest
                        .store
                        .closure_hash
                        .context("missing prepared closure hash")?,
                },
                files: selected,
            },
            0o644,
        )?;
    }
    Ok(PreparedPoolReport { status: "prepared" })
}

/// Coverage of a successful prepared-pool verification.
#[derive(Serialize)]
pub(super) struct VerifiedOutputs {
    /// Completion of both checksum and root-artifact checks.
    status: airlock_nix_core::admission::CheckStatus,
    /// Number of prepared descriptors checked.
    variants: usize,
    /// Number of unique pool files authenticated.
    files: usize,
}

/// Authenticate each file once across descriptors of the same immutable pool, within this call only.
pub(super) fn verify_outputs(root: &Path, descriptors: &Path) -> Result<VerifiedOutputs> {
    let mut manifests = Vec::new();
    let mut files = Fingerprints::new();
    for directory in children(descriptors)? {
        if !fs::symlink_metadata(&directory)?.is_dir() {
            continue;
        }
        let path = directory.join("prepared.json");
        if !path.try_exists()? {
            continue;
        }
        let descriptor: PreparedDescriptor = read(&path)?;
        let identity = &descriptor.binding.identity;
        let manifest = records::manifest_path(root, &identity.domain, identity.generation.get())?;
        let relative = manifest
            .strip_prefix(root)?
            .to_str()
            .context("invalid manifest relative path")?;
        ensure!(
            descriptor.files.contains_key(relative),
            "prepared manifest checksum missing"
        );
        for (relative, expected) in descriptor.files {
            if let Some(previous) = files.get(&relative) {
                ensure!(
                    *previous == expected,
                    "conflicting prepared fingerprints: {relative}"
                );
            } else {
                files.insert(relative, expected);
            }
        }
        manifests.push(manifest);
    }
    ensure!(!manifests.is_empty(), "prepared store has no descriptors");

    // Check agreement before reading shared bytes; retain every variant's root-artifact validation.
    let files = verify_files(root, &files, false)?;
    for path in &manifests {
        let manifest: GenerationManifest = read(path)?;
        records::verified_root_image(root, manifest.details.root.as_ref())?;
    }

    Ok(VerifiedOutputs {
        status: airlock_nix_core::admission::CheckStatus::Passed,
        variants: manifests.len(),
        files,
    })
}

/// Software identity supplied independently of a prepared descriptor.
/// JSON decoding belongs to the image CLI; native setup constructs this value directly.
#[derive(serde::Deserialize)]
pub(super) struct Verification {
    /// Directory containing the frozen closure and its prepared descriptor.
    artifact: PathBuf,
    /// Installed pool whose files must authenticate the descriptor.
    pool_root: PathBuf,
    /// Consuming VM; its storage namespace is derived by verified code.
    domain: airlock_nix_core::identity::GuestName,
    /// Logical guest system, including manual local-artifact compatibility.
    system: String,
    /// Approved immutable root source.
    root: String,
    /// Approved kernel selection.
    kernel: String,
    /// Original closure source, distinct from the resolved artifact directory.
    source: String,
    /// Required metadata frontend.
    device: String,
    /// Required external-data frontend.
    blob_device: String,
    /// Required guest mountpoint.
    mountpoint: String,
    /// Required immutable view implementation.
    view_backend: String,
    /// Optional exact generation from the authorised plan.
    #[serde(default)]
    generation: Option<crate::model::GenerationId>,
}

impl TryFrom<&super::domain_cli::Ensure> for Verification {
    type Error = anyhow::Error;

    fn try_from(args: &super::domain_cli::Ensure) -> Result<Self> {
        Ok(Self {
            artifact: args.artifact.clone(),
            pool_root: args.target.pool_root.clone(),
            domain: args.target.domain.clone(),
            system: args.system.clone(),
            root: args.root.clone(),
            kernel: args.kernel.clone(),
            source: args.source.clone(),
            device: args.target.device.clone(),
            blob_device: args.target.blob_device.clone(),
            mountpoint: args.target.mountpoint.clone(),
            view_backend: args.view_backend.clone(),
            generation: args.generation,
        })
    }
}

pub(super) fn verify_prepared(
    request: &Verification,
) -> Result<Option<airlock_deployment_core::attachment::prepared::CheckedGeneration>> {
    use airlock_deployment_core::attachment::prepared::{
        Boot, CheckedGeneration, Descriptor, Expected, Layout, Manifest,
    };

    let artifact = &request.artifact;
    let path = artifact.join("prepared.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let root = &request.pool_root;
    let pool = root.to_str().context("non-UTF-8 prepared pool path")?;
    let descriptor: PreparedDescriptor = read(&path)?;
    let namespace = runtime_namespace(request.domain.as_str());
    let generation = descriptor.binding.identity.generation.get();
    let paths = store_paths(artifact, &request.system)?;
    let closure = closure_hash(&paths, &request.system, &request.root, &request.kernel);
    let manifest_path = records::manifest_path(root, &namespace, generation)?;
    ensure!(
        descriptor.files.contains_key(
            manifest_path
                .strip_prefix(root)?
                .to_str()
                .context("invalid manifest path")?
        ),
        "prepared manifest checksum missing"
    );
    verify_files(root, &descriptor.files, true)?;
    let manifest = records::load_generation(root, &namespace, generation)?;
    records::verified_root_image(root, manifest.details.root.as_ref())?;
    let store = manifest.store;
    ensure!(
        store.paths.as_ref().is_some_and(|recorded| {
            recorded
                .iter()
                .map(StorePath::as_str)
                .eq(paths.iter().map(String::as_str))
        }),
        "prepared paths mismatch"
    );

    // Record decoding and authenticated-byte hashing are external to this verified decision.
    let expected = Expected {
        boot: Boot {
            pool: pool.into(),
            namespace,
            system: request.system.clone(),
            root: request.root.clone(),
            kernel: request.kernel.clone(),
            closure,
        },
        layout: Layout {
            source: request.source.clone(),
            device: request.device.clone(),
            blob_device: request.blob_device.clone(),
            mountpoint: request.mountpoint.clone(),
            backend: request.view_backend.clone(),
        },
        number: request.generation.map(|g| g.get()),
    };
    let binding = descriptor.binding;
    let described = Descriptor {
        boot: Boot {
            pool: binding
                .pool_root
                .to_str()
                .context("non-UTF-8 descriptor pool path")?
                .into(),
            namespace: binding.identity.domain,
            system: binding.system.to_string(),
            root: binding.root_source,
            kernel: binding.kernel_name,
            closure: binding.closure_hash.to_string(),
        },
        number: generation,
    };
    let loaded = Manifest {
        boot: Boot {
            pool: pool.into(),
            namespace: manifest.domain,
            system: manifest.system.to_string(),
            root: manifest
                .details
                .root_source()
                .context("missing prepared root source")?
                .into(),
            kernel: manifest
                .details
                .kernel_name()
                .context("missing prepared kernel")?
                .into(),
            closure: store
                .closure_hash
                .context("missing prepared closure hash")?
                .to_string(),
        },
        layout: Layout {
            source: store.source.context("missing prepared closure source")?,
            device: store.device.context("missing prepared metadata device")?,
            blob_device: store.blob_device.context("missing prepared blob device")?,
            mountpoint: store.mountpoint.context("missing prepared mountpoint")?,
            backend: store
                .view_backend
                .context("missing prepared storage backend")?,
        },
        number: manifest.generation.get(),
    };
    Ok(Some(
        CheckedGeneration::check(&expected, &described, loaded)
            .context("prepared generation identity mismatch")?,
    ))
}

/// Immutable seed evidence written before installation.
#[derive(Serialize)]
pub(super) struct PreparedHostReport {
    /// Version of the unified seed receipt.
    schema: &'static str,
    /// Host boot systems present in this seed, in canonical order.
    systems: Vec<String>,
    /// Allocated size of the unified pool in bytes.
    pool_allocated_bytes: u64,
    /// Digest of the Nix registration being installed.
    registration_sha256: String,
    /// Builder accounting details attached to the seed receipt.
    builder_cache: super::build_cache::CacheSummary,
}

pub(super) fn prepare_host(
    seed: &Path,
    output: &Path,
    registration: &Path,
    system: &str,
    choices: &host::HostAliases,
    builder_closure: Option<&Path>,
) -> Result<PreparedHostReport> {
    let root = output.join("pool");
    progress::phase("Copying prepared guest pool", || {
        command(
            "cp",
            &[
                "-a",
                "--sparse=always",
                &seed.join("pool").to_string_lossy(),
                &root.to_string_lossy(),
            ],
            None,
        )
    })?;

    progress::phase("Preparing pool metadata", || {
        for path in std::iter::once(root.clone()).chain(descendants(&root)?) {
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() {
                fs::set_permissions(
                    path,
                    fs::Permissions::from_mode(metadata.permissions().mode() | 0o200),
                )?;
            }
        }
        for path in [
            root.join("admission.lock"),
            root.join("objects/segments.lock"),
        ] {
            ensure!(!path.is_symlink(), "seed coordination lock is a symlink");
            if path.try_exists()? {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        relocate_pool(&root, host::POOL, &root.to_string_lossy())?;
        Ok(())
    })?;

    let registration_text = fs::read_to_string(registration)?;
    let builder_registration = builder_closure
        .map(|path| fs::read_to_string(path.join("registration")))
        .transpose()?;
    if let Some(source) = builder_closure {
        let metadata: BuilderSeed = crate::state::read(&source.join("build-seed.json"))?;
        ensure!(
            metadata.registration_sha256.as_str() == hash(&source.join("registration"))?,
            "builder seed registration differs from its input record"
        );
    }
    for alias in choices.keys() {
        let specialisation = alias
            .strip_prefix(system)
            .and_then(|suffix| suffix.strip_prefix("/specialisation/"))
            .context("boot alias must belong to the configured host system")?;
        component(specialisation)?;
    }
    let mut systems = vec![system.to_owned()];
    systems.extend(choices.values().map(StorePath::to_string));
    systems.sort();
    systems.dedup();

    progress::phase("Publishing dom0 runtime store", || {
        host::publish(&root, system, &registration_text, &systems, false)
    })?;

    for role in ["sys-ctrl", "usr-assistant"] {
        if root
            .join("builders")
            .join(format!("{role}.json"))
            .try_exists()?
        {
            progress::phase(&format!("Preparing {role}-build-store"), || {
                host::refresh_builder(
                    &root,
                    role,
                    builder_registration
                        .as_deref()
                        .unwrap_or(&registration_text),
                    false,
                    None,
                    builder_closure
                        .map(|path| path.join("build-seed.json"))
                        .as_deref(),
                )
            })?;
        }
    }

    progress::phase("Sealing unified store", || {
        write(&root.join("host/aliases.json"), choices, 0o644)?;
        seal(&root)?;
        relocate_pool(&root, &root.to_string_lossy(), host::POOL)?;
        for path in children(&root.join("host/boots"))? {
            let mut record = host::read_boot_record(&root, &path)?;
            let blob = root.join(record.blob_map.strip_prefix(host::POOL)?);
            pool_path(&root, &blob)?;
            record.blob_map_sha256 = hash(&blob)?.parse()?;
            write(&path, &record, 0o644)?;
        }
        Ok(())
    })?;

    let fingerprints = progress::phase("Calculating unified-store checksums", || {
        let paths: Vec<_> = descendants(&root)?
            .into_iter()
            .filter(|path| {
                !path.is_symlink()
                    && path.is_file()
                    && path.file_name().is_some_and(|s| s != "root.img")
            })
            .collect();
        let total = paths.iter().try_fold(0u64, |total, path| {
            total
                .checked_add(fs::metadata(path)?.len())
                .context("checksum byte total overflow")
        })?;
        progress::bytes(total);
        let mut fingerprints = Fingerprints::new();

        for path in paths {
            let relative = path
                .strip_prefix(&root)?
                .to_str()
                .context("invalid seed file path")?;
            progress::detail(relative);
            fingerprints.insert(relative.into(), fingerprint(&root, relative)?);
        }

        Ok(fingerprints)
    })?;
    write(&output.join("pool-fingerprints.json"), &fingerprints, 0o644)?;

    progress::phase("Writing unified-store receipt", || {
        let receipt = PreparedHostReport {
            schema: "airlock.unified-seed.v1",
            systems,
            pool_allocated_bytes: host::allocated(&root)?,
            registration_sha256: hash(registration)?,
            builder_cache: super::build_cache::summary(&root)?,
        };
        // Preserve the existing lexical JSON key order in the seed evidence.
        write(
            &output.join("receipt.json"),
            &serde_json::to_value(&receipt)?,
            0o644,
        )?;
        Ok(receipt)
    })
}

/// Final storage accounting published when sealing a bootable image.
#[derive(Serialize)]
pub(super) struct HostInstallReport {
    /// Version of the host install report.
    schema: &'static str,
    /// Number of store objects preserved for independent recovery.
    recovery_objects: usize,
    /// Allocated bytes in the independent recovery store.
    recovery_allocated_bytes: u64,
    /// Number of ordinary store objects remaining outside the retained stores.
    ordinary_host_objects_remaining: usize,
    /// Bytes allocated by the sealed host and guest pool.
    pool_allocated_bytes: u64,
    /// Combined allocated bytes before removing ordinary store objects.
    installation_pool_plus_store_allocated_bytes: u64,
}

pub(super) fn install_host(
    root: &Path,
    recovery_paths: &Path,
    recovery_system: &str,
) -> Result<HostInstallReport> {
    #[derive(Deserialize)]
    struct BootstrapInventory {
        // The initial host view contributes its complete object inventory.
        store: BootstrapStore,
    }

    #[derive(Deserialize)]
    struct BootstrapStore {
        // Exact object roots used to compare the staging store before moving any files.
        paths: Vec<StorePath>,
    }

    let pool = root.join(host::POOL.trim_start_matches('/'));
    let recovery: BTreeSet<String> = fs::read_to_string(recovery_paths)?
        .lines()
        .map(str::to_owned)
        .collect();
    let mut admitted = BTreeSet::new();
    let records = children(&pool.join("host/boots"))?;
    ensure!(
        !records.is_empty() && !recovery.is_empty(),
        "missing host publication or recovery closure"
    );
    for path in records {
        let record: super::boot_artifacts::BootRecord = read(&path)?;
        let manifest = record
            .manifest
            .context("host bootstrap record has no manifest")?;
        let manifest = pool.join(manifest.strip_prefix(host::POOL)?);
        pool_path(&pool, &manifest)?;
        let inventory: BootstrapInventory = read(&manifest)?;
        admitted.extend(inventory.store.paths.into_iter().map(String::from));
    }

    let store = root.join("nix/store");
    let ordinary: BTreeSet<_> = children(&store)?
        .iter()
        .filter_map(|path| {
            path.file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.starts_with('.'))
                .map(|name| format!("/nix/store/{name}"))
        })
        .collect();
    ensure!(
        recovery.is_subset(&ordinary) && ordinary.is_subset(&admitted),
        "image store differs from published host/recovery inventory"
    );
    ensure!(
        recovery.contains(recovery_system),
        "recovery system absent from its closure"
    );
    ensure!(
        !super::boot_artifacts::inventory(&root.join("boot"), recovery_system)?.is_empty(),
        "independent recovery boot entry not installed"
    );

    let staging_bytes = host::allocated(&store)?;
    let pool_bytes = host::allocated(&pool)?;
    super::boot_artifacts::seal(&pool, &root.join("boot"), false, false)?;

    let destination = root.join("var/lib/airlock/recovery-store");
    mkdir_all(
        destination
            .parent()
            .context("missing recovery store parent")?,
    )?;
    mkdir(&destination)?;
    for path in children(&store)? {
        let name = path.file_name().context("missing store filename")?;
        if recovery.contains(&format!("/nix/store/{}", name.to_string_lossy())) {
            fs::rename(&path, destination.join(name))?;
        } else {
            remove(&path)?;
        }
    }

    let receipt = HostInstallReport {
        schema: "airlock.host-store.install.v1",
        recovery_objects: recovery.len(),
        recovery_allocated_bytes: host::allocated(&destination)?,
        ordinary_host_objects_remaining: 0,
        pool_allocated_bytes: pool_bytes,
        installation_pool_plus_store_allocated_bytes: pool_bytes + staging_bytes,
    };
    write(
        &root.join("var/lib/airlock/host-store-install.json"),
        &serde_json::to_value(&receipt)?,
        0o644,
    )?;
    rustix::fs::syncfs(&std::fs::File::open(root)?)?;
    Ok(receipt)
}
