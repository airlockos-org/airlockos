//! Authenticate prepared inventories once per operation and check boot bindings.

use super::*;

/// Check the explicit file inventory, optionally trusting previously sealed payloads.
pub(crate) fn verify_files(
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

/// Coverage of a successful prepared-pool verification.
#[derive(Serialize)]
pub(crate) struct VerifiedOutputs {
    /// Completion of both checksum and root-artifact checks.
    status: airlock_nix_core::admission::CheckStatus,
    /// Number of prepared descriptors checked.
    variants: usize,
    /// Number of unique pool files authenticated.
    files: usize,
}

/// Authenticate each file once across descriptors of the same immutable pool, within this call only.
pub(crate) fn verify_outputs(root: &Path, descriptors: &Path) -> Result<VerifiedOutputs> {
    let mut selections = Vec::new();
    let mut files = Fingerprints::new();
    for directory in children(descriptors)? {
        if !fs::symlink_metadata(&directory)?.is_dir() {
            continue;
        }
        let path = directory.join("prepared.json");
        ensure!(path.try_exists()?, "prepared descriptor missing");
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
        let manifest = records::load_generation(root, &identity.domain, identity.generation.get())?;
        let required = required_files(root, &descriptor.binding.pool_root, &manifest)?;
        ensure!(
            required.iter().eq(descriptor.files.keys()),
            "incomplete prepared inventory"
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
        let binding = &descriptor.binding;
        ensure!(
            binding.system == manifest.system
                && Some(binding.root_source.as_str()) == manifest.details.root_source()
                && Some(binding.kernel_name.as_str()) == manifest.details.kernel_name()
                && Some(&binding.closure_hash) == manifest.store.closure_hash.as_ref(),
            "prepared descriptor differs from committed generation"
        );
        selections.push(manifest.details.root);
    }
    ensure!(!selections.is_empty(), "prepared store has no descriptors");

    // Check agreement before reading shared bytes; retain every variant's root-artifact validation.
    let count = verify_files(root, &files, false)?;
    for selection in &selections {
        records::verified_root_image(root, selection.as_ref())?;
    }

    Ok(VerifiedOutputs {
        status: airlock_nix_core::admission::CheckStatus::Passed,
        variants: selections.len(),
        files: count,
    })
}

/// Software identity supplied independently of a prepared descriptor.
/// JSON decoding belongs to the image CLI; native setup constructs this value directly.
#[derive(serde::Deserialize)]
pub(crate) struct Verification {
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

impl TryFrom<&crate::domain_cli::Ensure> for Verification {
    type Error = anyhow::Error;

    fn try_from(args: &crate::domain_cli::Ensure) -> Result<Self> {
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

/// Authenticate an installed generation against the caller's exact boot request.
pub(crate) fn verify_prepared(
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
    ensure!(
        required_files(root, root, &manifest)?
            .iter()
            .eq(descriptor.files.keys()),
        "incomplete prepared inventory"
    );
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
