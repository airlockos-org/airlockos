//! Prepare guest and builder generations before sealing their shared backing.

use super::*;

/// Evaluated guest or builder input produced by the image's Nix configuration.
#[derive(Deserialize)]
pub(crate) struct PreparedSpec {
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
    /// Persistent overlays to pin independently before publication.
    #[serde(default)]
    consumers: BTreeSet<airlock_nix_core::builder_store::Role>,
}

/// Successful preparation of the guest pool and its descriptors.
#[derive(Serialize)]
pub(crate) struct PreparedPoolReport {
    /// Completion state of the guest preparation operation.
    status: &'static str,
}

/// Admit the requested variants and publish descriptors over the sealed pool.
pub(crate) fn prepare_pool(
    root: &Path,
    descriptors: &Path,
    specs: &[PreparedSpec],
    runtime: &Path,
) -> Result<PreparedPoolReport> {
    let variants = assemble(root, descriptors, specs)?;
    let pool = seal(root, runtime)?;
    describe(pool, variants)?;
    Ok(PreparedPoolReport { status: "prepared" })
}

struct Variant {
    // Directory prepared for the boot descriptor.
    target: PathBuf,
    // Namespace authenticated again after relocation.
    domain: String,
    // Exact generation returned by admission.
    number: u64,
}

fn assemble(root: &Path, descriptors: &Path, specs: &[PreparedSpec]) -> Result<Vec<Variant>> {
    ensure!(!specs.is_empty(), "missing guest specifications");
    mkdir_all(descriptors)?;
    ensure_pool(root)?;
    crate::image_cache::install_segments(root, || {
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

        let args = Admission {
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
        };

        let result = if spec.builder == Some(true) {
            let text = fs::read_to_string(source.join("registration"))?;
            let paths = store_paths(&target, args.system)?;
            ensure!(
                crate::registration::parse(&text)?.keys().eq(paths.iter()),
                "builder registration differs from frozen view"
            );
            generations::admit_paths(&args, paths, Some(&text), None)?
        } else {
            generations::admit(&args)?
        };

        if spec.builder == Some(true) {
            builder::prepare(
                root,
                &result.manifest,
                &source.join("registration"),
                Some(&source.join("flake-inputs.json")),
                &spec.consumers,
                None,
            )?;
        }
        prepared.push(Variant {
            target,
            domain: domain.into(),
            number: result.identity.generation.get(),
        });
    }
    Ok(prepared)
}

fn describe(pool: SealedPool<'_>, variants: Vec<Variant>) -> Result<()> {
    let SealedPool { root, runtime } = pool;
    let mut fingerprints = BTreeMap::new();
    for Variant {
        target,
        domain,
        number,
    } in variants
    {
        let manifest = records::load_generation(root, &domain, number)?;
        let files = required_files(root, runtime, &manifest)?;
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
    Ok(())
}
