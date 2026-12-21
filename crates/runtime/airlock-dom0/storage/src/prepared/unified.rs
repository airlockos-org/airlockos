//! Build a private unified host seed and publish evidence only after sealing.

use super::*;

/// Immutable seed evidence written before installation.
#[derive(Serialize)]
pub(crate) struct PreparedHostReport {
    /// Version of the unified seed receipt.
    schema: &'static str,
    /// Host boot systems present in this seed, in canonical order.
    systems: Vec<String>,
    /// Allocated size of the unified pool in bytes.
    pool_allocated_bytes: u64,
    /// Digest of the Nix registration being installed.
    registration_sha256: String,
    /// Builder accounting details attached to the seed receipt.
    builder_cache: crate::build_cache::CacheSummary,
}

/// Bind the complete registered host and its builders to the installed pool.
pub(crate) fn prepare_host(
    seed: &Path,
    output: &Path,
    registration: &Path,
    system: &str,
    choices: &host::HostAliases,
    builder_closure: Option<&Path>,
) -> Result<PreparedHostReport> {
    let root = output.join("pool");
    copy_guest(seed, &root)?;
    let systems = host::boot_choices(system, choices)?
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
    let published = assemble(&root, registration, system, &systems, builder_closure)?;
    let sealed = progress::phase("Sealing unified store", || {
        write(&root.join("host/aliases.json"), choices, 0o644)?;
        let pool = seal(&root, Path::new(host::POOL))?;
        bind_maps(&pool)?;
        let checked = host::verified_seed(pool.root)?;
        ensure!(
            checked.receipt().generation == published.receipt().generation
                && checked.receipt().system == published.receipt().system
                && checked.receipt().registration_sha256 == published.receipt().registration_sha256,
            "host changed during image sealing"
        );
        Ok(checked)
    })?;
    publish(output, systems, sealed)
}

fn copy_guest(seed: &Path, root: &Path) -> Result<()> {
    progress::phase("Copying prepared guest pool", || {
        crate::exec::image::copy_pool(&seed.join("pool"), root)
    })?;

    progress::phase("Preparing pool metadata", || {
        for path in std::iter::once(root.to_owned()).chain(descendants(root)?) {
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
        relocate_pool(root, Path::new(host::POOL), root)?;
        Ok(())
    })?;

    Ok(())
}

fn assemble(
    root: &Path,
    registration: &Path,
    system: &str,
    systems: &[String],
    builder_closure: Option<&Path>,
) -> Result<host::ValidatedHost> {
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
    let checked = progress::phase("Publishing dom0 runtime store", || {
        host::publish(root, system, &registration_text, systems, false)
    })?;

    for role in ["sys-ctrl", "usr-assistant"] {
        if builder::descriptor_path(root, role).try_exists()? {
            progress::phase(&format!("Preparing {role}-build-store"), || {
                builder::refresh(
                    root,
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

    Ok(checked)
}

// Relocation changes the bytes of the external address map. Hash the final
// map once even when multiple boot choices share the same backing.
fn bind_maps(pool: &SealedPool<'_>) -> Result<()> {
    let root = pool.root;
    let mut digests = BTreeMap::new();
    for path in children(&root.join("host/boots"))? {
        let mut record = host::read_boot_record(root, &path)?;
        let blob = root.join(record.blob_map.strip_prefix(pool.runtime)?);
        pool_path(root, &blob)?;
        if !digests.contains_key(&blob) {
            digests.insert(blob.clone(), hash(&blob)?);
        }
        record.blob_map_sha256 = digests[&blob].parse()?;
        write(&path, &record, 0o644)?;
    }
    Ok(())
}

fn inventory(root: &Path) -> Result<Fingerprints> {
    progress::phase("Calculating unified-store checksums", || {
        let paths: Vec<_> = descendants(root)?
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
                .strip_prefix(root)?
                .to_str()
                .context("invalid seed file path")?;
            progress::detail(relative);
            fingerprints.insert(relative.into(), fingerprint(root, relative)?);
        }

        Ok(fingerprints)
    })
}

fn publish(
    output: &Path,
    systems: Vec<String>,
    checked: host::ValidatedHost,
) -> Result<PreparedHostReport> {
    let root = checked.pool();
    let fingerprints = inventory(root)?;
    write(&output.join("pool-fingerprints.json"), &fingerprints, 0o644)?;

    failpoint("image-before-receipt")?;
    progress::phase("Writing unified-store receipt", || {
        let receipt = PreparedHostReport {
            schema: "airlock.unified-seed.v1",
            systems,
            pool_allocated_bytes: host::allocated(root)?,
            registration_sha256: checked.receipt().registration_sha256.to_string(),
            builder_cache: crate::build_cache::summary(root)?,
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
