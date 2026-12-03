//! Frozen builder bases share package payloads while retaining their own Nix metadata.
//! A successor must include its predecessor's registrations until stopped-VM handoff completes.

use super::{fs::*, records, records::manifest::GenerationManifest, views};
use airlock_nix_core::{
    artifact::protocol::Object,
    build_cache::{BuilderDescriptor, BuilderIdentity, BuilderPredecessor, BuilderSchema},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Parsed registration record preserving Nix's exact dump/load representation.
#[derive(Clone)]
pub(super) struct Registration {
    // Exact record text, including informational deriver and hash encoding.
    pub(super) text: String,
    // Canonical hexadecimal NAR hash used to compare registrations.
    digest: String,
    // Uncompressed NAR size supplied to Nix's validity database.
    size: u64,
    // Complete set of referenced store roots, including self references.
    pub(super) references: BTreeSet<String>,
}

impl Registration {
    /// Read Nix's registered uncompressed size for observation without changing registration.
    pub(super) fn nar_size(&self) -> u64 {
        self.size
    }
}

pub(super) fn registration(source: &str) -> Result<BTreeMap<String, Registration>> {
    let lines: Vec<_> = source.lines().collect();
    let mut offset = 0;
    let mut output = BTreeMap::new();
    while offset < lines.len() {
        ensure!(lines.len() - offset >= 5, "truncated Nix registration");
        let path = lines[offset];
        entry(path)?;
        let raw_hash = lines[offset + 1];
        let digest = if let Some(encoded) = raw_hash.strip_prefix("sha256:") {
            ensure!(encoded.len() == 52, "invalid Nix hash length");
            let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
            let mut bytes = [0u8; 32];
            for character in encoded.bytes() {
                let mut carry = alphabet
                    .iter()
                    .position(|b| *b == character)
                    .context("invalid Nix base32 hash")? as u16;
                for byte in &mut bytes {
                    carry += *byte as u16 * 32;
                    *byte = carry as u8;
                    carry >>= 8;
                }
                ensure!(carry == 0, "Nix hash exceeds SHA256 width");
            }
            hex(&bytes)
        } else {
            ensure!(
                raw_hash.len() == 64
                    && raw_hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid registration hash"
            );
            raw_hash.to_owned()
        };
        let size = lines[offset + 2].parse()?;
        let count: usize = lines[offset + 4].parse()?;
        let end = offset
            .checked_add(5)
            .and_then(|n| n.checked_add(count))
            .context("registration count overflow")?;
        ensure!(end <= lines.len(), "truncated registration references");
        let references = lines[offset + 5..end]
            .iter()
            .map(|path| {
                entry(path)?;
                Ok((*path).to_owned())
            })
            .collect::<Result<BTreeSet<_>>>()?;
        let record = Registration {
            text: format!("{}\n", lines[offset..end].join("\n")),
            digest,
            size,
            references,
        };
        ensure!(
            output.insert(path.to_owned(), record).is_none(),
            "duplicate registration path"
        );
        offset = end;
    }
    ensure!(!output.is_empty(), "empty Nix registration");
    ensure!(
        output
            .values()
            .all(|r| r.references.iter().all(|path| output.contains_key(path))),
        "registration is not reference-complete"
    );
    Ok(output)
}

/// Cross-check the unchanged Nix dump/load bytes against the negotiated object inventory.
/// Nix owns hash-format conversion; this does not implement another Nix hash codec.
pub(super) fn verify_registration(source: &str, objects: &BTreeMap<String, &Object>) -> Result<()> {
    let records = registration(source)?;
    ensure!(
        records.keys().eq(objects.keys()),
        "build registration paths differ from inventory"
    );
    let ordered: Vec<_> = objects.iter().collect();
    for chunk in ordered.chunks(128) {
        let mut args = vec![
            "--extra-experimental-features",
            "nix-command",
            "hash",
            "convert",
            "--hash-algo",
            "sha256",
            "--to",
            "base16",
            "--",
        ];
        for (_, object) in chunk {
            let hash = &object.identity.nar_hash;
            ensure!(hash.len() <= 128, "oversized NAR hash");
            args.push(hash);
        }
        let converted = command("nix", &args, None)?;
        let hashes: Vec<_> = converted.lines().collect();
        ensure!(
            hashes.len() == chunk.len(),
            "incomplete Nix hash conversion"
        );
        for ((path, object), hash) in chunk.iter().zip(hashes) {
            let registered = records.get(*path).context("missing registration path")?;
            let references: BTreeSet<_> = object
                .identity
                .references
                .iter()
                .map(|path| path.as_str())
                .collect();
            ensure!(
                registered.digest == hash
                    && registered.size == object.identity.nar_size
                    && registered
                        .references
                        .iter()
                        .map(String::as_str)
                        .eq(references),
                "build registration differs from Nix object metadata"
            );
        }
    }
    Ok(())
}

pub(super) fn merge(inputs: &[&str]) -> Result<String> {
    let mut output: BTreeMap<String, Registration> = BTreeMap::new();
    for input in inputs {
        for (path, record) in registration(input)? {
            if let Some(old) = output.get(&path) {
                ensure!(
                    old.digest == record.digest
                        && old.size == record.size
                        && old.references == record.references,
                    "conflicting Nix registration: {path}"
                );
            } else {
                output.insert(path, record);
            }
        }
    }
    Ok(output.values().map(|r| r.text.as_str()).collect())
}

pub(super) fn reference_closure(
    records: &BTreeMap<String, Registration>,
    roots: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    let mut needed = BTreeSet::new();
    let mut pending: Vec<_> = roots.iter().cloned().collect();
    while let Some(path) = pending.pop() {
        if needed.insert(path.clone()) {
            pending.extend(
                records
                    .get(&path)
                    .with_context(|| format!("unregistered upper reference: {path}"))?
                    .references
                    .iter()
                    .cloned(),
            );
        }
    }
    Ok(needed)
}

pub(super) fn prepare(
    root: &Path,
    path: &Path,
    registration_source: &Path,
    offline: Option<&Path>,
    predecessor: Option<&BuilderDescriptor>,
) -> Result<BuilderDescriptor> {
    pool_path(root, path)?;
    let mut manifest: GenerationManifest = read(path)?;
    let domain = manifest.domain.clone();
    let generation = manifest.generation;
    let role = domain
        .strip_suffix("-build-store")
        .context("invalid builder role")?;
    let schema = BuilderSchema::for_role(role)?;
    ensure!(
        path == records::manifest_path(root, &domain, generation.get())?
            && records::checked_commit(root, &manifest)?,
        "builder generation is not committed"
    );
    let registration_bytes = fs::read(registration_source)?;
    let registration_text = std::str::from_utf8(&registration_bytes)?;
    let registered = registration(registration_text)?;
    let expected: BTreeSet<_> = manifest
        .store
        .paths
        .as_ref()
        .context("missing builder paths")?
        .iter()
        .map(StorePath::as_str)
        .collect();
    ensure!(
        registered
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            == expected,
        "builder registration differs from frozen view"
    );
    let seed_path = registration_source
        .parent()
        .context("missing builder source directory")?
        .join("build-seed.json");
    let seed: Option<Value> = crate::state::optional(&seed_path)?;
    if let Some(seed) = &seed {
        ensure!(
            seed["schema"] == "airlock.build-seed.v1",
            "unsupported builder seed metadata"
        );
        let roots: Vec<String> = serde_json::from_value(seed["inputs"]["roots"].clone())?;
        ensure!(
            !roots.is_empty() && roots.iter().all(|path| expected.contains(path.as_str())),
            "seed inputs are absent from builder registration"
        );
        let _: airlock_nix_core::identity::LockHash =
            serde_json::from_value(seed["registration_sha256"].clone())?;
        number(seed, "builder_nar_bytes")?;
        number(seed, "runtime_nar_bytes")?;
        number(seed, "build_only_nar_bytes")?;
    }
    let offline_bytes = match offline.filter(|path| path.exists()) {
        Some(path) => Some(fs::read(path)?),
        None => None,
    };
    if let Some(bytes) = &offline_bytes {
        let value: Value = serde_json::from_slice(bytes)?;
        ensure!(
            value["schema"] == "airlock.sys-agent-offline-inputs.v1",
            "unsupported offline flake inputs"
        );
        let inputs = value["inputs"]
            .as_object()
            .context("missing offline inputs")?;
        ensure!(!inputs.is_empty(), "empty offline inputs");
        for source in inputs.values() {
            let path = Path::new(source.as_str().context("invalid offline source path")?);
            ensure!(
                path.starts_with("/nix/store")
                    && !path.components().any(|c| matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )),
                "invalid offline source"
            );
            let name = path
                .strip_prefix("/nix/store")?
                .components()
                .next()
                .context("missing source root")?;
            let logical = format!(
                "/nix/store/{}",
                name.as_os_str().to_str().context("non-UTF8 offline path")?
            );
            ensure!(
                expected.contains(logical.as_str()),
                "offline input absent from builder base"
            );
        }
    }
    let predecessors = if let Some(previous) = predecessor {
        previous.identity.check_role(role)?;
        let old = records::load_generation(root, &domain, previous.identity.generation.get())?;
        ensure!(
            old.details.builder.as_ref() == Some(previous),
            "builder predecessor differs from committed base"
        );
        let old_path = &previous.metadata_image;
        pool_path(root, old_path)?;
        let old_registration = fs::read_to_string(
            old_path
                .parent()
                .context("missing builder parent")?
                .join("registration"),
        )?;
        ensure!(
            merge(&[&old_registration, registration_text])? == merge(&[registration_text])?,
            "builder successor drops previous registrations"
        );
        let mut history = previous.identity.predecessors().to_vec();
        history.push(BuilderPredecessor {
            generation: previous.identity.generation,
            closure_hash: previous.identity.closure_hash.clone(),
            registration_sha256: previous.identity.registration_sha256.clone(),
            extra: BTreeMap::new(),
        });
        Some(history)
    } else {
        None
    };
    let identity = BuilderIdentity {
        schema,
        domain: domain.parse()?,
        generation,
        closure_hash: manifest
            .store
            .closure_hash
            .clone()
            .context("missing builder closure hash")?,
        registration_sha256: hex(&Sha256::digest(&registration_bytes)).parse()?,
        flake_inputs_sha256: offline_bytes
            .as_ref()
            .map(|bytes| hex(&Sha256::digest(bytes)).parse())
            .transpose()?,
        predecessors,
        extra: BTreeMap::new(),
    };
    let directory = path.parent().context("missing builder directory")?;
    let image = directory.join("builder-store.erofs");
    fs::copy(
        manifest
            .store
            .binding
            .canonical_metadata_image
            .as_deref()
            .context("missing canonical metadata image")?,
        &image,
    )?;
    fs::set_permissions(&image, fs::Permissions::from_mode(0o644))?;
    let temporary = tempfile::tempdir_in(root.join("tmp"))?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
    let metadata = temporary.path().join(".airlock-builder");
    mkdir(&metadata)?;
    atomic(&metadata.join("registration"), &registration_bytes, 0o644)?;
    if let Some(bytes) = &offline_bytes {
        atomic(&metadata.join("flake-inputs.json"), bytes, 0o644)?;
    }
    write(&metadata.join("identity.json"), &identity, 0o644)?;
    if let Some(seed) = &seed {
        write(&metadata.join("build-seed.json"), seed, 0o444)?;
        write(&directory.join("build-seed.json"), seed, 0o444)?;
        manifest
            .details
            .diagnostics
            .insert("build_seed".into(), seed.clone());
    }
    mkdir(temporary.path().join(".links"))?;
    command(
        &tool("mkfs.erofs", "AIRLOCK_MKFS_EROFS"),
        &[
            "--quiet",
            "--incremental=data",
            "--all-root",
            "-T",
            "1",
            "-U",
            "00000000-0000-0000-0000-000000000001",
            image.to_str().context("invalid image path")?,
            temporary.path().to_str().context("invalid staging path")?,
        ],
        None,
    )?;
    fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
    File::open(&image)?.sync_all()?;
    let descriptor = BuilderDescriptor {
        identity,
        metadata_image_sha256: Some(hash(&image)?.parse()?),
        metadata_image: image,
    };
    manifest.details.builder = Some(descriptor.clone());
    atomic(&directory.join("registration"), &registration_bytes, 0o444)?;
    if let Some(bytes) = &offline_bytes {
        atomic(&directory.join("flake-inputs.json"), bytes, 0o444)?;
    }
    write(path, &manifest, 0o644)?;
    records::running(root, &domain, generation.get(), "builder-persistent", true)?;
    write(
        &root.join("builders").join(format!("{role}.json")),
        &descriptor,
        0o644,
    )?;
    Ok(descriptor)
}

pub(super) fn volume_configs(root: &Path, logical: &Path, pool: &str, role: &str) -> Result<Value> {
    ensure!(
        ["sys-ctrl", "usr-assistant"].contains(&role),
        "invalid builder role"
    );
    let descriptor_path = root.join("builders").join(format!("{role}.json"));
    if !descriptor_path.try_exists()? {
        return Ok(json!({}));
    }
    pool_path(root, &descriptor_path)?;
    let descriptor: BuilderDescriptor = read(&descriptor_path)?;
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let generation = descriptor.identity.generation.get();
    let manifest = records::load_generation(root, domain, generation)?;
    ensure!(
        manifest.details.builder.as_ref() == Some(&descriptor),
        "builder descriptor differs from committed generation"
    );
    let pin_path = records::running_path(root, domain, generation, "builder-persistent")?;
    let pin = records::running::RunningRef::read(root, &pin_path)?;
    let map_path = root.join(
        manifest
            .store
            .binding
            .canonical_blob_map
            .strip_prefix(logical)?,
    );
    pool_path(root, &map_path)?;
    let map: Value = read(&map_path)?;
    let references = views::references(
        &map,
        &format!("running:{domain}:{generation}:builder-persistent"),
    )?;
    ensure!(
        pin.physical_references.as_ref() == Some(&references)
            && pin.closure_hash.as_ref() == manifest.store.closure_hash.as_ref()
            && pin.closure_hash.is_some(),
        "builder persistent pin mismatch"
    );
    configs_for_generation(root, logical, pool, domain, &manifest)
}

/// Describe an authenticated retained builder base, including approved predecessors.
pub(super) fn configs_for_generation(
    root: &Path,
    logical: &Path,
    pool: &str,
    domain: &str,
    manifest: &GenerationManifest,
) -> Result<Value> {
    let descriptor = manifest
        .details
        .builder
        .as_ref()
        .context("missing builder descriptor")?;
    let generation = manifest.generation.get();
    let closure_hash = manifest
        .store
        .closure_hash
        .as_ref()
        .context("missing builder closure hash")?;
    let role = domain
        .strip_suffix("-build-store")
        .context("invalid builder namespace")?;
    descriptor.identity.check_role(role)?;
    ensure!(
        descriptor.identity.generation == manifest.generation
            && descriptor.identity.closure_hash == *closure_hash
            && manifest.domain == domain,
        "builder manifest identity mismatch"
    );
    let map_path = &manifest.store.binding.canonical_blob_map;
    let relocate_path =
        |path: &Path| -> Result<PathBuf> { Ok(root.join(path.strip_prefix(logical)?)) };
    pool_path(root, &relocate_path(map_path)?)?;
    let mut result = json!({});
    for name in ["builder-store", "builder-data"] {
        let mut volume = json!({
            "pool": pool,
            "rw": false,
            "snap_on_start": false,
            "save_on_stop": true,
            "source": null,
            "revisions_to_keep": 0,
            "domain_name": domain,
            "generation": generation.to_string(),
            "closure_hash": closure_hash,
            "manifest_path": records::manifest_path(logical,domain,generation)?,
            "name": name,
            "vid": format!("domains/{domain}/generations/{generation}/{name}"),
        });
        if name == "builder-data" {
            volume["view_kind"] = json!("erofs-blob-map");
            volume["blob_map_path"] = json!(map_path);
            let size = manifest.store.blob_logical_size;
            volume["blob_logical_size"] = json!(size);
            volume["size"] = json!(size);
        } else {
            let path = &descriptor.metadata_image;
            let physical = relocate_path(path)?;
            pool_path(root, &physical)?;
            ensure!(
                fs::metadata(&physical)?.permissions().mode() & 0o222 == 0,
                "builder metadata is writable"
            );
            volume["view_kind"] = json!("metadata-image");
            volume["view_path"] = json!(path);
            volume["size"] = json!(fs::metadata(physical)?.len());
        }
        result[name] = volume;
    }
    Ok(result)
}

fn predecessors_to_release(
    root: &Path,
    role: &str,
    descriptor: &BuilderDescriptor,
) -> Result<Vec<(GenerationManifest, PathBuf)>> {
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let current = descriptor.identity.generation;
    let mut seen = BTreeSet::new();
    let mut pending = Vec::new();
    for previous in descriptor.identity.predecessors() {
        let generation = previous.generation.get();
        ensure!(
            previous.generation < current && seen.insert(generation),
            "invalid builder predecessor history"
        );
        let path = records::manifest_path(root, domain, generation)?;
        let pin = records::running_path(root, domain, generation, "builder-persistent")?;
        pool_path(root, &path)?;
        pool_path(root, &pin)?;
        if !path.try_exists()? {
            ensure!(
                !pin.try_exists()?,
                "builder pin has no committed generation"
            );
            continue;
        }
        let manifest = records::load_generation(root, domain, generation)?;
        ensure!(
            manifest.store.closure_hash.as_ref() == Some(&previous.closure_hash)
                && manifest.details.builder.as_ref().is_some_and(|base| {
                    base.identity.registration_sha256 == previous.registration_sha256
                }),
            "builder predecessor identity mismatch"
        );
        let retained = manifest
            .retention
            .as_ref()
            .context("invalid builder retention")?
            .retain;
        if retained || pin.try_exists()? {
            pending.push((manifest, path));
        }
    }
    Ok(pending)
}

pub(super) fn release_predecessors(
    root: &Path,
    role: &str,
    descriptor: &BuilderDescriptor,
) -> Result<Value> {
    descriptor.identity.check_role(role)?;
    let domain = descriptor.identity.domain.as_str();
    let current = records::load_generation(root, domain, descriptor.identity.generation.get())?;
    let descriptor_path = root.join("builders").join(format!("{role}.json"));
    pool_path(root, &descriptor_path)?;
    ensure!(
        current.details.builder.as_ref() == Some(descriptor)
            && current.store.closure_hash.as_ref() == Some(&descriptor.identity.closure_hash)
            && read::<BuilderDescriptor>(&descriptor_path)? == *descriptor,
        "builder descriptor changed during attachment"
    );
    let pending = predecessors_to_release(root, role, descriptor)?;
    // Validate the whole history before releasing anything. A retry only needs
    // to finish entries whose retention flag or persistent pin still remains.
    for (mut manifest, path) in pending {
        use airlock_deployment_core::retention::Pin;
        let retention = manifest
            .retention
            .as_mut()
            .context("invalid builder retention")?;
        let pin = Pin::classify(retention.retain, retention.updated_at.is_some());
        if matches!(pin, Pin::Automatic) {
            retention.retain = false;
            write(&path, &manifest, 0o644)?;
        }
        records::running(
            root,
            &manifest.domain,
            manifest.generation.get(),
            "builder-persistent",
            false,
        )?;
    }
    Ok(json!({"released":true}))
}
