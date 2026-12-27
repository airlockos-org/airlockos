//! Reuse selected, signed application dependencies at the next disposable launch.
//! A guest cannot supply a registration. Build one from measured transfers only,
//! then use Nix's signature verifier before changing the shared read-only base.

use super::{DOMAIN, builder, records};
use crate::{
    exec::image,
    fs::{pool_path, read},
    segments,
};
use airlock_nix_core::{
    artifact::{
        hex,
        protocol::{Object, binary_signature},
    },
    build_cache::BuilderDescriptor,
    identity::TreeHash,
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

// Bound extra work on a worker launch. Larger closures use normal substitution.
const MAX_OBJECTS: usize = 256;
const MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binary {
    // Immutable output reached from the application's profile.
    path: StorePath,
    // NAR digest independently measured on the controller.
    hash: String,
    // Exact NAR length included in the signed fingerprint.
    bytes: u64,
    // Direct references, including any self-reference.
    references: BTreeSet<StorePath>,
    // Digest of the transferred tar tree admitted by dom0.
    tree: TreeHash,
    // Untrusted signature until Nix verifies the entire identity.
    signature: String,
}

/// Capture only new payloads, never claims about already admitted bytes.
pub(crate) fn candidates(
    objects: &BTreeMap<String, &Object>,
    existing: &BTreeSet<String>,
) -> Vec<Binary> {
    let mut profiles = objects
        .values()
        .filter(|o| o.identity.path.is_applications());
    let Some(profile) = profiles.next() else {
        return Vec::new();
    };
    if profiles.next().is_some() {
        return Vec::new();
    }
    let mut pending: Vec<_> = profile.identity.references.iter().collect();
    let mut seen = BTreeSet::new();
    let mut outputs = Vec::new();
    let mut bytes = 0u64;
    while let Some(path) = pending.pop() {
        if !seen.insert(path) {
            continue;
        }
        let Some(object) = objects.get(path.as_str()) else {
            return Vec::new();
        };
        let id = &object.identity;
        pending.extend(&id.references);
        if existing.contains(path.as_str())
            || path.is_applications()
            || path.as_str().ends_with(".drv")
        {
            continue;
        }
        if let (Some(signature), Some(tree)) = (&id.signature, &object.tree_hash) {
            bytes = bytes.saturating_add(id.nar_size);
            if outputs.len() >= MAX_OBJECTS || bytes > MAX_BYTES {
                return Vec::new();
            }
            outputs.push(Binary {
                path: path.clone(),
                hash: id.nar_hash.clone(),
                bytes: id.nar_size,
                references: id.references.iter().cloned().collect(),
                tree: tree.clone(),
                signature: signature.clone(),
            });
        }
    }
    outputs
}

type Objects = BTreeMap<StorePath, Binary>;

/// Retain complete subgraphs, including cycles. An unsigned dependency excludes
/// its dependants, but cannot exclude unrelated signed outputs.
fn complete(outputs: &mut Objects, base: &BTreeSet<&str>) {
    outputs.retain(|path, _| !base.contains(path.as_str()));
    loop {
        let before = outputs.keys().cloned().collect::<BTreeSet<_>>();
        outputs.retain(|_, binary| {
            binary
                .references
                .iter()
                .all(|reference| base.contains(reference.as_str()) || before.contains(reference))
        });
        if outputs.len() == before.len() {
            break;
        }
    }
}

fn selected(root: &Path) -> Result<Objects> {
    let mut outputs = Objects::new();
    for guest in airlock_machine_core::model::APPLICATION_GUESTS {
        let domain = crate::runtime_namespace(guest);
        let Some(generation) = records::current(root, &domain)? else {
            continue;
        };
        let manifest = records::load_generation(root, &domain, generation)?;
        if !manifest.retained_transfer("sys-ctrl") || manifest.details.binaries.is_empty() {
            continue;
        }
        let paths = manifest.store.paths.context("missing selected inventory")?;
        for binary in manifest.details.binaries {
            ensure!(
                paths.binary_search(&binary.path).is_ok()
                    && !binary.path.is_applications()
                    && !binary.path.as_str().ends_with(".drv"),
                "unselected application dependency"
            );
            ensure!(
                outputs
                    .get(&binary.path)
                    .is_none_or(|other| *other == binary),
                "conflicting application dependency"
            );
            outputs.insert(binary.path.clone(), binary);
        }
    }
    Ok(outputs)
}

fn name(path: &StorePath) -> &str {
    path.as_str().rsplit('/').next().expect("store basename")
}

/// Construct the signature check and registration from the same typed values.
/// The metadata cache is local, short lived, and contains no downloadable payload.
fn verified_registration(root: &Path, outputs: &Objects) -> Result<String> {
    ensure!(
        outputs.len() <= MAX_OBJECTS
            && outputs
                .values()
                .fold(0u64, |sum, o| sum.saturating_add(o.bytes))
                <= MAX_BYTES,
        "application cache budget exceeded"
    );
    let cache = tempfile::tempdir_in(root.join("tmp"))?;
    fs::write(
        cache.path().join("nix-cache-info"),
        "StoreDir: /nix/store\n",
    )?;
    let converted = image::hashes(outputs.values().map(|o| o.hash.as_str()))?;
    ensure!(
        converted.lines().count() == outputs.len(),
        "incomplete binary hash conversion"
    );
    let mut registration = String::new();
    let mut keys = BTreeSet::new();
    for (binary, digest) in outputs.values().zip(converted.lines()) {
        let path = &binary.path;
        let key = &name(path)[..32];
        ensure!(
            keys.insert(key) && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid cache key or digest"
        );
        let signature = binary_signature(Some(std::slice::from_ref(&binary.signature)))
            .context("invalid Nix signature encoding")?;
        let stored =
            segments::reusable(root, path.as_str())?.context("missing application dependency")?;
        ensure!(
            stored.tree_hash() == &binary.tree,
            "application dependency identity changed"
        );
        let references = binary
            .references
            .iter()
            .map(name)
            .collect::<Vec<_>>()
            .join(" ");
        let size = binary.bytes;
        let info = format!(
            "StorePath: {path}\nURL: {key}.nar\nCompression: none\nFileHash: sha256:{digest}\nFileSize: {size}\nNarHash: sha256:{digest}\nNarSize: {size}\nReferences: {references}\nSig: {signature}\n"
        );
        fs::write(cache.path().join(format!("{key}.narinfo")), info)?;
        registration.push_str(&format!(
            "{path}\n{digest}\n{size}\n\n{count}\n",
            count = binary.references.len()
        ));
        for reference in &binary.references {
            registration.push_str(reference.as_str());
            registration.push('\n');
        }
    }
    image::verify_signatures(cache.path(), outputs.keys().map(StorePath::as_str))?;
    Ok(registration)
}

fn prepare(root: &Path) -> Result<Option<String>> {
    let mut outputs = selected(root)?;
    if outputs.is_empty() {
        return Ok(None);
    }
    let descriptor = builder::descriptor_path(root);
    pool_path(root, &descriptor)?;
    let current: BuilderDescriptor = read(&descriptor)?;
    current.identity.check()?;
    let generation = current.identity.generation.get();
    let manifest = records::load_generation(root, DOMAIN, generation)?;
    ensure!(
        builder::bound_base(&manifest)? == &current,
        "builder base changed"
    );
    let paths = manifest.store.paths.context("missing builder inventory")?;
    complete(&mut outputs, &paths.iter().map(StorePath::as_str).collect());
    if outputs.is_empty() {
        return Ok(None);
    }
    let path = records::manifest_path(root, DOMAIN, generation)?.with_file_name("registration");
    pool_path(root, &path)?;
    let mut registration = fs::read_to_string(path)?;
    ensure!(
        hex(&Sha256::digest(&registration)) == current.identity.registration_sha256.as_str(),
        "builder registration changed"
    );
    registration.push_str(&verified_registration(root, &outputs)?);
    Ok(Some(registration))
}

/// Pool exclusion covers selection through publication. A cache miss has no
/// side effects. Once publication starts its normal recovery rules apply.
pub(super) fn warm(root: &Path) -> Result<()> {
    match prepare(root) {
        Ok(Some(registration)) => {
            builder::extend(root, &registration)?;
        }
        Ok(None) => {}
        Err(error) => eprintln!("Skipping optional application cache: {error:#}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(name: &str) -> StorePath {
        format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-{name}")
            .parse()
            .unwrap()
    }

    fn object(name: &str, references: &[&str]) -> Object {
        serde_json::from_value(serde_json::json!({
            "path":path(name), "entry":name, "fragment":name, "nar_size":1024, "nar_hash":"fixture",
            "tree_hash":"b".repeat(64), "signature":"claim",
            "references": references.iter().map(|name|path(name)).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    #[test]
    fn only_new_profile_dependencies_with_complete_signed_graphs_can_be_added() {
        let mut unsigned = object("unsigned", &[]);
        unsigned.identity.signature = None;
        let values = [
            object("airlock-applications-v1", &["app", "other", "inputs.drv"]),
            object("app", &["app", "lib"]),
            object("lib", &["app", "base"]),
            object("base", &[]),
            object("other", &["unsigned"]),
            unsigned,
            object("inputs.drv", &[]),
            object("unrelated", &[]),
        ];
        let objects = values
            .iter()
            .map(|o| (o.identity.path.to_string(), o))
            .collect();
        let base = path("base");
        let additions = candidates(&objects, &BTreeSet::from([base.to_string()]));
        let mut outputs: Objects = additions.into_iter().map(|b| (b.path.clone(), b)).collect();
        assert_eq!(outputs.len(), 3);
        complete(&mut outputs, &BTreeSet::from([base.as_str()]));
        assert!(outputs.keys().eq([path("app"), path("lib")].iter()));
        complete(&mut outputs, &BTreeSet::new());
        assert!(outputs.is_empty());
    }
}
