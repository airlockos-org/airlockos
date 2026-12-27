//! Reconstruct a private, one-use Nix file cache. The sender cannot supply
//! filenames, URLs, compression commands or import flags. No bytes reach the
//! controller overlay until the entire requested set has been measured.
use super::{Candidate, Inventory, StorePath, records};
use airlock_nix_core::{
    build_cache::{MAX_BYTES, MAX_PATHS},
    runtime::{
        process,
        protocol::{
            Action,
            worker::{self, Object},
        },
    },
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    process::Command,
    time::Duration,
};
use tempfile::TempDir;

const STAGING: &str = "worker-cache-";

/// Called while holding the exclusive controller operation lock. Only remove
/// one-use transfer directories. Never follow links or walk the store itself.
pub(super) fn reclaim(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if let Some(suffix) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(STAGING))
            && suffix.len() == 16
            && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            ensure!(
                entry.file_type()?.is_dir(),
                "unexpected worker staging entry"
            );
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(())
}

pub(super) struct Pending {
    // Immutable result whose closure the worker offered.
    result: StorePath,
    // Exact, reference-complete inventory selected for this build.
    inventory: Inventory,
    // Absent local objects in deterministic byte order.
    missing: Vec<StorePath>,
}

/// The only type allowed to invoke the private importer.
pub(super) struct Verified {
    // Local cache containing measured archives and generated metadata only.
    cache: TempDir,
    // Result and metadata to recheck after Nix has registered the objects.
    pending: Pending,
}

fn digest(object: &Object) -> Result<[u8; 32]> {
    let hash = object
        .nar_hash
        .strip_prefix("sha256-")
        .context("expected SHA-256 NAR hash")?;
    STANDARD
        .decode(hash)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid NAR digest length"))
}

fn basename(path: &StorePath) -> &str {
    path.as_str()
        .strip_prefix("/nix/store/")
        .expect("typed store path")
}

fn reachable<'a>(
    candidate: &Candidate,
    inventory: &'a Inventory,
) -> Result<BTreeSet<&'a StorePath>> {
    ensure!(
        !inventory.is_empty() && inventory.len() <= MAX_PATHS,
        "worker object count exceeds budget"
    );
    let publication = candidate.job.header.action == Action::MachineBuild;
    ensure!(
        publication == candidate.recipe.is_some() && !candidate.result.as_str().ends_with(".drv"),
        "unexpected result type"
    );
    let mut hashes = BTreeSet::new();
    let mut outputs: BTreeMap<&StorePath, Vec<&StorePath>> = BTreeMap::new();
    let mut bytes = 0u64;
    for (path, object) in inventory {
        bytes = bytes
            .checked_add(object.nar_size)
            .context("archive size overflow")?;
        ensure!(
            object.nar_size > 0 && bytes <= MAX_BYTES && hashes.insert(&basename(path)[..32]),
            "invalid NAR size or duplicate store key"
        );
        digest(object)?;
        if let Some(drv) = &object.deriver {
            ensure!(drv.as_str().ends_with(".drv"), "invalid deriver");
            if publication {
                outputs.entry(drv).or_default().push(path);
            }
        }
    }
    // Follow only declared references and outputs of retained recipes.
    let mut stack = vec![&candidate.result];
    if let Some(drv) = &candidate.recipe {
        ensure!(drv.as_str().ends_with(".drv"), "invalid build recipe");
        stack.push(drv);
    }
    let mut seen = BTreeSet::new();
    while let Some(path) = stack.pop() {
        let (key, object) = inventory
            .get_key_value(path)
            .context("missing closure member")?;
        if seen.insert(key) {
            stack.extend(&object.references);
            if let Some(paths) = outputs.get(path) {
                stack.extend(paths);
            }
        }
    }
    if !publication {
        ensure!(
            seen.len() == inventory.len(),
            "unexpected objects outside the deployment closure"
        );
    }
    Ok(seen)
}

/// Image registrations can omit a derivation link. Those objects are already
/// local and rechecked after import. Never request unrelated bytes.
fn check_missing(reachable: &BTreeSet<&StorePath>, missing: &[StorePath]) -> Result<()> {
    ensure!(
        missing.iter().all(|path| reachable.contains(path)),
        "unrelated new worker objects"
    );
    Ok(())
}

fn absent(paths: &[StorePath]) -> Result<Vec<StorePath>> {
    let mut missing = BTreeSet::new();
    for chunk in paths.chunks(256) {
        let mut command = Command::new("airlock-config-nix-store");
        command
            .args(["--check-validity", "--print-invalid"])
            .args(chunk.iter().map(StorePath::as_str));
        let output = process::run(&mut command, None, Some(Duration::from_secs(120)))?
            .checked("query controller store")?;
        for line in std::str::from_utf8(&output)?.lines() {
            let path: StorePath = line.parse()?;
            ensure!(
                chunk.binary_search(&path).is_ok() && missing.insert(path),
                "invalid missing-object observation"
            );
        }
    }
    Ok(missing.into_iter().collect())
}

impl Pending {
    pub(super) fn new(candidate: Candidate, inventory: Inventory) -> Result<Self> {
        let reachable = reachable(&candidate, &inventory)?;
        let missing = absent(&inventory.keys().cloned().collect::<Vec<_>>())?;
        check_missing(&reachable, &missing)?;
        let bytes: u64 = missing.iter().map(|p| inventory[p].nar_size).sum();
        let stat = rustix::fs::statvfs(records::root()?)?;
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        ensure!(
            free >= 2 * bytes + 2 * 1024 * 1024 * 1024,
            "insufficient private storage for build transfer"
        );
        Ok(Self {
            result: candidate.result,
            inventory,
            missing,
        })
    }

    pub(super) fn missing(&self) -> &[StorePath] {
        &self.missing
    }

    pub(super) fn receive(self, input: &mut impl Read) -> Result<Verified> {
        let cache = tempfile::Builder::new()
            .prefix(STAGING)
            .rand_bytes(16)
            .tempdir_in(records::root()?)?;
        fs::write(
            cache.path().join("nix-cache-info"),
            "StoreDir: /nix/store\n",
        )?;
        for path in &self.missing {
            stage(cache.path(), path, &self.inventory[path], input)?;
        }
        Ok(Verified {
            cache,
            pending: self,
        })
    }
}

fn stage(cache: &Path, path: &StorePath, object: &Object, input: &mut impl Read) -> Result<()> {
    let key = &basename(path)[..32];
    let size = object.nar_size;
    let mut archive = File::create_new(cache.join(format!("{key}.nar")))?;
    let mut hasher = Sha256::new();
    let mut left = size;
    let mut buffer = vec![0; 128 * 1024];
    while left > 0 {
        let n = left.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..n])?;
        hasher.update(&buffer[..n]);
        archive.write_all(&buffer[..n])?;
        left -= n as u64;
    }
    let measured = hasher.finalize();
    ensure!(measured[..] == digest(object)?, "worker NAR hash mismatch");
    let references = object
        .references
        .iter()
        .map(basename)
        .collect::<Vec<_>>()
        .join(" ");
    let mut metadata = File::create_new(cache.join(format!("{key}.narinfo")))?;
    writeln!(
        metadata,
        "StorePath: {path}
URL: {key}.nar
Compression: none
FileHash: sha256:{measured:x}
FileSize: {size}
NarHash: sha256:{measured:x}
NarSize: {size}
References: {references}"
    )?;
    if let Some(signature) =
        airlock_nix_core::artifact::protocol::binary_signature(object.signatures.as_deref())
    {
        writeln!(metadata, "Sig: {signature}")?;
    }
    if let Some(deriver) = &object.deriver {
        writeln!(metadata, "Deriver: {}", basename(deriver))?;
    }
    Ok(())
}

/// Recheck the entire local graph, including the recipes needed for publication.
/// A lost private store or a different immutable base is a miss, never permission
/// to substitute missing objects over the network.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Imported {
    // Root descriptor for the verified job.
    pub result: StorePath,
    // Canonical order of the objects checked after transfer.
    paths: Vec<StorePath>,
    // Bind the descriptor to the local Nix registrations, including derivation links.
    fingerprint: [u8; 32],
}

impl Imported {
    fn fingerprint(result: &StorePath, observed: &Inventory) -> Result<[u8; 32]> {
        let mut digest = Sha256::new();
        serde_json::to_writer(&mut digest, &(result, observed))?;
        Ok(digest.finalize().into())
    }

    pub(super) fn available(&self) -> Result<bool> {
        ensure!(
            self.paths.len() <= MAX_PATHS
                && self.paths.windows(2).all(|pair| pair[0] < pair[1])
                && self.paths.binary_search(&self.result).is_ok(),
            "invalid retained guest inventory"
        );
        if !absent(&self.paths)?.is_empty() {
            return Ok(false);
        }
        let observed = worker::inventory(&self.paths)?;
        Ok(self.fingerprint == Self::fingerprint(&self.result, &observed)?)
    }
}

impl Verified {
    pub(super) fn import(self) -> Result<Imported> {
        if !self.pending.missing.is_empty() {
            let cache = format!("file://{}", self.cache.path().display());
            // Only the generated local cache is a source. The private overlay
            // wrapper fixes the destination. No substitute or builder is used.
            process::run(
                Command::new("airlock-config-nix").args([
                    "copy",
                    "--offline",
                    "--no-check-sigs",
                    "--all",
                    "--from",
                    &cache,
                ]),
                None,
                Some(Duration::from_secs(1800)),
            )?
            .checked("copy verified build closure")?;
        }
        let paths = self.pending.inventory.keys().cloned().collect::<Vec<_>>();
        let observed = worker::inventory(&paths)?;
        for (path, object) in &self.pending.inventory {
            let local = observed
                .get(path)
                .context("missing imported worker object")?;
            ensure!(
                local.nar_size == object.nar_size
                    && local.nar_hash == object.nar_hash
                    && local.references == object.references,
                "registered closure differs from worker offer"
            );
        }
        let result = self.pending.result;
        Ok(Imported {
            fingerprint: Imported::fingerprint(&result, &observed)?,
            result,
            paths,
        })
    }
}

#[cfg(test)]
mod tests;
