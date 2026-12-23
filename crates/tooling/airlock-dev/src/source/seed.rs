//! A seed and its digest receipt have a single writer from cache check through publication.

use super::{SourceArchive, report};
use crate::{
    repository,
    support::{self, git},
};
use airlock_nix_core::{
    identity::{FileHash, SourceIdentity},
    runtime::{
        protocol::identity,
        source::{MachineSeedManifest, MachineSeedSchema},
    },
};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
    process::Command,
};

#[derive(Deserialize, Serialize)]
enum SeedReceiptSchema {
    #[serde(rename = "airlock.source-seed-receipt.v1")]
    V1,
}

#[derive(Deserialize, Serialize)]
struct SeedReceipt {
    /// Recognized version of the local seed reuse record.
    schema: SeedReceiptSchema,
    /// Commit and dependency lock bound into the completed seed.
    source: SourceIdentity,
    /// Digest of the complete compressed archive, checked before reuse.
    sha256: FileHash,
}

/// Create a source-identified shallow checkout for the existing first-boot seeding service.
pub(crate) fn seed(repo: &Path, destination: &Path, reuse: bool) -> Result<SourceArchive> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut name = destination.file_name().context("seed filename")?.to_owned();
    name.push(".identity.json");
    let receipt = parent.join(&name);
    name.push(".lock");
    let owner = support::lock_file(&parent.join(name))?;
    owner
        .try_lock()
        .context("another process is preparing this source seed")?;
    let source = identity(repo)?;
    ensure!(
        git(repo, &["submodule", "status", "--recursive"])?.is_empty(),
        "source seeds with submodules are unsupported"
    );
    if reuse
        && let Ok(saved) = support::json::<SeedReceipt>(&receipt)
        && saved.source == source
        && support::hash(destination).is_ok_and(|hash| saved.sha256.as_str() == hash)
    {
        ensure!(
            identity(repo)? == source,
            "machine source changed while checking seed reuse"
        );
        // Reuse can observe a receipt whose rename outlived a failed directory sync.
        airlock_fs::sync_published_parent(&receipt)?;
        return Ok(report(source, destination));
    }

    let temporary = tempfile::tempdir()?;
    let checkout = temporary.path().join("repo");
    support::output(
        Command::new("git")
            .args(["clone", "--depth", "1", "--"])
            .arg(repository::file_uri(repo)?)
            .arg(&checkout),
    )?;
    ensure!(
        identity(&checkout)? == source
            && git(&checkout, &["rev-parse", "--is-shallow-repository"])? == "true",
        "shallow seed revision differs from source"
    );
    let manifest = MachineSeedManifest {
        schema: MachineSeedSchema::V1,
        revision: source.revision.clone(),
        lock_hash: source.lock_hash.clone(),
    };

    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    write_archive(pending.as_file_mut(), &checkout, &manifest)?;
    let sha256 = support::hash(pending.path())?.parse()?;
    ensure!(
        identity(repo)? == source,
        "machine source changed while preparing seed"
    );
    airlock_fs::replace_prepared(
        destination,
        airlock_fs::ParentSymlinks::Follow,
        fs::Permissions::from_mode(0o600),
        pending.into_temp_path(),
        || Ok(()),
    )?;
    support::record(
        &receipt,
        &SeedReceipt {
            schema: SeedReceiptSchema::V1,
            source: source.clone(),
            sha256,
        },
    )?;
    Ok(report(source, destination))
}

fn write_archive(output: &mut File, checkout: &Path, manifest: &MachineSeedManifest) -> Result<()> {
    let gzip = GzEncoder::new(output, Compression::fast());
    let mut archive = tar::Builder::new(gzip);
    archive.follow_symlinks(false);
    archive.append_dir_all("repo", checkout)?;
    let bytes = serde_json::to_vec(manifest)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    archive.append_data(&mut header, "manifest.json", bytes.as_slice())?;
    archive.into_inner()?.finish()?.flush()?;
    Ok(())
}
