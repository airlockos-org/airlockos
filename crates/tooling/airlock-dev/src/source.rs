//! Prepare immutable source artifacts without evaluating the machine configuration.

use crate::{
    repository,
    support::{self, git},
};
use airlock_nix_core::{
    build_cache::{OfflineInputs, OfflineInputsSchema},
    flake_lock::{ArchivedInput, FlakeArchive, FlakeLock},
    identity::{FileHash, SourceIdentity},
    runtime::{
        protocol::identity,
        source::{MachineSeedManifest, MachineSeedSchema},
    },
    state,
    store_path::StoreArtifact,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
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

#[derive(Args)]
pub(crate) struct Destination {
    // Clean machine repository; defaults to the parent's committed submodule.
    #[arg(long)]
    repository: Option<PathBuf>,
    // Archive or manifest path, published atomically after validation.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Subcommand)]
pub(crate) enum Action {
    /// Compile Rust declarations into a separate content-addressed Nix source tree.
    Prepare {
        // Durable retention name for source used across separate processes.
        #[arg(long)]
        pin: Option<String>,
    },
    /// Preview obsolete prepared source trees; pass --apply to remove them.
    Prune {
        // Recently used disposable snapshots to retain in addition to pins and active operations.
        #[arg(long, default_value_t = 3)]
        keep: usize,
        // Remove the reported candidates. Without this flag, only report sizes and paths.
        #[arg(long)]
        apply: bool,
    },
    /// Protect a prepared tree from pruning under a durable retention name.
    Pin {
        // Existing content-addressed directory inside the configured preparation cache.
        tree: PathBuf,
        // Human-readable deployment, validation or other retention identity.
        name: String,
    },
    /// Release a retention pin without deleting its prepared tree.
    Unpin {
        // Previously assigned retention identity.
        name: String,
    },
    /// Bundle committed source history for import into usr-assistant.
    Create(Destination),
    /// Create a shallow committed checkout for first boot in an image.
    Seed {
        // Source checkout and archive destination.
        #[command(flatten)]
        destination: Destination,
        // Reuse only an archive matching both its source identity and checksum.
        #[arg(long)]
        reuse: bool,
    },
    /// Bind Nix flake archive JSON from stdin to the committed dependency lock.
    OfflineInputs(Destination),
    /// Create and stream a source bundle to the installed usr-assistant importer.
    Push {
        // SSH host for the user-facing assistant VM.
        #[arg(long)]
        target: String,
        // Optional durable copy of the exact bundle sent.
        #[arg(long)]
        output: Option<PathBuf>,
        // Clean machine checkout; defaults to the parent's pinned submodule.
        #[arg(long)]
        repository: Option<PathBuf>,
    },
}

fn selected(root: &Path, explicit: Option<&Path>) -> Result<PathBuf> {
    match explicit {
        Some(path) => Ok(fs::canonicalize(path)?),
        None => Ok(repository::local(root)?.0),
    }
}

/// Identity and location of a source bundle produced by the workstation.
#[derive(Serialize)]
pub(crate) struct SourceArchive {
    /// Revision and lock digest represented by the archive.
    #[serde(flatten)]
    source: SourceIdentity,
    /// Archive path selected by the caller.
    archive: PathBuf,
}

#[derive(Serialize)]
struct PreparedSource {
    /// Generated source tree retained by the preparation cache.
    source: PathBuf,
    /// Nix flake reference for evaluating that tree.
    flake: String,
}

#[derive(Serialize)]
struct PinnedSource {
    /// User-selected retention pin.
    pin: String,
    /// Prepared source retained by the pin.
    source: PathBuf,
}

#[derive(Serialize)]
struct UnpinnedSource {
    /// Retention pin released by the command.
    released: String,
}

/// Result of writing a normalized offline inputs manifest.
#[derive(Serialize)]
pub(crate) struct OfflineArchive {
    /// Path of the written manifest.
    manifest: PathBuf,
    /// Count of pinned input locations.
    inputs: usize,
}

fn report(source: SourceIdentity, output: &Path) -> SourceArchive {
    SourceArchive {
        source,
        archive: output.to_owned(),
    }
}

pub(crate) fn bundle(repo: &Path, destination: &Path) -> Result<SourceIdentity> {
    let temporary = tempfile::tempdir()?;
    let (identity, mut archive) =
        airlock_nix_core::runtime::source::source_archive(repo, temporary.path())?;

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut archive, &mut output)?;
    output.as_file().sync_all()?;
    output.persist(destination)?;
    File::open(parent)?.sync_all()?;

    Ok(identity)
}

/// Create a source-identified shallow checkout for the existing first-boot seeding service.
pub(crate) fn seed(repo: &Path, destination: &Path, reuse: bool) -> Result<SourceArchive> {
    let source = identity(repo)?;
    ensure!(
        git(repo, &["submodule", "status", "--recursive"])?.is_empty(),
        "source seeds with submodules are unsupported"
    );
    let receipt = destination.with_file_name(format!(
        "{}.identity.json",
        destination
            .file_name()
            .context("seed filename")?
            .to_string_lossy()
    ));
    if reuse
        && let Ok(saved) = state::read_json::<SeedReceipt>(&receipt, 32 * 1024 * 1024)
        && saved.source == source
        && support::hash(destination).is_ok_and(|hash| saved.sha256.as_str() == hash)
    {
        ensure!(
            identity(repo)? == source,
            "machine source changed while checking seed reuse"
        );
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

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    {
        let gzip = GzEncoder::new(output.as_file_mut(), Compression::fast());
        let mut archive = tar::Builder::new(gzip);
        archive.follow_symlinks(false);
        archive.append_dir_all("repo", &checkout)?;
        let bytes = serde_json::to_vec(&manifest)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        archive.append_data(&mut header, "manifest.json", bytes.as_slice())?;
        archive.into_inner()?.finish()?.flush()?;
    }
    ensure!(
        identity(repo)? == source,
        "machine source changed while preparing seed"
    );
    output.as_file().sync_all()?;
    output.persist(destination)?;
    File::open(parent)?.sync_all()?;
    support::record(
        &receipt,
        &SeedReceipt {
            schema: SeedReceiptSchema::V1,
            source: source.clone(),
            sha256: support::hash(destination)?.parse()?,
        },
    )?;

    Ok(report(source, destination))
}

fn relative(parent: &str, relative: &str) -> Result<String> {
    ensure!(
        relative.starts_with("./"),
        "archived input lacks a store path"
    );
    let root = parent.split('/').take(4).collect::<Vec<_>>().join("/");
    let mut path = PathBuf::from(parent);
    for component in Path::new(relative).components() {
        match component {
            Component::Normal(value) => path.push(value),
            Component::CurDir => {}
            Component::ParentDir => {
                ensure!(
                    path != Path::new(&root) && path.pop(),
                    "local input escapes archived source"
                );
            }
            _ => anyhow::bail!("invalid local input path"),
        }
    }
    ensure!(
        path.starts_with(&root) && path != Path::new(&root),
        "local input escapes archived source"
    );
    Ok(path
        .to_str()
        .context("non-UTF-8 archived source")?
        .to_owned())
}

fn collect(
    lock: &FlakeLock,
    archived: &BTreeMap<String, ArchivedInput>,
    parent: &str,
    node_id: &str,
    prefix: &str,
    output: &mut BTreeMap<String, StoreArtifact>,
    depth: usize,
) -> Result<()> {
    ensure!(
        depth <= 64 && output.len() < 10000,
        "archived input graph exceeds limit"
    );

    for (name, node) in archived {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid archived input: {name}"
        );
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let (id, target) = lock.direct_input(node_id, name)?;
        let locked = target.locked.as_ref();
        let mut path = match &node.path {
            Some(path) => path.to_string(),
            None => relative(
                parent,
                locked
                    .and_then(|input| input.path.as_deref())
                    .context("archived input lacks a store path")?,
            )?,
        };
        let _: StoreArtifact = path.parse()?;
        if let Some(directory) = locked.and_then(|input| input.dir.as_deref()) {
            ensure!(
                directory.is_empty()
                    || directory
                        .split('/')
                        .all(|s| !matches!(s, "" | "." | "..") && !s.chars().any(char::is_control)),
                "invalid archived flake directory"
            );
            if !directory.is_empty() {
                path.push('/');
                path.push_str(directory);
            }
        }
        output.insert(key.clone(), path.parse()?);
        if let Some(children) = &node.inputs {
            collect(lock, children, &path, id, &key, output, depth + 1)?;
        }
    }
    Ok(())
}

fn offline(repo: &Path, destination: &Path) -> Result<OfflineArchive> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    offline_archive(repo, destination, &bytes)
}

/// Bind archived flake inputs to a clean machine source using the normal first-boot manifest.
pub(crate) fn offline_archive(
    repo: &Path,
    destination: &Path,
    bytes: &[u8],
) -> Result<OfflineArchive> {
    let source = identity(repo)?;
    let lock: FlakeLock = state::read_json(&repo.join("flake.lock"), 32 * 1024 * 1024)?;
    ensure!(
        bytes.len() <= 32 * 1024 * 1024,
        "flake archive JSON exceeds limit"
    );
    let archive: FlakeArchive = airlock_nix_core::runtime::decode(bytes)?;

    let mut inputs = BTreeMap::new();
    collect(
        &lock,
        &archive.inputs,
        archive.path.as_str(),
        &lock.root,
        "",
        &mut inputs,
        0,
    )?;
    ensure!(!inputs.is_empty(), "machine flake archive has no inputs");
    ensure!(
        identity(repo)? == source,
        "machine source changed while preparing offline inputs"
    );

    let manifest = OfflineInputs {
        schema: OfflineInputsSchema::V1,
        revision: Some(source.revision),
        lock_hash: source.lock_hash,
        inputs,
    };
    support::record(destination, &manifest)?;
    Ok(OfflineArchive {
        manifest: destination.to_owned(),
        inputs: manifest.inputs.len(),
    })
}

pub(crate) fn push(
    root: &Path,
    target: &str,
    repo: Option<&Path>,
    destination: Option<&Path>,
) -> Result<SourceArchive> {
    crate::transport::target(target)?;
    let repo = selected(root, repo)?;
    let temporary = tempfile::tempdir()?;
    let archive = destination
        .map(Path::to_owned)
        .unwrap_or_else(|| temporary.path().join("source.tar.gz"));
    let source = bundle(&repo, &archive)?;
    let importer = std::env::var("AIRLOCK_DEPLOY_SOURCE_COMMAND")
        .unwrap_or_else(|_| "airlock-usr-assistant-machine-source".into());
    let script = support::join(&[
        &importer,
        "import",
        "--revision",
        source.revision.as_str(),
        "--lock-hash",
        source.lock_hash.as_str(),
    ]);

    let result = Command::new("ssh")
        .arg("--")
        .arg(target)
        .arg(script)
        .stdin(Stdio::from(File::open(&archive)?))
        .status()?;
    ensure!(
        result.success(),
        "usr-assistant import failed with exit code {:?}",
        result.code()
    );
    Ok(report(source, &archive))
}

pub(crate) fn execute(root: &Path, action: Action) -> Result<()> {
    let result = match action {
        Action::Prepare { pin } => {
            let (tree, _lease) = repository::prepare_leased(root)?;
            if let Some(name) = pin {
                airlock_config::preparation::cache::pin(
                    &repository::prepared_cache()?,
                    &tree,
                    &name,
                )
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            }

            serde_json::to_value(PreparedSource {
                flake: format!("path:{path}", path = tree.display()),
                source: tree,
            })?
        }
        Action::Prune { keep, apply } => serde_json::to_value(
            airlock_config::preparation::cache::prune(&repository::prepared_cache()?, keep, apply)
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        )?,
        Action::Pin { tree, name } => {
            airlock_config::preparation::cache::pin(&repository::prepared_cache()?, &tree, &name)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            serde_json::to_value(PinnedSource {
                pin: name,
                source: tree,
            })?
        }
        Action::Unpin { name } => {
            airlock_config::preparation::cache::unpin(&repository::prepared_cache()?, &name)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            serde_json::to_value(UnpinnedSource { released: name })?
        }
        Action::Create(dest) => {
            let repo = selected(root, dest.repository.as_deref())?;
            let source = bundle(&repo, &dest.output)?;
            serde_json::to_value(report(source, &dest.output))?
        }
        Action::Seed {
            destination: dest,
            reuse,
        } => serde_json::to_value(seed(
            &selected(root, dest.repository.as_deref())?,
            &dest.output,
            reuse,
        )?)?,
        Action::OfflineInputs(dest) => serde_json::to_value(offline(
            &selected(root, dest.repository.as_deref())?,
            &dest.output,
        )?)?,
        Action::Push {
            target,
            repository,
            output,
        } => serde_json::to_value(push(
            root,
            &target,
            repository.as_deref(),
            output.as_deref(),
        )?)?,
    };
    support::print(&result)
}
