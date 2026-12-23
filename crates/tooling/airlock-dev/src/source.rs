//! Prepare immutable source artifacts without evaluating the machine configuration.

mod offline;
mod seed;

use offline::offline;
pub(crate) use offline::offline_archive;
pub(crate) use seed::seed;

use crate::{repository, support};
use airlock_nix_core::identity::SourceIdentity;
use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::Seek,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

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
    archive: Option<PathBuf>,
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
        archive: Some(output.to_owned()),
    }
}

fn bundle(repo: &Path, destination: Option<&Path>) -> Result<(SourceIdentity, File)> {
    let temporary = tempfile::tempdir()?;
    let (identity, mut archive) =
        airlock_nix_core::runtime::source::source_archive(repo, temporary.path())?;

    if let Some(destination) = destination {
        support::atomic_with(destination, |output| {
            std::io::copy(&mut archive, output)?;
            Ok(())
        })?;
        archive.rewind()?;
    }
    Ok((identity, archive))
}

pub(crate) fn push(
    root: &Path,
    target: &str,
    repo: Option<&Path>,
    destination: Option<&Path>,
) -> Result<SourceArchive> {
    crate::transport::target(target)?;
    let repo = selected(root, repo)?;
    let (source, archive) = bundle(&repo, destination)?;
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
        .stdin(Stdio::from(archive))
        .status()?;
    ensure!(
        result.success(),
        "usr-assistant import failed with exit code {:?}",
        result.code()
    );
    Ok(SourceArchive {
        source,
        archive: destination.map(Path::to_owned),
    })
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
            let (source, _) = bundle(&repo, Some(&dest.output))?;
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
