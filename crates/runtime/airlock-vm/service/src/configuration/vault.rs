//! Archive validated source and deployment evidence without editing staging or evaluating received source.

use airlock_nix_core::configuration::{CandidateManifest, CandidateSchema};

use super::{Config, HistoricalValidation, io, workspace};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArchiveSummary, SourceBuildSchema, ValidationRecord, file_hash,
        references::ReferenceReport,
        setup::SetupSummary,
        system::{ApplyReceipt, ApplyStatus},
        vault::{
            ApplyAttempt, AttemptSchema, DeploymentArchiveReceipt, DeploymentArchiveSchema,
            DeploymentAttempt,
        },
    },
    identity::GitRevision,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

mod candidate;
mod deployment;
mod evidence;
mod publication;
use publication::{Publication, publish_tree};

/// Validate an evidence-directory identity before joining it to persistent storage.
fn identity(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value != "."
            && value != ".."
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte)),
        "invalid deployment id: {value}"
    );
    Ok(value)
}

/// Preserve the access mode when replacing a vault pointer.
fn save_pointer(repo: &Path, name: &str, value: impl std::fmt::Display) -> Result<()> {
    let path = repo.join(name);
    let mode = match fs::metadata(&path) {
        Ok(metadata) => metadata.permissions().mode() & 0o777,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o644,
        Err(error) => return Err(error.into()),
    };
    io::replace(&path, format!("{value}\n").as_bytes(), mode)
}

/// Persist the recovery revision before publishing the link. On retry, republish
/// even a matching link because a previous directory sync may have failed.
fn current(repo: &Path, revision: &GitRevision) -> Result<()> {
    let target = PathBuf::from("candidates")
        .join(revision.as_str())
        .join("snapshot");
    ensure!(
        repo.join(&target).is_dir(),
        "current candidate snapshot is missing: {revision}"
    );
    save_pointer(repo, "latest-current", revision)
        .context("could not confirm latest-current before updating the current snapshot link")?;
    airlock_fs::replace_symlink(
        &repo.join("current"),
        &target,
        airlock_fs::ParentSymlinks::Follow,
    )
    .with_context(|| {
        format!("could not confirm current link after saving latest-current for {revision}")
    })?;
    io::git(repo, &["add", "latest-current", "current"]).with_context(|| {
        format!("Git staging failed after both current pointers were synced for {revision}")
    })?;
    Ok(())
}

/// Only a missing directory entry establishes that a pointer has never been published.
fn pointer(repo: &Path, name: &str) -> Result<Option<String>> {
    let path = repo.join(name);
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        metadata => ensure!(metadata?.is_file(), "invalid vault pointer {name}"),
    }
    let value = fs::read_to_string(path)?;
    ensure!(
        value.lines().count() == 1 && !value.trim().is_empty(),
        "invalid vault pointer {name}"
    );
    Ok(Some(value.trim_end().to_owned()))
}

/// Resolve the recorded deployment before using it as a source of current configuration.
fn latest_deployment(repo: &Path) -> Result<Option<DeploymentAttempt>> {
    let Some(latest) = pointer(repo, "latest-deployment")? else {
        return Ok(None);
    };
    let id = identity(&latest)?;
    let file = repo.join("deployments").join(id).join("deployment.json");
    let record: DeploymentAttempt = io::read(&file)?;
    ensure!(
        record.schema == AttemptSchema::Deployment
            && record.deployment_id == id
            && record.status == CheckStatus::Passed,
        "latest deployment pointer has no matching successful deployment"
    );
    Ok(Some(record))
}

/// Metadata kept with the vault's initial configuration snapshot.
#[derive(Serialize)]
struct InitialArchive<'a> {
    /// Version of the initial vault snapshot record.
    schema: &'static str,
    /// Current baseline selected when initializing the vault.
    status: &'static str,
    /// Source commit of the initial configuration.
    candidate_commit: &'a GitRevision,
    /// Branch bundled for staging import.
    branch: &'static str,
    /// Origin of the baseline.
    source: &'static str,
    /// Retained checkout of the committed files.
    snapshot: PathBuf,
    /// Git bundle offered to staging.
    bundle: PathBuf,
}

/// Serialize vault writers across the worktree, shared Git index and commit.
fn writer(repo: &Path) -> Result<fs::File> {
    let directory = fs::File::open(repo)?;
    directory.lock()?;
    Ok(directory)
}

/// Create or repair the vault's archive and trusted initial runtime baseline.
pub(super) fn init(config: &Config) -> Result<()> {
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    fs::create_dir_all(&repo)?;
    let _writer = writer(&repo)?;
    if !repo.join(".git").is_dir() {
        io::run(Command::new("git").args(["init", "-b", "main"]).arg(&repo))?;
    }
    for directory in ["candidates", "deployments"] {
        fs::create_dir_all(repo.join(directory))?;
        fs::write(repo.join(directory).join(".gitkeep"), [])?;
    }
    fs::write(
        repo.join("README.md"),
        "# Airlock Configuration Vault\n\nThis repository archives Airlock configuration baselines, candidates, and\ndeployment records written by dom0.\n\nThe `current` link points at the latest config snapshot used to initialize\nan editable sys-config-staging worktree.\n",
    )?;
    io::git(
        &repo,
        &[
            "add",
            "README.md",
            "candidates/.gitkeep",
            "deployments/.gitkeep",
        ],
    )?;
    // Match export even if deployment stopped after publishing latest-deployment
    // and left an older, otherwise valid latest-current behind.
    if let Some(record) = latest_deployment(&repo)? {
        current(&repo, &record.candidate_commit)?;
        io::commit(
            &repo,
            &format!(
                "record current config from deployment {id}",
                id = record.deployment_id
            ),
            "Airlock Config Vault",
            "airlock-config-vault@localhost",
        )?;
        return Ok(());
    }
    if let Some(latest) = pointer(&repo, "latest-current")? {
        let revision: GitRevision = latest.parse()?;
        current(&repo, &revision)?;
        io::commit(
            &repo,
            "repair current config pointer",
            "Airlock Config Vault",
            "airlock-config-vault@localhost",
        )?;
        return Ok(());
    }
    seed_baseline(config, &repo)
}

fn seed_baseline(config: &Config, repo: &Path) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let initial = temporary.path().join("initial");
    workspace::seed(config, &initial)?;
    let inputs = io::path("AIRLOCK_CONFIG_INPUTS_PATH", &config.public_inputs);
    workspace::relocate(config, &initial, &inputs)?;
    io::run(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&initial),
    )?;
    io::git(&initial, &["add", "."])?;
    if workspace::ready(&inputs) {
        workspace::lock(config, &initial)?;
        io::git(&initial, &["add", "flake.lock"])?;
    }
    io::commit(
        &initial,
        "init airlock config candidate",
        "Airlock Initial Runtime Config",
        "airlock-initial-runtime-config@localhost",
    )?;
    let revision: GitRevision = io::git(&initial, &["rev-parse", "HEAD"])?.parse()?;
    let archive = repo.join("candidates").join(revision.as_str());
    // Archive committed files only. Keep the bundle, snapshot and receipt together.
    publish_tree(&archive, Publication::Candidate, |staged| {
        fs::create_dir(staged)?;
        io::run(
            Command::new("git")
                .arg("-C")
                .arg(&initial)
                .args(["bundle", "create"])
                .arg(staged.join("config.bundle"))
                .args(["HEAD", "refs/heads/main"]),
        )?;
        io::save(
            &staged.join("manifest.json"),
            &CandidateManifest {
                schema: CandidateSchema::V1,
                commit: revision.clone(),
                branch: Some("main".into()),
                source_role: Some("sys-config-vault".parse()?),
                source: Some(Some("initial-runtime-config".into())),
            },
        )?;
        let source = io::run(Command::new("git").arg("-C").arg(&initial).args([
            "archive",
            "--format=tar",
            "HEAD",
        ]))?;
        let snapshot = staged.join("snapshot");
        fs::create_dir(&snapshot)?;
        tar::Archive::new(source.as_slice()).unpack(snapshot)?;
        io::save(
            &staged.join("metadata.json"),
            &serde_json::to_value(InitialArchive {
                schema: "airlock.config-vault-current.v1",
                status: "current",
                candidate_commit: &revision,
                branch: "main",
                source: "initial-runtime-config",
                snapshot: archive.join("snapshot"),
                bundle: archive.join("config.bundle"),
            })?,
        )
    })?;
    save_pointer(repo, "latest-candidate", &revision)?;
    current(repo, &revision)?;
    io::git(
        repo,
        &["add", &format!("candidates/{revision}"), "latest-candidate"],
    )?;
    io::commit(
        repo,
        &format!("initialize current config baseline {revision}"),
        "Airlock Config Vault",
        "airlock-config-vault@localhost",
    )?;
    Ok(())
}

/// Export the current candidate selected by deployment evidence, using the initialized current pointer before first deployment.
pub(super) fn export(config: &Config) -> Result<()> {
    init(config)?;
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    let _writer = writer(&repo)?;
    let selected = match latest_deployment(&repo)? {
        Some(record) => record.candidate_commit,
        None => pointer(&repo, "latest-current")?
            .context("vault has no current candidate")?
            .parse()?,
    };
    let directory = repo.join("candidates").join(selected.as_str());
    let manifest: CandidateManifest = io::read(&directory.join("manifest.json"))?;
    ensure!(
        manifest.commit == selected,
        "current config manifest does not match selected candidate"
    );
    io::export(&directory, &["config.bundle", "manifest.json"])
}

/// Retain source as inert files without running authoring or evaluation commands.
pub(super) fn candidate(config: &Config) -> Result<()> {
    candidate::archive(config)
}

/// Check deployment evidence before entering the serialized archival transaction.
pub(super) fn deployment(config: &Config) -> Result<()> {
    deployment::archive(config, evidence::receive()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_deployment_pointer_never_selects_fallback() -> Result<()> {
        let root = tempfile::tempdir()?;
        assert!(latest_deployment(root.path())?.is_none());
        let path = root.path().join("latest-deployment");
        for value in ["", "missing-record"] {
            fs::write(&path, value)?;
            assert!(latest_deployment(root.path()).is_err());
        }
        fs::remove_file(&path)?;
        fs::create_dir(path)?;
        assert!(latest_deployment(root.path()).is_err());
        Ok(())
    }
}
