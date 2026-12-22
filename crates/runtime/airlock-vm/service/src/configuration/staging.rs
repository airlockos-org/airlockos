//! Preserve editable work while importing or exporting the staging role's source artifacts.

use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        CandidateManifest, CandidateSchema, StagingImportReceipt, StagingImportSchema,
        StagingImportStatus,
    },
    identity::GitRevision,
};

use super::{Config, HistoricalValidation, HistoricalValidationSchema, io};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path, process::Command};

mod validation;

pub(super) fn validate(config: &Config, contract: &Path) -> Result<()> {
    validation::validate(config, contract)
}

/// Export only a clean committed worktree, with its branch and exact commit manifest.
pub(super) fn export(config: &Config) -> Result<()> {
    let repo = io::path("AIRLOCK_CONFIG_REPO_PATH", &config.repo);
    ensure!(
        repo.join(".git").is_dir(),
        "missing Git repo; run airlock-config-staging-init first"
    );
    let dirty = io::git(&repo, &["status", "--porcelain"])?;
    ensure!(
        dirty.is_empty(),
        "config staging worktree is dirty; commit changes before export\n{dirty}"
    );
    let temporary = tempfile::tempdir()?;
    let commit = io::git(&repo, &["rev-parse", "HEAD"])?.parse()?;
    let branch = io::git(&repo, &["symbolic-ref", "--short", "HEAD"])?;
    let bundle = temporary.path().join("config.bundle");
    io::git(
        &repo,
        &[
            "bundle",
            "create",
            bundle.to_str().unwrap(),
            "HEAD",
            &format!("refs/heads/{branch}"),
        ],
    )?;
    io::save(
        &temporary.path().join("manifest.json"),
        &CandidateManifest {
            schema: CandidateSchema::V1,
            commit,
            branch: Some(branch),
            source_role: Some("sys-config-staging".parse()?),
            source: None,
        },
    )?;
    io::export(temporary.path(), &["config.bundle", "manifest.json"])
}

/// Import only an absent or clean unborn worktree; dirty and divergent repositories remain untouched.
pub(super) fn import(config: &Config) -> Result<()> {
    let repo = io::path("AIRLOCK_CONFIG_REPO_PATH", &config.repo);
    let temporary = tempfile::tempdir()?;
    let archive = io::receive(temporary.path())?;
    io::unpack(
        &archive,
        temporary.path(),
        &["config.bundle", "manifest.json"],
        &["config.bundle", "manifest.json"],
    )?;
    let manifest = io::bundle(temporary.path())?;
    let commit = manifest.commit;
    let branch = manifest.branch.as_deref().unwrap_or("main");
    ensure!(
        !branch.is_empty()
            && branch
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte)),
        "invalid current config branch"
    );
    io::run(Command::new("git").args(["check-ref-format", "--branch", branch]))?;
    let mut dirty = String::new();
    let mut current = None;
    let mut status = StagingImportStatus::Imported;
    let mut reason = "staging initialized from sys-config-vault current";
    let replace = if repo.join(".git").is_dir() {
        dirty = io::git(&repo, &["status", "--porcelain"])?;
        match io::git(&repo, &["rev-parse", "HEAD"]) {
            Ok(value) => {
                current = Some(value.parse()?);
                if current.as_ref() == Some(&commit) && dirty.is_empty() {
                    status = StagingImportStatus::Current;
                    reason = "staging already matches sys-config-vault current";
                } else {
                    status = StagingImportStatus::Skipped;
                    reason = if dirty.is_empty() {
                        "staging already has a different committed worktree"
                    } else {
                        "staging worktree is dirty; refusing to overwrite"
                    };
                }
                false
            }

            Err(_) => {
                status = StagingImportStatus::Skipped;
                reason = "staging HEAD unavailable; preserving existing repository";
                false
            }
        }
    } else if repo.exists() && fs::read_dir(&repo)?.next().is_some() {
        status = StagingImportStatus::Skipped;
        reason = "staging path exists and is not an empty Git repository";
        false
    } else {
        true
    };
    if replace {
        let parent = repo.parent().context("staging repository parent")?;
        fs::create_dir_all(parent)?;
        let clone = tempfile::Builder::new()
            .prefix(".staging-clone-")
            .tempdir_in(parent)?;
        let target = clone.path().join("repo");
        io::clone(temporary.path(), &target, &commit)?;
        io::git(&target, &["checkout", "-B", branch, commit.as_str()])?;
        // Directory rename atomically refuses a nonempty destination, including a
        // repository created or edited while the incoming clone was being built.
        fs::rename(target, &repo).context("staging destination changed during import")?;
        current = Some(commit.clone());
    }
    let receipt = StagingImportReceipt {
        schema: StagingImportSchema::V1,
        status: CheckStatus::Passed,
        import_status: status,
        reason: reason.into(),
        repo,
        current_commit: current,
        candidate_commit: commit,
        dirty,
    };
    println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
    Ok(())
}
