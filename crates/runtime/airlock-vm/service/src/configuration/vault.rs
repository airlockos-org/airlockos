//! Archive validated source and deployment evidence without editing staging or evaluating received source.

use airlock_nix_core::configuration::{CandidateManifest, CandidateSchema};

use super::{Config, HistoricalValidation, io, workspace};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArchiveSummary, CANDIDATE_MEMBERS, CandidateDocuments, CandidateFiles,
        REQUIRED_CANDIDATE_MEMBERS, SourceBuildSchema, SubmittedConfiguration,
        ValidatedConfiguration, ValidationRecord, ValidationSchema, file_hash,
        references::ReferenceReport,
        setup::SetupSummary,
        system::{ApplyReceipt, ApplyStatus},
        vault::{
            ApplyAttempt, AttemptSchema, CandidateArchiveReceipt, CandidateArchiveSchema,
            CandidateArchiveStatus, DeploymentArchiveReceipt, DeploymentArchiveSchema,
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

mod deployment;
mod evidence;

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

/// Coordinates recorded alongside the archived candidate artifacts.
#[derive(Serialize)]
struct ArchivedCandidate<'a> {
    /// Version of the vault candidate metadata record.
    schema: &'static str,
    /// Commit proven by the archived bundle and validation.
    candidate_commit: &'a GitRevision,
    /// Version of the retained candidate manifest.
    manifest_schema: CandidateSchema,
    /// Version of the content-bound validation retained with the candidate.
    validation_schema: ValidationSchema,
    /// Version of the evaluated host contract.
    system_schema: &'static str,
    /// Retained checkout of the validated source.
    snapshot: PathBuf,
    /// Evaluated topology artifact.
    topology: PathBuf,
    /// Evaluated host contract artifact.
    system: PathBuf,
    /// Role whose submission was archived.
    archived_by: &'static str,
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
    fs::create_dir_all(&archive)?;
    io::git(
        &initial,
        &[
            "bundle",
            "create",
            archive.join("config.bundle").to_str().unwrap(),
            "HEAD",
            "refs/heads/main",
        ],
    )?;
    io::save(
        &archive.join("manifest.json"),
        &CandidateManifest {
            schema: CandidateSchema::V1,
            commit: revision.clone(),
            branch: Some("main".into()),
            source_role: Some("sys-config-vault".parse()?),
            source: Some(Some("initial-runtime-config".into())),
        },
    )?;
    // Archive committed files only; authoring outputs must not enter the vault snapshot.
    let snapshot = archive.join("snapshot");
    let source = io::run(Command::new("git").arg("-C").arg(&initial).args([
        "archive",
        "--format=tar",
        "HEAD",
    ]))?;
    publish_snapshot(repo, &snapshot, |staged| {
        fs::create_dir(staged)?;
        tar::Archive::new(source.as_slice()).unpack(staged)?;
        Ok(())
    })?;
    io::save(
        &archive.join("metadata.json"),
        &serde_json::to_value(InitialArchive {
            schema: "airlock.config-vault-current.v1",
            status: "current",
            candidate_commit: &revision,
            branch: "main",
            source: "initial-runtime-config",
            snapshot,
            bundle: archive.join("config.bundle"),
        })?,
    )?;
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

enum Publication {
    /// Never overwrite an existing deployment.
    New,
    /// Permit replacement of a previously published snapshot.
    Snapshot,
}

/// Publish only a complete snapshot. A replay may replace the live directory,
/// so keep the previous tree reachable until the exchange has been synced.
fn publish_snapshot(
    repo: &Path,
    target: &Path,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    publish_tree(repo, target, Publication::Snapshot, populate)
}

fn publish_tree(
    repo: &Path,
    target: &Path,
    mode: Publication,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let parent = target.parent().context("snapshot has no parent")?;
    let temporary = tempfile::tempdir_in(repo)?;
    let staged = temporary.path().join("snapshot");
    populate(&staged)?;
    let mut directories = vec![staged.clone()];
    let mut index = 0;
    while index < directories.len() {
        for entry in fs::read_dir(&directories[index])? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                fs::File::open(entry.path())?.sync_all()?;
            }
        }
        index += 1;
    }
    for directory in directories.iter().rev() {
        fs::File::open(directory)?.sync_all()?;
    }
    let flags = match target.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RenameFlags::NOREPLACE,
        metadata => {
            ensure!(
                matches!(mode, Publication::Snapshot) && metadata?.is_dir(),
                "invalid archive destination"
            );
            RenameFlags::EXCHANGE
        }
    };
    renameat_with(CWD, &staged, CWD, target, flags)?;
    fs::File::open(parent)?
        .sync_all()
        .context("archive published, durability uncertain")?;
    Ok(())
}

fn check_candidate(path: &Path) -> Result<(GitRevision, bool)> {
    let revision = io::bundle(path)?.commit;
    let validation: ValidationRecord = io::read(&path.join("validation.json"))?;
    let source = SubmittedConfiguration {
        commit: revision.clone(),
        bundle: file_hash(&path.join("config.bundle"))?,
        manifest: file_hash(&path.join("manifest.json"))?,
    };
    let prepared = path.join("prepared-source.tar");
    let has_prepared = prepared.try_exists()?;
    let _validated = ValidatedConfiguration::check(
        &source,
        validation,
        CandidateDocuments::read(path)?,
        CandidateFiles {
            bundle_commit: revision.clone(),
            bundle: source.bundle.clone(),
            prepared: if has_prepared {
                Some(file_hash(&prepared)?)
            } else {
                None
            },
        },
    )?;
    Ok((revision, has_prepared))
}

/// Archive one validated candidate as inert source, without running its authoring or evaluation code.
pub(super) fn candidate(config: &Config) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let archive = io::receive(temporary.path())?;
    io::unpack(
        &archive,
        temporary.path(),
        CANDIDATE_MEMBERS,
        REQUIRED_CANDIDATE_MEMBERS,
    )?;
    let (revision, has_prepared) = check_candidate(temporary.path())?;
    let snapshot = temporary.path().join("snapshot");
    io::clone(temporary.path(), &snapshot, &revision)?;
    fs::remove_dir_all(snapshot.join(".git"))?;
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    if !repo.join(".git").is_dir() {
        init(config)?;
    }
    let _writer = writer(&repo)?;
    let destination = repo.join("candidates").join(revision.as_str());
    fs::create_dir_all(&destination)?;
    for file in CANDIDATE_MEMBERS.iter().chain(
        [
            "bundle-verify.log",
            "snapshot-git-clone.log",
            "snapshot-git-checkout.log",
        ]
        .iter(),
    ) {
        let source = temporary.path().join(file);
        if *file == "prepared-source.tar" && !has_prepared {
            continue;
        }
        io::copy_record(&source, &destination.join(file))?;
    }

    let target = destination.join("snapshot");
    publish_snapshot(&repo, &target, |staged| {
        io::run(Command::new("cp").arg("-a").arg(snapshot).arg(staged))?;
        Ok(())
    })?;
    io::save(
        &destination.join("metadata.json"),
        &serde_json::to_value(ArchivedCandidate {
            schema: "airlock.config-candidate-archive-record.v1",
            candidate_commit: &revision,
            manifest_schema: CandidateSchema::V1,
            validation_schema: ValidationSchema::V2,
            system_schema: airlock_nix_core::configuration::system::SCHEMA,
            snapshot: target,
            topology: destination.join("topology.json"),
            system: destination.join("system.json"),
            archived_by: "dom0",
        })?,
    )?;
    save_pointer(&repo, "latest-candidate", &revision)?;
    io::git(
        &repo,
        &["add", &format!("candidates/{revision}"), "latest-candidate"],
    )?;
    let changed = io::commit(
        &repo,
        &format!("archive candidate {revision}"),
        "Airlock dom0 archive",
        "airlock-dom0@localhost",
    )?;
    let receipt = CandidateArchiveReceipt {
        schema: CandidateArchiveSchema::V1,
        status: CheckStatus::Passed,
        archive_status: if changed {
            CandidateArchiveStatus::Archived
        } else {
            CandidateArchiveStatus::Current
        },
        candidate_commit: revision,
        vault_commit: io::git(&repo, &["rev-parse", "HEAD"])?.parse()?,
        archive_repo: repo,
    };
    println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
    Ok(())
}

/// Check deployment evidence before entering the serialized archival transaction.
pub(super) fn deployment(config: &Config) -> Result<()> {
    deployment::archive(config, evidence::receive()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_publication_cannot_replace_existing_evidence() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let target = repo.path().join("attempt");
        for bytes in ["first", "second"] {
            let result = publish_tree(repo.path(), &target, Publication::New, |staged| {
                fs::create_dir(staged)?;
                fs::write(staged.join("record"), bytes)?;
                Ok(())
            });
            assert_eq!(result.is_ok(), bytes == "first");
            assert_eq!(fs::read_to_string(target.join("record"))?, "first");
        }
        Ok(())
    }

    #[test]
    fn interrupted_snapshot_replay_preserves_previous_tree() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("snapshot");
        for version in ["first", "interrupted", "last"] {
            let result = publish_snapshot(root.path(), &target, |staged| {
                fs::create_dir(staged)?;
                fs::write(staged.join("value"), version)?;
                ensure!(version != "interrupted", "injected copy failure");
                Ok(())
            });
            assert_eq!(result.is_ok(), version != "interrupted");
            assert_eq!(
                fs::read_to_string(target.join("value"))?,
                if version == "last" { "last" } else { "first" }
            );
        }
        Ok(())
    }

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
