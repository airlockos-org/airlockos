//! Archive validated source and deployment evidence without editing staging or evaluating received source.

use airlock_nix_core::configuration::{CandidateManifest, CandidateSchema};

use super::{Config, HistoricalValidation, io, workspace};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        ArchiveSummary, CandidateDocuments, CandidateFiles, SourceBuildSchema,
        SubmittedConfiguration, ValidatedConfiguration, ValidationRecord, ValidationSchema,
        file_hash,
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

/// Candidate wire artifacts; only the optional prepared source may be absent.
const CANDIDATE: &[&str] = &[
    "config.bundle",
    "validation.json",
    "manifest.json",
    "topology.json",
    "system.json",
    "prepared-source.tar",
];

/// Required deployment documents already accepted by the vault protocol.
const DOCUMENTS: &[(&str, Option<&str>)] = &[
    ("deployment.json", None),
    ("apply.json", None),
    ("archive.json", None),
    ("setup.json", None),
    ("topology.json", Some("airlock.qubes-topology.v1")),
    ("validated-topology.json", Some("airlock.qubes-topology.v1")),
    (
        "template-builds.json",
        Some(SourceBuildSchema::Template.as_str()),
    ),
    (
        "nix-domain-builds.json",
        Some(SourceBuildSchema::LinuxDomain.as_str()),
    ),
    (
        "nix-domain-materializations.json",
        Some("airlock.nix-domain-materializations.v1"),
    ),
    (
        "unsupported-domain-backends.json",
        Some("airlock.unsupported-domain-backends.v1"),
    ),
    ("domain-references.json", None),
    ("system.json", Some("airlock.system.v1")),
    ("resolved-system.json", Some("airlock.system.v1")),
    ("system-plan.json", None),
    ("system-apply.json", None),
    (
        "system-builds.json",
        Some(SourceBuildSchema::System.as_str()),
    ),
    ("systemd-actions.json", Some("airlock.systemd-actions.v1")),
    ("validation.json", None),
    ("manifest.json", None),
];

/// Fixed diagnostic names accepted below the logs directory, never arbitrary archive paths.
const LOGS: &[&str] = &[
    "apply.commands.log",
    "archive.stdout.log",
    "archive.stderr.log",
    "setup.stdout.log",
    "setup.stderr.log",
    "template-builds.log",
    "nix-domain-builds.log",
    "system-builds.log",
    "system-apply.log",
    "profile-activation.log",
    "host-system-activation.log",
    "systemd-actions.log",
    "clone.log",
    "checkout.log",
];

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
    let record: DeploymentAttempt = airlock_nix_core::state::read_json(&file, 16 * 1024 * 1024)?;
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
    publish_snapshot(&repo, &snapshot, |staged| {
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
    save_pointer(&repo, "latest-candidate", &revision)?;
    current(&repo, &revision)?;
    io::git(
        &repo,
        &["add", &format!("candidates/{revision}"), "latest-candidate"],
    )?;
    io::commit(
        &repo,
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
    let manifest: CandidateManifest =
        airlock_nix_core::state::read_json(&directory.join("manifest.json"), 16 * 1024 * 1024)?;
    ensure!(
        manifest.commit == selected,
        "current config manifest does not match selected candidate"
    );
    io::export(&directory, &["config.bundle", "manifest.json"])
}

/// Publish only a complete snapshot. A replay may replace the live directory,
/// so keep the previous tree reachable until the exchange has been synced.
fn publish_snapshot(
    repo: &Path,
    target: &Path,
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
            ensure!(metadata?.is_dir(), "invalid snapshot destination");
            RenameFlags::EXCHANGE
        }
    };
    renameat_with(CWD, &staged, CWD, target, flags)?;
    fs::File::open(parent)?
        .sync_all()
        .context("snapshot published, durability uncertain")?;
    Ok(())
}

/// Archive one validated candidate as inert source, without running its authoring or evaluation code.
pub(super) fn candidate(config: &Config) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let archive = io::receive(temporary.path())?;
    io::unpack(&archive, temporary.path(), CANDIDATE, &CANDIDATE[..5])?;
    let revision = io::bundle(temporary.path())?.commit;
    let validation: ValidationRecord = airlock_nix_core::state::read_json(
        &temporary.path().join("validation.json"),
        16 * 1024 * 1024,
    )?;
    let source = SubmittedConfiguration {
        commit: revision.clone(),
        bundle: file_hash(&temporary.path().join("config.bundle"))?,
        manifest: file_hash(&temporary.path().join("manifest.json"))?,
    };
    let prepared = temporary.path().join("prepared-source.tar");
    let has_prepared = prepared.try_exists()?;
    let _validated = ValidatedConfiguration::check(
        &source,
        validation,
        CandidateDocuments::read(temporary.path())?,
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
    for file in CANDIDATE.iter().chain(
        [
            "bundle-verify.log",
            "snapshot-git-clone.log",
            "snapshot-git-checkout.log",
        ]
        .iter(),
    ) {
        let source = temporary.path().join(file);
        if source == prepared && !has_prepared {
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

/// Validation receipts accepted as archival evidence.
#[derive(Deserialize)]
#[serde(untagged)]
enum DeploymentValidation {
    /// Content-bound validation also used by the current candidate protocol.
    Current(ValidationRecord),
    /// Identity and outcome of an older validation record, kept as evidence only.
    Historical(HistoricalValidation),
}

/// Archive one deployment attempt, validating every required document and its shared candidate identity.
pub(super) fn deployment(config: &Config) -> Result<()> {
    #[derive(Deserialize)]
    struct ArchiveHeader {
        /// Artifact kind retained verbatim with the accompanying diagnostic payload.
        schema: String,
    }

    let temporary = tempfile::tempdir()?;
    let archive = io::receive(temporary.path())?;
    let mut allowed = DOCUMENTS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect::<Vec<_>>();
    allowed.extend(LOGS.iter().map(|name| format!("logs/{name}")));
    allowed.push("resolution.json".into());
    let allowed = allowed.iter().map(String::as_str).collect::<Vec<_>>();
    let required = allowed
        .iter()
        .copied()
        .filter(|name| *name != "resolution.json")
        .collect::<Vec<_>>();
    io::unpack(&archive, temporary.path(), &allowed, &required)?;
    for (file, schema) in DOCUMENTS {
        if let Some(schema) = schema {
            let header: ArchiveHeader =
                airlock_nix_core::state::read_json(&temporary.path().join(file), 16 * 1024 * 1024)?;
            ensure!(
                header.schema == *schema,
                "unsupported deployment artifact schema: {file}"
            );
        }
    }
    let validation: DeploymentValidation = airlock_nix_core::state::read_json(
        &temporary.path().join("validation.json"),
        16 * 1024 * 1024,
    )?;
    let (validated_commit, validated_status) = match validation {
        DeploymentValidation::Current(validation) => {
            let resolution: airlock_nix_core::configuration::ResolutionRecord =
                airlock_nix_core::state::read_json(
                    &temporary.path().join("resolution.json"),
                    16 * 1024 * 1024,
                )?;
            ensure!(
                resolution.input == validation.identity()?,
                "resolution refers to a different validated candidate"
            );
            (validation.commit, validation.status)
        }
        DeploymentValidation::Historical(validation) => (validation.commit, validation.status),
    };
    let record: DeploymentAttempt = airlock_nix_core::state::read_json(
        &temporary.path().join("deployment.json"),
        16 * 1024 * 1024,
    )?;
    ensure!(
        record.schema == AttemptSchema::Deployment,
        "unsupported deployment artifact schema: deployment.json"
    );
    let id = identity(&record.deployment_id)?;
    let status = record.status;
    let revision = record.candidate_commit;
    let archived: ArchiveSummary = airlock_nix_core::state::read_json(
        &temporary.path().join("archive.json"),
        16 * 1024 * 1024,
    )?;
    ensure!(
        archived.candidate_commit == revision,
        "archived candidate differs from deployment"
    );
    let apply: ApplyAttempt =
        airlock_nix_core::state::read_json(&temporary.path().join("apply.json"), 16 * 1024 * 1024)?;
    ensure!(
        apply.schema == AttemptSchema::Apply
            && apply.status == status
            && apply.deployment_id == id
            && apply.candidate_commit.as_ref() == Some(&revision),
        "apply outcome or identity differs from deployment"
    );
    ensure!(
        archived.status == CheckStatus::Passed,
        "deployment artifact did not pass: archive.json"
    );
    ensure!(
        validated_status == CheckStatus::Passed,
        "deployment artifact did not pass: validation.json"
    );
    let references: ReferenceReport = airlock_nix_core::state::read_json(
        &temporary.path().join("domain-references.json"),
        16 * 1024 * 1024,
    )?;
    ensure!(
        references.passed(),
        "deployment artifact did not pass: domain-references.json"
    );
    // A failed attempt is diagnostic evidence, never a new current baseline. Keep unknown outcomes
    // distinct from success while allowing failures before a helper could publish its receipt.
    let host: ApplyReceipt = airlock_nix_core::state::read_json(
        &temporary.path().join("system-apply.json"),
        16 * 1024 * 1024,
    )?;
    ensure!(
        host.status == ApplyStatus::Passed || status == CheckStatus::Failed,
        "host activation outcome differs from deployment"
    );
    let setup: SetupSummary =
        airlock_nix_core::state::read_json(&temporary.path().join("setup.json"), 16 * 1024 * 1024)?;
    ensure!(
        setup.status == ApplyStatus::Passed || status == CheckStatus::Failed,
        "setup outcome differs from deployment"
    );
    ensure!(
        validated_commit == revision,
        "validation commit differs from deployment"
    );
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    if !repo.join(".git").is_dir() {
        init(config)?;
    }
    let _writer = writer(&repo)?;
    ensure!(
        repo.join("candidates").join(revision.as_str()).is_dir(),
        "deployment references missing candidate archive"
    );
    let files = if temporary.path().join("resolution.json").try_exists()? {
        &allowed
    } else {
        &required
    };
    // Record the observed predecessor before exposing even an incomplete archive.
    // The writer lock excludes competing pointer updates during this comparison.
    let intent = repo.join(".git").join(format!("airlock-predecessor-{id}"));
    let latest = pointer(&repo, "latest-deployment-attempt")?;
    if !repo.join("deployments").join(id).try_exists()? && !intent.try_exists()? {
        io::save(&intent, &latest)?;
    }
    if !retain_deployment(&repo, id, temporary.path(), files)? {
        let predecessor: Option<String> = if intent.try_exists()? {
            io::read(&intent)?
        } else {
            // Legacy partial copies have no proof of ordering.
            None
        };
        ensure!(
            latest == predecessor || latest.as_deref() == Some(id),
            "another deployment superseded the interrupted archive"
        );

        save_pointer(&repo, "latest-deployment-attempt", id)?;
        if status == CheckStatus::Passed {
            save_pointer(&repo, "latest-deployment", id)?;
            current(&repo, &revision)?;
            io::git(&repo, &["add", "latest-deployment"])?;
        }
        io::git(
            &repo,
            &[
                "add",
                "-f",
                "--",
                &format!("deployments/{id}"),
                "latest-deployment-attempt",
            ],
        )?;
        io::commit(
            &repo,
            &format!("record deployment {id}"),
            "Airlock dom0 archive",
            "airlock-dom0@localhost",
        )?;
    }
    if intent.try_exists()? {
        fs::remove_file(&intent)?;
    }
    let receipt = DeploymentArchiveReceipt {
        schema: DeploymentArchiveSchema::V1,
        status: CheckStatus::Passed,
        deployment_status: status,
        deployment_id: id.into(),
        candidate_commit: revision,
        vault_commit: io::git(&repo, &["rev-parse", "HEAD"])?.parse()?,
        archive_repo: repo,
    };
    println!("{receipt}", receipt = serde_json::to_string(&receipt)?);
    Ok(())
}

/// Publish complete evidence or reconcile a prior attempt. Only a matching Git tree
/// proves completion, so replaying an old receipt never advances the vault pointers.
fn retain_deployment(repo: &Path, id: &str, source: &Path, files: &[&str]) -> Result<bool> {
    let relative = format!("deployments/{id}");
    let target = repo.join(&relative);
    let head = io::git(repo, &["rev-parse", "--revs-only", "HEAD"])?;
    let committed = if head.is_empty() {
        String::new()
    } else {
        io::git(
            repo,
            &["ls-tree", "-r", "--name-only", &head, "--", &relative],
        )?
    };

    match target.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            ensure!(committed.is_empty(), "missing committed deployment: {id}");
            fs::create_dir_all(repo.join("deployments"))?;
            let pending = tempfile::tempdir_in(repo)?;
            fs::create_dir(pending.path().join("logs"))?;
            for file in files {
                fs::copy(source.join(file), pending.path().join(file))?;
            }
            fs::rename(pending.path(), target)?;
            return Ok(false);
        }
        metadata => ensure!(metadata?.is_dir(), "invalid deployment directory: {id}"),
    }

    // Older writers copied straight into the final directory. Check every retained
    // member before filling gaps, including optional documents and diagnostic logs.
    let mut missing = files.iter().copied().collect::<BTreeSet<_>>();
    for directory in ["", "logs"] {
        let path = target.join(directory);
        if !path.try_exists()? {
            continue;
        }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let name = Path::new(directory).join(entry.file_name());
            if name == Path::new("logs") && kind.is_dir() {
                continue;
            }
            let file = name.to_str().context("invalid deployment member name")?;
            ensure!(
                kind.is_file()
                    && missing.remove(file)
                    && file_hash(&source.join(file))? == file_hash(&entry.path())?,
                "conflicting deployment member: {id}/{file}"
            );
        }
    }

    if !committed.is_empty() {
        let expected = files
            .iter()
            .map(|file| format!("{relative}/{file}"))
            .collect::<BTreeSet<_>>();
        ensure!(
            missing.is_empty() && committed.lines().eq(expected.iter().map(String::as_str)),
            "incomplete committed deployment: {id}"
        );
        io::git(repo, &["diff", "--quiet", &head, "--", &relative])?;
        return Ok(true);
    }

    fs::create_dir_all(target.join("logs"))?;
    for file in missing {
        io::copy_record(&source.join(file), &target.join(file))?;
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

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
