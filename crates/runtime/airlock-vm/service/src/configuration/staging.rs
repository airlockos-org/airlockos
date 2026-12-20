//! Preserve editable work while importing or exporting the staging role's source artifacts.

use airlock_nix_core::{
    admission::CheckStatus,
    configuration::{
        CandidateManifest, CandidateSchema, CheckKind, CheckOutcome, StagingImportReceipt,
        StagingImportSchema, StagingImportStatus, ValidationRecord,
    },
    identity::GitRevision,
};

use super::{Config, HistoricalValidation, HistoricalValidationSchema, io};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{fs, path::Path, process::Command};

/// Local validation display with the original validator evidence and staging paths.
#[derive(Serialize)]
struct LocalValidation<'a> {
    /// Shared validator record, including its unmodified content claims.
    #[serde(flatten)]
    evidence: ValidationRecord,
    /// Staging repository that supplied the candidate.
    repo: &'a Path,
    /// Local copy of the returned archive.
    validated_candidate: &'a Path,
    /// Diagnostics from the validator process.
    validator_stderr: &'a Path,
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

/// Local validation failure recorded before exporting any source.
#[derive(Serialize)]
struct DirtyWorktree<'a> {
    /// Historical validation protocol, commit and failed outcome.
    #[serde(flatten)]
    validation: HistoricalValidation,
    /// Explanation of why local validation did not run.
    reason: &'static str,
    /// Local role that observed the dirty worktree.
    validator_role: &'static str,
    /// Worktree that needs to be committed.
    repo: &'a Path,
    /// Cleanliness result followed by operations deliberately skipped.
    checks: [DirtyCheck<'a>; 4],
}

#[derive(Serialize)]
struct DirtyCheck<'a> {
    /// Shared validation check identity.
    name: CheckKind,
    /// Whether this check failed or was skipped.
    status: CheckOutcome,
    /// Porcelain Git status when reporting a dirty worktree.
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a str>,
    /// Expected Nix output for a skipped evaluation check.
    #[serde(skip_serializing_if = "Option::is_none")]
    attr: Option<&'static str>,
}

/// Validate local staging through the same native export/validator commands, retaining caller-visible receipts.
pub(super) fn validate(config: &Config, contract: &std::path::Path) -> Result<()> {
    let repo = io::path("AIRLOCK_CONFIG_REPO_PATH", &config.repo);
    ensure!(
        repo.join(".git").is_dir(),
        "missing Git repo; run airlock-config-staging-init first"
    );
    let revision: GitRevision = io::git(&repo, &["rev-parse", "HEAD"])?.parse()?;
    let dirty = io::git(&repo, &["status", "--porcelain"])?;
    let directory = io::path("AIRLOCK_CONFIG_VALIDATION_DIR", &config.validation);
    fs::create_dir_all(directory.join("logs"))?;
    let result_path = directory.join(format!("{revision}.json"));
    if !dirty.is_empty() {
        let record = serde_json::to_value(DirtyWorktree {
            validation: HistoricalValidation {
                schema: HistoricalValidationSchema::V1,
                commit: revision,
                status: CheckStatus::Failed,
            },
            reason: "config staging worktree is dirty; commit changes before export",
            validator_role: "config-staging-local",
            repo: &repo,
            checks: [
                DirtyCheck {
                    name: CheckKind::Clean,
                    status: CheckOutcome::Failed,
                    details: Some(&dirty),
                    attr: None,
                },
                DirtyCheck {
                    name: CheckKind::TopologyEval,
                    status: CheckOutcome::Skipped,
                    details: None,
                    attr: Some("airlock.topology"),
                },
                DirtyCheck {
                    name: CheckKind::SystemEval,
                    status: CheckOutcome::Skipped,
                    details: None,
                    attr: Some("airlock.system"),
                },
                DirtyCheck {
                    name: CheckKind::Flake,
                    status: CheckOutcome::Skipped,
                    details: None,
                    attr: None,
                },
            ],
        })?;
        io::save(&result_path, &record)?;
        println!("{record}");
        anyhow::bail!("config staging worktree is dirty");
    }
    let temporary = tempfile::tempdir()?;
    let staged = temporary.path().join("staged.tar");
    let validated = directory.join(format!("validated-candidate-{revision}.tar"));
    let errors = directory
        .join("logs")
        .join(format!("staging-validator-{revision}.stderr.log"));
    let executable = std::env::current_exe()?;
    io::files(
        Command::new(&executable)
            .args(["configuration", "--config"])
            .arg(contract)
            .arg("staging-export"),
        std::path::Path::new("/dev/null"),
        &staged,
        &errors,
    )?;
    let result = io::files(
        Command::new(&executable)
            .args(["configuration", "--config"])
            .arg(contract)
            .arg("validate")
            .env("AIRLOCK_CONFIG_VALIDATION_DIR", &directory),
        &staged,
        &validated,
        &errors,
    );
    if let Err(error) = result {
        if result_path.is_file() {
            let evidence: ValidationRecord = io::read(&result_path)?;
            println!("{record}", record = serde_json::to_string(&evidence)?);
        }
        return Err(error);
    }
    let unpack = tempfile::tempdir()?;
    let members = [
        "config.bundle",
        "validation.json",
        "manifest.json",
        "topology.json",
        "system.json",
        "prepared-source.tar",
    ];
    io::unpack(&validated, unpack.path(), &members, &members[..5])?;
    let mut evidence: ValidationRecord = airlock_nix_core::state::read_json(
        &unpack.path().join("validation.json"),
        16 * 1024 * 1024,
    )?;
    ensure!(
        evidence.commit == revision,
        "local staging validation returned another candidate"
    );
    let topology = directory.join(format!("topology-{revision}.json"));
    let system = directory.join(format!("system-{revision}.json"));
    fs::copy(unpack.path().join("topology.json"), &topology)?;
    fs::copy(unpack.path().join("system.json"), &system)?;
    for check in &mut evidence.checks {
        match check.name {
            CheckKind::TopologyEval => check.evidence.output = Some(Some(topology.clone())),
            CheckKind::TopologySchema => check.evidence.path = Some(Some(topology.clone())),
            CheckKind::SystemEval => check.evidence.output = Some(Some(system.clone())),
            CheckKind::SystemSchema => check.evidence.path = Some(Some(system.clone())),
            _ => {}
        }
    }
    let record = LocalValidation {
        evidence,
        repo: &repo,
        validated_candidate: &validated,
        validator_stderr: &errors,
    };
    io::save(&result_path, &record)?;
    println!("{record}", record = serde_json::to_string(&record)?);
    ensure!(
        record.evidence.status == CheckStatus::Passed,
        "local staging validation did not pass"
    );
    Ok(())
}
