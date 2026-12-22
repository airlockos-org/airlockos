//! A local validation reports only evidence for the exported staging submission.
use super::*;
use airlock_nix_core::configuration::{
    CANDIDATE_MEMBERS, CheckKind, CheckOutcome, REQUIRED_CANDIDATE_MEMBERS, ValidationRecord,
};
use serde::Serialize;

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
    let writer = fs::File::open(&directory)?;
    writer
        .try_lock()
        .context("another staging validation is active")?;
    if !dirty.is_empty() {
        return reject_dirty(&repo, revision, &dirty, &result_path);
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
    let original = tempfile::tempdir()?;
    let members = ["config.bundle", "manifest.json"];
    io::unpack(&staged, original.path(), &members, &members)?;
    let submitted = io::submission(original.path(), revision.clone())?;
    let returned = temporary.path().join("returned.tar");

    // Keep the old inode pinned so a failed child cannot replay a previous receipt.
    let previous = previous_receipt(&result_path)?;
    let result = io::files(
        Command::new(&executable)
            .args(["configuration", "--config"])
            .arg(contract)
            .arg("validate")
            .env("AIRLOCK_CONFIG_VALIDATION_DIR", &directory),
        &staged,
        &returned,
        &errors,
    );
    if let Err(error) = result {
        if let Some(evidence) = new_failure(&result_path, previous.as_ref(), &revision)? {
            println!("{record}", record = serde_json::to_string(&evidence)?);
        }
        return Err(error);
    }
    let unpack = tempfile::tempdir()?;
    io::unpack(
        &returned,
        unpack.path(),
        CANDIDATE_MEMBERS,
        REQUIRED_CANDIDATE_MEMBERS,
    )?;
    let checked = io::checked_candidate(unpack.path())?;
    ensure!(
        checked.identity().source == submitted,
        "validator returned a different staging submission"
    );
    let mut evidence = checked.record().clone();
    io::copy_record(&returned, &validated)?;
    let topology = directory.join(format!("topology-{revision}.json"));
    let system = directory.join(format!("system-{revision}.json"));
    io::replace(&topology, checked.topology_bytes(), 0o600)?;
    io::replace(&system, checked.system_bytes(), 0o600)?;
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
    Ok(())
}

fn previous_receipt(path: &Path) -> Result<Option<fs::File>> {
    use rustix::fs::{Mode, OFlags, open};
    match open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = fs::File::from(fd);
            ensure!(file.metadata()?.is_file(), "invalid staging receipt");
            Ok(Some(file))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn new_failure(
    path: &Path,
    previous: Option<&fs::File>,
    revision: &GitRevision,
) -> Result<Option<ValidationRecord>> {
    use std::os::unix::fs::MetadataExt;
    let Some(current) = previous_receipt(path)? else {
        return Ok(None);
    };
    if let Some(previous) = previous {
        let old = previous.metadata()?;
        let new = current.metadata()?;
        if (old.dev(), old.ino()) == (new.dev(), new.ino()) {
            return Ok(None);
        }
    }
    let record: ValidationRecord = io::read(path)?;
    Ok((record.commit == *revision && record.status == CheckStatus::Failed).then_some(record))
}

fn reject_dirty(repo: &Path, revision: GitRevision, dirty: &str, result_path: &Path) -> Result<()> {
    let record = serde_json::to_value(DirtyWorktree {
        validation: HistoricalValidation {
            schema: HistoricalValidationSchema::V1,
            commit: revision,
            status: CheckStatus::Failed,
        },
        reason: "config staging worktree is dirty; commit changes before export",
        validator_role: "config-staging-local",
        repo,
        checks: [
            DirtyCheck {
                name: CheckKind::Clean,
                status: CheckOutcome::Failed,
                details: Some(dirty),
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
    io::save(result_path, &record)?;
    println!("{record}");
    anyhow::bail!("config staging worktree is dirty");
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_nix_core::configuration::{ValidationSchema, ValidatorRole};

    #[test]
    fn child_failure_reports_only_a_fresh_matching_failed_record() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("result");
        let revision: GitRevision = "a".repeat(40).parse()?;
        let mut record = ValidationRecord {
            schema: ValidationSchema::V2,
            status: CheckStatus::Failed,
            reason: "failed".into(),
            validator_role: ValidatorRole::Validator,
            commit: revision.clone(),
            artifacts: None,
            prepared_source: None,
            checks: vec![],
        };
        io::save(&path, &record)?;
        let pinned = previous_receipt(&path)?;
        let observed = || new_failure(&path, pinned.as_ref(), &revision);
        assert!(observed()?.is_none());
        io::save(&path, &record)?;
        assert_eq!(observed()?.as_ref(), Some(&record));
        record.status = CheckStatus::Passed;
        io::save(&path, &record)?;
        assert!(observed()?.is_none());
        record.status = CheckStatus::Failed;
        record.commit = "b".repeat(40).parse()?;
        io::save(&path, &record)?;
        assert!(observed()?.is_none());
        Ok(())
    }
}
