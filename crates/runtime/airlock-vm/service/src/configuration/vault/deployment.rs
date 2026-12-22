//! Retain deployments, reconcile interrupted attempts and advance pointers under the writer lock.
use super::*;

enum Retention {
    /// Directory is complete, but the Git transaction still needs to finish.
    Pending,
    /// Already committed. Never repeat pointer updates on this path.
    Committed,
}

pub(super) fn archive(config: &Config, evidence: evidence::Evidence) -> Result<()> {
    let record = evidence.attempt;
    let id = record.deployment_id.as_str();
    let revision = record.candidate_commit;
    let status = record.status;
    let files = evidence
        .files
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let repo = io::path("AIRLOCK_CONFIG_ARCHIVE_PATH", &config.archive);
    if !repo.join(".git").is_dir() {
        init(config)?;
    }
    let _writer = writer(&repo)?;
    ensure!(
        repo.join("candidates").join(revision.as_str()).is_dir(),
        "deployment references missing candidate archive"
    );
    // Record the observed predecessor before exposing even an incomplete archive.
    // The writer lock excludes competing pointer updates during this comparison.
    let intent = repo.join(".git").join(format!("airlock-predecessor-{id}"));
    let latest = pointer(&repo, "latest-deployment-attempt")?;
    if !repo.join("deployments").join(id).try_exists()? && !intent.try_exists()? {
        io::save(&intent, &latest)?;
    }
    if let Retention::Pending = retain_deployment(&repo, id, evidence.source.path(), &files)? {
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
fn retain_deployment(repo: &Path, id: &str, source: &Path, files: &[&str]) -> Result<Retention> {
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

            publish_tree(repo, &target, Publication::New, |staged| {
                fs::create_dir_all(staged.join("logs"))?;
                for file in files {
                    fs::copy(source.join(file), staged.join(file))?;
                }
                Ok(())
            })?;
            return Ok(Retention::Pending);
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
        return Ok(Retention::Committed);
    }

    fs::create_dir_all(target.join("logs"))?;
    for file in missing {
        io::copy_record(&source.join(file), &target.join(file))?;
    }
    Ok(Retention::Pending)
}
