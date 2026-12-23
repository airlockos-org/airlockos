//! Read committed trees and blobs without consulting working files or replace refs.

use super::{Entry, FileChange, PlanDocument, Review, ReviewMaterial, Revision, change, digest};
use airlock_nix_core::runtime::process;
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const MAX_BLOB: usize = 1024 * 1024;

pub(super) fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = process::run(
        Command::new("git")
            .arg("--no-pager")
            .arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_REPLACE_OBJECTS", "1"),
        None,
        Some(Duration::from_secs(60)),
    )
    .context("running Git")?;
    ensure!(
        output.status.success(),
        "Git failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn revision(repo: &Path, reference: &str) -> Result<Revision> {
    let commit = String::from_utf8(git(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ],
    )?)?
    .trim()
    .to_owned();
    let subject = String::from_utf8(git(repo, &["show", "-s", "--format=%s", &commit])?)?
        .trim()
        .to_owned();
    Ok(Revision { commit, subject })
}

fn tree(repo: &Path, commit: &str) -> Result<BTreeMap<String, Entry>> {
    let raw = git(repo, &["ls-tree", "-r", "-z", "--full-tree", commit])?;
    let mut entries = BTreeMap::new();
    for record in raw.split(|byte| *byte == 0).filter(|item| !item.is_empty()) {
        let tab = record
            .iter()
            .position(|byte| *byte == b'\t')
            .context("invalid Git tree record")?;
        let fields: Vec<_> = std::str::from_utf8(&record[..tab])?
            .split_whitespace()
            .collect();
        ensure!(fields.len() == 3, "invalid Git tree metadata");

        // Never turn tree paths into filesystem paths or follow candidate symlinks.
        let path = std::str::from_utf8(&record[tab + 1..])
            .context("non-UTF-8 Git paths cannot be reviewed")?;
        entries.insert(
            path.to_owned(),
            Entry {
                mode: fields[0].into(),
                oid: fields[2].into(),
            },
        );
    }

    Ok(entries)
}

fn content(repo: &Path, entry: Option<&Entry>) -> Result<(String, Option<String>)> {
    let Some(entry) = entry else {
        return Ok((String::new(), None));
    };
    if entry.mode == "160000" {
        return Ok((format!("Submodule commit: {oid}\n", oid = entry.oid), None));
    }

    let size: usize = String::from_utf8(git(repo, &["cat-file", "-s", &entry.oid])?)?
        .trim()
        .parse()?;
    if size > MAX_BLOB {
        return Ok((
            String::new(),
            Some(format!(
                "File exceeds the 1 MiB display limit ({size} bytes)."
            )),
        ));
    }

    let bytes = git(repo, &["cat-file", "blob", &entry.oid])?;
    if bytes.contains(&0) {
        return Ok((
            String::new(),
            Some("Binary content cannot be displayed as text.".into()),
        ));
    }

    match String::from_utf8(bytes) {
        Ok(text) => Ok((text, None)),
        Err(_) => Ok((
            String::new(),
            Some("Non-UTF-8 content cannot be displayed as text.".into()),
        )),
    }
}

fn changed_files(
    repo: &Path,
    before_tree: &BTreeMap<String, Entry>,
    after_tree: &BTreeMap<String, Entry>,
) -> Result<Vec<FileChange>> {
    let paths: BTreeSet<_> = before_tree.keys().chain(after_tree.keys()).collect();
    let mut files = Vec::new();
    for path in paths {
        let old = before_tree.get(path);
        let new = after_tree.get(path);
        if old.map(|entry| (&entry.oid, &entry.mode)) == new.map(|entry| (&entry.oid, &entry.mode))
        {
            continue;
        }
        ensure!(
            files.len() < 4096,
            "candidate exceeds 4096 changed files; review cannot be truncated"
        );

        let (before, old_opaque) = content(repo, old)?;
        let (after, new_opaque) = content(repo, new)?;
        files.push(change(
            path.clone(),
            old,
            new,
            before,
            after,
            old_opaque.or(new_opaque),
        ));
    }

    Ok(files)
}

impl Review {
    /// Resolve committed baseline/candidate trees and load their changed files and optional plan.
    pub fn from_git(repo: &Path, base: &str, candidate: &str, plan: Option<&Path>) -> Result<Self> {
        let repo = repo.canonicalize().context("opening repository")?;
        let baseline = revision(&repo, base)?;
        let candidate = revision(&repo, candidate)?;

        let before_tree = tree(&repo, &baseline.commit)?;
        let after_tree = tree(&repo, &candidate.commit)?;
        let files = changed_files(&repo, &before_tree, &after_tree)?;
        let lock_hash = if let Some(entry) = after_tree.get("flake.lock") {
            ensure!(
                entry.mode == "100644" || entry.mode == "100755",
                "candidate flake.lock must be a regular file"
            );
            Some(digest(&git(&repo, &["cat-file", "blob", &entry.oid])?))
        } else {
            None
        };

        let deployment = plan
            .map(|path| PlanDocument::load(path, &candidate.commit, lock_hash.as_deref()))
            .transpose()?;

        ReviewMaterial {
            schema: "airlock.ctrl-local-review.v1",
            mode: "local",
            repository: Some(repo.to_string_lossy().into_owned()),
            baseline,
            candidate,
            lock_hash,
            files,
            deployment,
        }
        .bind()
    }
}
