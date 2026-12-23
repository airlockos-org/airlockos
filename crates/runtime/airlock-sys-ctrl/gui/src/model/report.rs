//! Export the complete review and the separately applicable source patch.

use super::{Review, Revision, git::git};
use crate::effects::{self, PlannedEffects};
use anyhow::{Context, Result};
use serde::Serialize;
use similar::TextDiff;
use std::path::Path;

#[derive(Serialize)]
struct ClipboardIdentities<'a> {
    /// Wire version of the review model.
    schema: &'static str,
    /// Whether the review came from a repository or the embedded demo.
    mode: &'static str,
    /// Repository path, when supplied.
    repository: Option<&'a str>,
    /// Commit and subject of the baseline.
    baseline: &'a Revision,
    /// Commit and subject of the proposed source.
    candidate: &'a Revision,
    /// Digest of the candidate dependency lock, when present.
    lock_hash: Option<&'a str>,
    /// Digest binding the entire review.
    fingerprint: &'a str,
}

#[derive(Serialize)]
struct ClipboardFile<'a> {
    /// Repository-relative path shown in the review.
    path: &'a str,
    /// Git classification of this change.
    status: &'a str,
    /// Baseline mode when present.
    old_mode: Option<&'a str>,
    /// Candidate mode when present.
    new_mode: Option<&'a str>,
    /// Baseline blob identity when present.
    old_oid: Option<&'a str>,
    /// Candidate blob identity when present.
    new_oid: Option<&'a str>,
    /// Why the diff could not display this file, when applicable.
    opaque: Option<&'a str>,
    /// Number of added lines in the patch.
    additions: usize,
    /// Number of removed lines in the patch.
    deletions: usize,
}

/// Longer fences preserve source/plan text containing Markdown code fences.
fn code_block(text: &str, language: &str) -> String {
    let longest = text
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(3.max(longest + 1));
    let newline = if text.ends_with('\n') { "" } else { "\n" };
    format!("{fence}{language}\n{text}{newline}{fence}\n")
}

impl Review {
    /// A self-contained clipboard report; the patch remains separately extractable.
    pub fn clipboard_report(&self) -> Result<String> {
        let patch = self.patch()?;
        let effects = self.plan().map(PlannedEffects::from_plan);
        let identities = ClipboardIdentities {
            schema: self.schema,
            mode: self.mode,
            repository: self.repository.as_deref(),
            baseline: &self.baseline,
            candidate: &self.candidate,
            lock_hash: self.lock_hash.as_deref(),
            fingerprint: &self.fingerprint,
        };

        // Keep source text in the patch rather than cloning it into metadata.
        let files = self
            .files
            .iter()
            .map(|file| ClipboardFile {
                path: &file.path,
                status: &file.status,
                old_mode: file.old_mode.as_deref(),
                new_mode: file.new_mode.as_deref(),
                old_oid: file.old_oid.as_deref(),
                new_oid: file.new_oid.as_deref(),
                opaque: file.opaque.as_deref(),
                additions: file.additions,
                deletions: file.deletions,
            })
            .collect::<Vec<_>>();

        let mut report = format!(
            "# Airlock review\n\n{}\n\n## Review identities\n\n{}\n## Deployment effects\n\n{}\n\n## Changed files\n\n{}\n## Deployment plan\n\n",
            self.candidate.subject,
            code_block(&serde_json::to_string_pretty(&identities)?, "json"),
            effects::summary(effects.as_ref()),
            code_block(&serde_json::to_string_pretty(&files)?, "json"),
        );
        if let Some(deployment) = &self.deployment {
            report.push_str("Supplied plan; machine state has not been verified.\n\n");
            report.push_str(&code_block(&deployment.pretty()?, "json"));
        } else {
            report.push_str("No deployment plan supplied.\n");
        }

        report.push_str("\n## Source patch\n\n");
        if patch.is_empty() {
            report.push_str("No source changes between these commits.\n");
        } else {
            report.push_str(&code_block(&patch, "diff"));
        }

        Ok(report)
    }

    /// A complete, applicable patch for the immutable commits being reviewed.
    /// Never includes the worktree, executes diff helpers or applies the patch.
    pub fn patch(&self) -> Result<String> {
        if self.mode == "demo" {
            let mut patch = String::new();
            for file in &self.files {
                let before = format!("a/{path}", path = file.path);
                let after = format!("b/{path}", path = file.path);
                patch.push_str(&format!("diff --git {before} {after}\n"));
                patch.push_str(
                    &TextDiff::from_lines(&file.before, &file.after)
                        .unified_diff()
                        .context_radius(3)
                        .header(&before, &after)
                        .to_string(),
                );
            }
            return Ok(patch);
        }

        let repo = Path::new(
            self.repository
                .as_deref()
                .context("review has no repository")?,
        );
        let bytes = git(
            repo,
            &[
                "-c",
                "core.quotePath=true",
                "diff",
                "--binary",
                "--full-index",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-renames",
                "--no-relative",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--submodule=short",
                "--ignore-submodules=none",
                "--unified=3",
                &self.baseline.commit,
                &self.candidate.commit,
                "--",
            ],
        )?;

        String::from_utf8(bytes).context(
            "Git patch contains non-UTF-8 text and cannot be copied without changing its bytes",
        )
    }
}
