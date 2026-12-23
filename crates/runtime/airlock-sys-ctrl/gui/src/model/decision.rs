//! Local audit records never authorize deployment.

use super::{PlanDocument, Review};
use crate::Decision;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Local audit receipt recording a human decision on the material displayed.
#[derive(Serialize)]
pub struct LocalDecision {
    /// Wire version of the local audit record.
    schema: &'static str,
    /// Authority scope carried by a purely local decision.
    authority: &'static str,
    /// Human choice about this review.
    decision: Decision,
    /// Digest of the complete material displayed.
    review_fingerprint: String,
    /// Source commit used for the baseline.
    baseline_revision: String,
    /// Candidate commit presented to the reviewer.
    candidate_revision: String,
    /// Dependency lock digest, absent in a source tree without flake.lock.
    lock_hash: Option<String>,
    /// Supplied plan with its original fields retained intact.
    deployment: Option<PlanDocument>,
    /// Seconds since the Unix epoch when the receipt was created.
    recorded_at_unix: u64,
}

impl Review {
    /// Both kinds of approval require displayable source.
    pub fn opaque_blocker(&self) -> Option<&'static str> {
        self.files
            .iter()
            .any(|file| file.opaque.is_some())
            .then_some("Some changed files cannot be displayed. Approval is disabled.")
    }

    /// Return why the source review cannot be approved faithfully, if any file is opaque.
    pub fn approval_blocker(&self) -> Option<&str> {
        if self.files.is_empty() {
            return Some("The baseline and candidate have no source changes.");
        }
        if let Some(reason) = self.opaque_blocker() {
            return Some(reason);
        }
        if self.deployment.is_none() {
            return Some(
                "Source review only. Load a saved deployment plan to enable local approval.",
            );
        }
        None
    }

    /// Create a local decision record bound to the review fingerprint; grant no deployment authority.
    pub fn decide(
        &self,
        decision: Decision,
        directory: Option<&Path>,
    ) -> Result<(LocalDecision, Option<PathBuf>)> {
        if matches!(decision, Decision::Approve)
            && let Some(reason) = self.approval_blocker()
        {
            bail!("{reason}");
        }

        let receipt = LocalDecision {
            schema: "airlock.ctrl-local-decision.v1",
            authority: "local-review-only",
            decision,
            review_fingerprint: self.fingerprint.clone(),
            baseline_revision: self.baseline.commit.clone(),
            candidate_revision: self.candidate.commit.clone(),
            lock_hash: self.lock_hash.clone(),
            deployment: self.deployment.clone(),
            recorded_at_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        };

        let path = match directory {
            Some(directory) if self.mode != "demo" => Some(receipt.persist(directory)?),
            _ => None,
        };
        Ok((receipt, path))
    }
}

impl LocalDecision {
    /// Publish exactly the receipt shown in the window, without replacing an earlier choice.
    fn persist(&self, directory: &Path) -> Result<PathBuf> {
        fs::create_dir_all(directory).context("creating local decision directory")?;
        let path = directory.join(format!(
            "{fingerprint}.json",
            fingerprint = self.review_fingerprint
        ));

        // Publish a complete private receipt atomically; never replace a previous decision.
        let mut output = tempfile::NamedTempFile::new_in(directory)?;
        let mut data = serde_json::to_vec_pretty(self)?;
        data.push(b'\n');
        output.write_all(&data)?;
        output.as_file().sync_all()?;

        output
            .persist_noclobber(&path)
            .context("creating decision receipt (an existing decision is never overwritten)")?;
        fs::File::open(directory)?.sync_all()?;

        Ok(path)
    }
}
