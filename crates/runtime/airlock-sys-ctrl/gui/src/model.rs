//! Bind source, alignment and deployment evidence before display or decision.

mod decision;

mod demo;

mod git;

mod plan;

mod report;

use anyhow::Result;
pub use decision::LocalDecision;
pub use plan::{PlanDocument, PlanPreview};
use serde::Serialize;
use sha2::{Digest, Sha256};
use similar::TextDiff;

/// Source commit and display summary for one side of a review.
#[derive(Clone, Serialize)]
pub struct Revision {
    /// Git commit identity displayed for this side of the review.
    pub commit: String,
    /// First line of the commit message displayed beside its identity.
    pub subject: String,
}

/// One changed Git path with full source for expanding context and producing a faithful patch.
#[derive(Clone, Serialize)]
pub struct FileChange {
    /// Repository-relative file path displayed in the review tree.
    pub path: String,
    /// Git change kind, such as added, modified, deleted or renamed.
    pub status: String,
    /// Baseline Git file mode, absent when the path was added.
    pub old_mode: Option<String>,
    /// Candidate Git file mode, absent when the path was deleted.
    pub new_mode: Option<String>,
    /// Baseline blob identity, absent when no baseline file exists.
    pub old_oid: Option<String>,
    /// Candidate blob identity, absent when no candidate file exists.
    pub new_oid: Option<String>,
    /// Complete baseline source used for context expansion and copying.
    pub before: String,
    /// Complete candidate source used for context expansion and copying.
    pub after: String,
    /// Explanation when file contents cannot be rendered as a text diff.
    pub opaque: Option<String>,
    /// Number of added text lines reported for this file.
    pub additions: usize,
    /// Number of removed text lines reported for this file.
    pub deletions: usize,
    /// Alignment behind the displayed counts and hunk positions. Never part of the review wire data.
    #[serde(skip)]
    pub(crate) operations: Vec<similar::DiffOp>,
}

/// Complete review material binding source changes and supplied deployment effects for fingerprinting.
#[derive(Clone, Serialize)]
pub struct ReviewMaterial {
    /// Wire format identifier used to reject unsupported record versions.
    pub schema: &'static str,
    /// Input origin distinguishing synthetic demo data from repository review.
    pub mode: &'static str,
    /// Repository path used to load source, absent for standalone demo data.
    pub repository: Option<String>,
    /// Source commit currently deployed, displayed on the left.
    pub baseline: Revision,
    /// Proposed source commit displayed on the right.
    pub candidate: Revision,
    /// SHA-256 of flake.lock, binding the source to its dependency versions.
    pub lock_hash: Option<String>,
    /// Changed files with their complete source and Git metadata.
    pub files: Vec<FileChange>,
    /// Optional supplied deployment effects, retained in the copied review.
    pub deployment: Option<PlanDocument>,
}

/// A review exposes its material read-only so edits cannot invalidate its fingerprint.
#[derive(Clone, Serialize)]
pub struct Review {
    /// Keep the existing flat wire representation.
    #[serde(flatten)]
    material: ReviewMaterial,
    /// Digest of the complete canonical review input.
    fingerprint: String,
}

impl ReviewMaterial {
    fn bind(self) -> Result<Review> {
        // Canonicalize object keys, including unknown fields of the original plan.
        let value = serde_json::to_value(&self)?;
        let fingerprint = digest(&serde_json::to_vec(&value)?);
        Ok(Review {
            material: self,
            fingerprint,
        })
    }
}

impl std::ops::Deref for Review {
    type Target = ReviewMaterial;

    fn deref(&self) -> &Self::Target {
        &self.material
    }
}

impl Review {
    /// Identify the precise material shown to the reviewer.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

#[derive(Clone)]
struct Entry {
    /// Git tree file mode used to detect metadata-only changes.
    mode: String,
    /// Git blob identity used to load the tree entry contents.
    oid: String,
}

fn change(
    path: String,
    old: Option<&Entry>,
    new: Option<&Entry>,
    before: String,
    after: String,
    opaque: Option<String>,
) -> FileChange {
    let diff = TextDiff::configure()
        .timeout(std::time::Duration::from_millis(250))
        .diff_lines(&before, &after);
    let operations = diff.ops().to_vec();
    let mut additions = 0;
    let mut deletions = 0;
    for op in &operations {
        if op.tag() != similar::DiffTag::Equal {
            additions += op.new_range().len();
            deletions += op.old_range().len();
        }
    }

    FileChange {
        path,
        status: match (old, new) {
            (None, _) => "Added",
            (_, None) => "Deleted",
            _ => "Modified",
        }
        .into(),
        old_mode: old.map(|entry| entry.mode.clone()),
        new_mode: new.map(|entry| entry.mode.clone()),
        old_oid: old.map(|entry| entry.oid.clone()),
        new_oid: new.map(|entry| entry.oid.clone()),
        before,
        after,
        opaque,
        operations,
        additions,
        deletions,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{hash:x}", hash = Sha256::digest(bytes))
}

#[test]
fn review_totals_match_alignment_without_exporting_rendering_state() {
    let file = change(
        "sample".into(),
        None,
        None,
        "same\nold\n".into(),
        "same\nnew\nmore".into(),
        None,
    );
    assert_eq!((file.additions, file.deletions), (2, 1));
    let wire = serde_json::to_value(&file).unwrap();
    assert!(wire.get("operations").is_none());
    assert_eq!(wire["before"], "same\nold\n");
}

/// The wire fingerprint excludes only itself, including when the plan has extra fields.
#[test]
fn fingerprint_covers_the_serialized_material() -> Result<()> {
    let review = Review::demo();
    let mut wire = serde_json::to_value(&review)?;
    wire.as_object_mut().unwrap().remove("fingerprint");
    assert_eq!(review.fingerprint(), digest(&serde_json::to_vec(&wire)?));
    Ok(())
}
