use crate::{
    Decision,
    effects::{self, PlannedEffects},
};
use airlock_machine_core::model::Plan as DeploymentPlan;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, value::RawValue};
use sha2::{Digest, Sha256};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BLOB: usize = 1024 * 1024;

const MAX_PLAN: u64 = 16 * 1024 * 1024;

/// Source commit and display summary for one side of a review.
#[derive(Clone, Serialize)]
pub struct Revision {
    /// Git commit identity displayed for this side of the review.
    pub commit: String,
    /// First line of the commit message displayed beside its identity.
    pub subject: String,
}

/// Supplied plan and its checked display fields. Serialization retains the exact
/// original content used for the review fingerprint and decision receipt.
#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct PlanDocument {
    /// Complete input, including diagnostic and release-specific extensions.
    original: Box<RawValue>,
    /// Fields interpreted by the GUI after validating the applicable source binding.
    #[serde(skip)]
    preview: PlanPreview,
}

/// Display fields derived from the shared deployment plan.
#[derive(Clone)]
pub struct PlanPreview {
    /// Guests whose configured state differs from the baseline.
    pub changed: Vec<String>,
    /// Guests stopped in the supplied order.
    pub stop: Vec<String>,
    /// Guests started in the supplied order.
    pub start: Vec<String>,
    /// Retired guests, with omission distinct from an explicitly empty list.
    pub retire: Option<Vec<String>>,
    /// Restored guests, with omission distinct from an explicitly empty list.
    pub restore: Option<Vec<String>>,
    /// Reboot requirement, absent when the plan cannot establish it.
    pub host_reboot_required: Option<bool>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl PlanDocument {
    /// Decode the shared plan and check both envelope and inner candidate claims.
    fn decode(original: Box<RawValue>, candidate: &str, lock_hash: Option<&str>) -> Result<Self> {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            /// Wrapped plan when the supplied file uses an envelope.
            #[serde(borrow, default, deserialize_with = "present")]
            plan: Option<&'a RawValue>,
            /// Revision reported alongside the plan or in a bare document.
            #[serde(default, deserialize_with = "present")]
            revision: Option<String>,
            /// Dependency selection, including explicit absence when supplied.
            #[serde(default, deserialize_with = "present")]
            lock_hash: Option<Option<String>>,
        }

        #[derive(Deserialize)]
        struct Presence {
            /// Whether the producer reported retirements, including an empty list.
            retire: Option<serde::de::IgnoredAny>,
            /// Whether the producer reported restorations, including an empty list.
            restore: Option<serde::de::IgnoredAny>,
        }

        ensure!(
            original.get().trim_start().starts_with('{'),
            "deployment plan must be a JSON object"
        );
        let envelope: Envelope<'_> =
            serde_json::from_str(original.get()).context("invalid deployment plan envelope")?;
        let body = envelope.plan.unwrap_or(&original).get();
        ensure!(
            body.trim_start().starts_with('{'),
            "deployment plan must be a JSON object"
        );
        let plan: DeploymentPlan = serde_json::from_str(body).context("invalid deployment plan")?;
        let presence: Presence = serde_json::from_str(body)?;
        ensure!(
            [
                envelope.revision.as_deref(),
                plan.revision.as_ref().map(|revision| revision.as_str())
            ]
            .into_iter()
            .flatten()
            .all(|revision| revision == candidate),
            "plan revision differs from candidate commit"
        );
        ensure!(
            envelope
                .lock_hash
                .as_ref()
                .is_none_or(|hash| hash.as_deref() == lock_hash)
                && plan
                    .lock_hash
                    .as_ref()
                    .is_none_or(|hash| Some(hash.as_str()) == lock_hash),
            "plan lock hash differs from candidate flake.lock"
        );

        let names = |names: Vec<airlock_nix_core::identity::GuestName>| {
            names.into_iter().map(|name| name.to_string()).collect()
        };
        let preview = PlanPreview {
            changed: names(plan.changed),
            stop: names(plan.stop),
            start: names(plan.start),
            retire: presence.retire.map(|_| names(plan.retire)),
            restore: presence.restore.map(|_| names(plan.restore)),
            host_reboot_required: plan.host_reboot_required,
        };

        Ok(Self { original, preview })
    }

    /// Present the original evidence with the established JSON field ordering.
    pub fn pretty(&self) -> Result<String> {
        let value: Value = serde_json::from_str(self.original.get())?;
        Ok(serde_json::to_string_pretty(&value)?)
    }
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

/// Complete review material binding source changes and supplied deployment effects to a digest.
#[derive(Clone, Serialize)]
pub struct Review {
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
    /// Digest binding the decision to the complete displayed review record.
    pub fingerprint: String,
}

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

#[derive(Clone)]
struct Entry {
    /// Git tree file mode used to detect metadata-only changes.
    mode: String,
    /// Git blob identity used to load the tree entry contents.
    oid: String,
}

fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("--no-pager")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .output()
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
        return Ok((format!("Submodule commit: {}\n", entry.oid), None));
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
    format!("{:x}", Sha256::digest(bytes))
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
    /// Resolve committed baseline/candidate trees and load their changed files and optional plan.
    pub fn from_git(repo: &Path, base: &str, candidate: &str, plan: Option<&Path>) -> Result<Self> {
        let repo = repo.canonicalize().context("opening repository")?;
        let baseline = revision(&repo, base)?;
        let candidate = revision(&repo, candidate)?;

        let before_tree = tree(&repo, &baseline.commit)?;
        let after_tree = tree(&repo, &candidate.commit)?;

        let paths: BTreeSet<_> = before_tree.keys().chain(after_tree.keys()).collect();
        let mut files = Vec::new();
        for path in paths {
            let old = before_tree.get(path);
            let new = after_tree.get(path);
            if old.map(|entry| (&entry.oid, &entry.mode))
                == new.map(|entry| (&entry.oid, &entry.mode))
            {
                continue;
            }
            ensure!(
                files.len() < 4096,
                "candidate exceeds 4096 changed files; review cannot be truncated"
            );

            let (before, old_opaque) = content(&repo, old)?;
            let (after, new_opaque) = content(&repo, new)?;
            files.push(change(
                path.clone(),
                old,
                new,
                before,
                after,
                old_opaque.or(new_opaque),
            ));
        }

        let lock_hash = if let Some(entry) = after_tree.get("flake.lock") {
            ensure!(
                entry.mode == "100644" || entry.mode == "100755",
                "candidate flake.lock must be a regular file"
            );
            Some(digest(&git(&repo, &["cat-file", "blob", &entry.oid])?))
        } else {
            None
        };

        let deployment = if let Some(path) = plan {
            ensure!(fs::metadata(path)?.len() <= MAX_PLAN, "plan exceeds 16 MiB");
            let original = airlock_nix_core::state::parse_json(&fs::read(path)?, path)
                .context("reading plan JSON")?;
            Some(PlanDocument::decode(
                original,
                &candidate.commit,
                lock_hash.as_deref(),
            )?)
        } else {
            None
        };

        let mut review = Self {
            schema: "airlock.ctrl-local-review.v1",
            mode: "local",
            repository: Some(repo.to_string_lossy().into_owned()),
            baseline,
            candidate,
            lock_hash,
            files,
            deployment,
            fingerprint: String::new(),
        };
        review.fingerprint = review.calculate_fingerprint()?;
        Ok(review)
    }

    fn calculate_fingerprint(&self) -> Result<String> {
        // Bind all displayed source, blob identities, file modes and plan contents.
        let mut value = serde_json::to_value(self)?;
        value.as_object_mut().unwrap().remove("fingerprint");
        Ok(digest(&serde_json::to_vec(&value)?))
    }

    /// Return why the source review cannot be approved faithfully, if any file is opaque.
    pub fn approval_blocker(&self) -> Option<&str> {
        if self.files.is_empty() {
            return Some("The baseline and candidate have no source changes.");
        }
        if self.files.iter().any(|file| file.opaque.is_some()) {
            return Some("Some changed files cannot be displayed. Approval is disabled.");
        }
        if self.deployment.is_none() {
            return Some(
                "Source review only. Load a saved deployment plan to enable local approval.",
            );
        }
        None
    }

    /// Create a local decision record bound to the review fingerprint; grant no deployment authority.
    pub fn receipt(&self, decision: Decision) -> Result<LocalDecision> {
        if matches!(decision, Decision::Approve)
            && let Some(reason) = self.approval_blocker()
        {
            bail!("{reason}");
        }

        Ok(LocalDecision {
            schema: "airlock.ctrl-local-decision.v1",
            authority: "local-review-only",
            decision,
            review_fingerprint: self.fingerprint.clone(),
            baseline_revision: self.baseline.commit.clone(),
            candidate_revision: self.candidate.commit.clone(),
            lock_hash: self.lock_hash.clone(),
            deployment: self.deployment.clone(),
            recorded_at_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        })
    }

    /// Write a unique local decision receipt and return its path without overwriting an earlier decision.
    pub fn record_decision(
        &self,
        decision: Decision,
        directory: &Path,
    ) -> Result<std::path::PathBuf> {
        ensure!(self.mode != "demo", "demo decisions stay in memory");
        let receipt = self.receipt(decision)?;

        fs::create_dir_all(directory).context("creating local decision directory")?;
        let path = directory.join(format!("{}.json", self.fingerprint));

        // Publish a complete private receipt atomically; never replace a previous decision.
        let mut output = tempfile::NamedTempFile::new_in(directory)?;
        let mut data = serde_json::to_vec_pretty(&receipt)?;
        data.push(b'\n');
        output.write_all(&data)?;
        output.as_file().sync_all()?;

        output
            .persist_noclobber(&path)
            .context("creating decision receipt (an existing decision is never overwritten)")?;
        fs::File::open(directory)?.sync_all()?;

        Ok(path)
    }

    /// Borrow the supplied plan from either a plan envelope or bare deployment record.
    pub fn plan(&self) -> Option<&PlanPreview> {
        self.deployment.as_ref().map(|plan| &plan.preview)
    }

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
                let before = format!("a/{}", file.path);
                let after = format!("b/{}", file.path);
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

    /// Return synthetic review data covering multiple files, separated hunks and deployment effects.
    pub fn demo() -> Self {
        let examples = [
            (
                "src/personal.rs",
                include_str!("../examples/diff-context/usr-home.before.rs"),
                include_str!("../examples/diff-context/usr-home.after.rs"),
            ),
            (
                "src/media.rs",
                "",
                r#"//! Declare an isolated media VM.

use airlock_config::model::{AuthoringError, GiB, Isolated, Vm, VmHandle};

/// Keep media playback separate from the networked personal workspace.
pub fn media() -> Result<VmHandle<Isolated>, AuthoringError> {
    Vm::isolated("usr-media", GiB(8))
}
"#,
            ),
            (
                "src/browser.rs",
                r#"//! Select the personal VM's browser package.

/// Return the target package attribute for browser installation.
pub fn browser_package() -> &'static str {
    "firefox"
}
"#,
                "",
            ),
            (
                "src/controller.rs",
                r#"//! Select controller memory for the machine declaration.

use airlock_config::model::{Memory, MiB};

/// Reserve fixed memory for controller builds.
pub fn memory() -> Memory {
    Memory::Fixed(MiB(8192))
}
"#,
                r#"//! Select controller memory for the machine declaration.

use airlock_config::model::{Memory, MiB};

/// Reserve fixed memory for controller builds.
pub fn memory() -> Memory {
    Memory::Fixed(MiB(12288))
}
"#,
            ),
            (
                "src/policy.rs",
                r#"//! Declare explicit Qubes permissions for controller operations.

/// Return the policy lines installed by the host component.
pub fn rules() -> &'static [&'static str] {
    &["airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow"]
}
"#,
                r#"//! Declare explicit Qubes permissions for controller operations.

/// Return the policy lines installed by the host component.
pub fn rules() -> &'static [&'static str] {
    &[
        "airlock.Ctrl.MachineControl +status sys-ctrl dom0 allow",
        "qubes.OpenURL * usr-home @dispvm ask",
    ]
}
"#,
            ),
        ];
        let mut files: Vec<_> = examples
            .into_iter()
            .map(|(path, before, after)| {
                let old = Entry {
                    mode: "100644".into(),
                    oid: digest(before.as_bytes()),
                };
                let new = Entry {
                    mode: "100644".into(),
                    oid: digest(after.as_bytes()),
                };
                change(
                    path.into(),
                    (!before.is_empty()).then_some(&old),
                    (!after.is_empty()).then_some(&new),
                    before.into(),
                    after.into(),
                    None,
                )
            })
            .collect();
        files.sort_by(|left, right| left.path.cmp(&right.path));

        #[derive(Serialize)]
        struct DemoPlan {
            /// Lifecycle changes shown in the example.
            plan: DemoEffects,
            /// Example state displayed alongside the changes.
            phase: &'static str,
            /// Marks the supplied plan as demonstration data.
            example: bool,
        }

        #[derive(Serialize)]
        struct DemoEffects {
            /// VMs with configuration changes.
            changed: [&'static str; 3],
            /// VMs stopped during the example.
            stop: [&'static str; 2],
            /// VMs started during the example.
            start: [&'static str; 3],
            /// The example retires no VMs.
            retire: [&'static str; 0],
            /// The example restores no VMs.
            restore: [&'static str; 0],
            /// The example does not require a reboot.
            host_reboot_required: bool,
        }

        let plan = DemoPlan {
            plan: DemoEffects {
                changed: ["sys-ctrl", "usr-home", "usr-media"],
                stop: ["usr-home", "sys-ctrl"],
                start: ["sys-ctrl", "usr-home", "usr-media"],
                retire: [],
                restore: [],
                host_reboot_required: false,
            },
            phase: "prepared",
            example: true,
        };
        let original =
            serde_json::value::to_raw_value(&plan).expect("the embedded plan is serializable");
        let deployment = PlanDocument::decode(original, "example-candidate", None)
            .expect("the embedded plan is valid");

        let mut review = Self {
            schema: "airlock.ctrl-local-review.v1",
            mode: "demo",
            repository: None,
            baseline: Revision {
                commit: "example-baseline".into(),
                subject: "Current configuration · example".into(),
            },
            candidate: Revision {
                commit: "example-candidate".into(),
                subject: "Update desktop applications, preferences and controller GUI · example"
                    .into(),
            },
            lock_hash: None,
            files,
            deployment: Some(deployment),
            fingerprint: String::new(),
        };
        review.fingerprint = review.calculate_fingerprint().unwrap();
        review
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;

    /// The typed preview leaves the complete canonical fingerprint input intact.
    #[test]
    fn plan_preview_retains_the_original_fingerprint_input() -> Result<()> {
        let source = r#"{
            "extension": {"report": null},
            "plan": {
                "stop": ["usr-home"],
                "retire": [],
                "start": [],
                "changed": ["usr-home"],
                "host_reboot_required": null
            },
            "lock_hash": null
        }"#;
        let baseline: Value = serde_json::from_str(source)?;
        let original = RawValue::from_string(source.to_owned())?;
        let plan = PlanDocument::decode(original, "example-candidate", None)?;
        assert_eq!(plan.preview.stop, ["usr-home"]);
        assert_eq!(plan.preview.retire, Some(Vec::new()));
        assert_eq!(plan.preview.restore, None);
        assert_eq!(
            serde_json::to_vec(&serde_json::to_value(&plan)?)?,
            serde_json::to_vec(&baseline)?
        );
        Ok(())
    }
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
