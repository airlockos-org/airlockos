//! Persist exact release targets and the next unfinished pruning step.

use super::*;

#[derive(Serialize, Deserialize)]
pub(super) struct Pruning {
    // Exact preview captured before deletion started, in the existing flat wire format.
    #[serde(flatten)]
    pub(super) preview: PrunePreview,

    // A completed journal carries its completion time instead of a pending step.
    #[serde(flatten)]
    progress: Progress,
    // First deletion attempt, for operator diagnostics.
    started_at: f64,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Progress {
    Pruning {
        // Next idempotent action to reconcile.
        step: Step,
    },
    Pruned {
        // Published only after all effects have completed.
        finished_at: f64,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Step {
    Profiles,
    Boot,
    Roots,
    Host,
}

impl Pruning {
    pub(super) fn start(preview: PrunePreview) -> Self {
        Self {
            preview,
            progress: Progress::Pruning {
                step: Step::Profiles,
            },
            started_at: state::now(),
        }
    }

    pub(super) fn complete(&self) -> bool {
        self.next().is_none()
    }

    pub(super) fn next(&self) -> Option<Step> {
        match self.progress {
            Progress::Pruning { step } => Some(step),
            Progress::Pruned { .. } => None,
        }
    }

    /// Publish the successor only after the current effect has been checked.
    pub(super) fn advance(&mut self, path: &Path, completed: Step) -> Result<()> {
        ensure!(self.next() == Some(completed), "pruning step out of order");
        self.progress = match completed {
            Step::Profiles => Progress::Pruning { step: Step::Boot },
            Step::Boot => Progress::Pruning { step: Step::Roots },
            Step::Roots => Progress::Pruning { step: Step::Host },
            Step::Host => Progress::Pruned {
                finished_at: state::now(),
            },
        };
        state::save(path, self)
    }
}

impl Coordinator {
    pub(in crate::coordinator) fn prune_path(&self, path: &str) -> Result<PathBuf> {
        absolute(path)?;
        Ok(crate::retention::prune_journal(
            &self.state,
            Path::new(path),
        ))
    }

    pub(super) fn pruning_record(&self, path: &Path) -> Result<Pruning> {
        let r: Pruning = state::read(path)?;
        let preview = &r.preview;
        ensure!(
            preview.schema == "airlock.machine-release-prune.v1"
                && self.prune_path(preview.release.as_str())? == path
                && preview.host == preview.manifest.host
                && preview.profile_generations.iter().all(|n| *n > 0)
                && preview
                    .profile_generations
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len()
                    == preview.profile_generations.len()
                && preview.blockers.is_empty()
                && r.started_at.is_finite()
                && r.started_at > 0.0,
            "invalid release pruning journal"
        );
        for (name, target) in &preview.roots {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    && name != "."
                    && name != "..",
                "invalid retention root name"
            );
            absolute(target)?;
        }
        if let Progress::Pruned { finished_at } = r.progress {
            ensure!(
                finished_at.is_finite() && finished_at > 0.0,
                "invalid pruning completion time"
            );
        }
        Ok(r)
    }
}
