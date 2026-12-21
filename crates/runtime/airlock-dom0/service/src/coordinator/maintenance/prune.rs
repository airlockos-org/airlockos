//! Only a plan validated against live references may execute or resume pruning.

use super::*;

use journal::Step;

/// Only the active pruning operation can construct a profile deletion request.
pub(crate) struct Profiles<'a>(
    // Generation links checked against the recorded host.
    &'a [u64],
);

impl Profiles<'_> {
    pub(crate) fn numbers(&self) -> &[u64] {
        self.0
    }
}

/// A host without a remaining release owner.
pub(crate) struct UnsharedHost<'a>(
    // Host from the journal, rechecked after removing its release roots.
    &'a StorePath,
);

impl UnsharedHost<'_> {
    pub(crate) fn system(&self) -> &StorePath {
        self.0
    }
}

struct ValidatedPrune<'a> {
    // Machine services used throughout this locked operation.
    coordinator: &'a Coordinator,
    // Keep the caller's machine lock alive through durable completion.
    _guard: &'a MachineLock,
    // Only the original targets can be removed on a retry.
    record: Pruning,
    // Durable checkpoint destination bound to the release.
    path: PathBuf,
}

impl<'a> ValidatedPrune<'a> {
    fn prepare(
        coordinator: &'a Coordinator,
        guard: &'a MachineLock,
        path: PathBuf,
        saved: Option<Pruning>,
        current: PrunePreview,
    ) -> Result<Self> {
        ensure!(
            current.blockers.is_empty(),
            "cannot prune release: {blockers}",
            blockers = serde_json::to_string(&current.blockers)?
        );
        let profiles = current.profile_generations.clone();
        let record = if let Some(saved) = saved {
            // Revalidation may shrink a partially executed plan, never enlarge it.
            ensure!(
                current
                    .roots
                    .iter()
                    .all(|(name, target)| saved.preview.roots.get(name) == Some(target)),
                "release retention root changed during pruning"
            );
            ensure!(
                current
                    .profile_generations
                    .iter()
                    .all(|n| saved.preview.profile_generations.contains(n)),
                "Nix profile set changed during pruning"
            );
            saved
        } else {
            coordinator.ensure_no_pruning()?;
            Pruning::start(current)
        };
        let plan = Self {
            coordinator,
            _guard: guard,
            record,
            path,
        };
        plan.check_roots()?;
        ensure!(
            plan.remaining_profiles()? == profiles,
            "Nix profile ownership changed during pruning"
        );
        Ok(plan)
    }

    fn check_roots(&self) -> Result<()> {
        let preview = &self.record.preview;
        if preview.roots.is_empty() {
            return Ok(());
        }
        let owners = self.coordinator.release_inventory()?;
        for (name, target) in &preview.roots {
            let root = self.coordinator.state.join("roots").join(name);
            if link_present(
                &root,
                target,
                "release retention root changed during pruning",
            )? {
                ensure!(
                    self.record.next() != Some(Step::Host),
                    "retention root reappeared after removal"
                );
                // A changed owner may point at the same immutable store target.
                let baseline = name == "baseline-host"
                    && preview.release.as_path() == self.coordinator.state.join("baseline");
                ensure!(
                    baseline
                        || owners
                            .get(preview.release.as_str())
                            .is_some_and(|names| names.contains(name)),
                    "release retention root owner changed during pruning"
                );
            }
        }
        Ok(())
    }

    fn remaining_profiles(&self) -> Result<Vec<u64>> {
        let preview = &self.record.preview;
        let mut remaining = Vec::new();
        for number in &preview.profile_generations {
            let link = Path::new("/nix/var/nix/profiles").join(format!("system-{number}-link"));
            if link_present(
                &link,
                preview.host.as_str(),
                "Nix profile generation changed during pruning",
            )? {
                ensure!(
                    self.record.next() == Some(Step::Profiles),
                    "Nix profile reappeared after removal"
                );
                remaining.push(*number);
            }
        }
        Ok(remaining)
    }

    fn profiles(&self) -> Result<()> {
        let numbers = self.remaining_profiles()?;
        if !numbers.is_empty() {
            self.coordinator
                .runner
                .prune_generations(Profiles(&numbers))?;
            ensure!(
                self.remaining_profiles()?.is_empty(),
                "Nix profile deletion did not remove all generations"
            );
        }
        Ok(())
    }

    fn boot(&self) -> Result<()> {
        if !self.record.preview.profile_generations.is_empty()
            && let Some(selected) = self.coordinator.journal().selection()?
        {
            let host = Release::load(selected.release.as_path())?.manifest.host;
            self.coordinator.store().install_host_boot(&host)?;
            self.coordinator.store().seal_host_boot(false)?;
        }
        Ok(())
    }

    fn roots(&self) -> Result<()> {
        self.check_roots()?;
        for name in self.record.preview.roots.keys() {
            state::unlink(&self.coordinator.state.join("roots").join(name))?;
        }
        Ok(())
    }

    fn host(&self) -> Result<()> {
        let host = &self.record.preview.host;
        if !self
            .coordinator
            .preview_inventory()?
            .owners
            .contains_key(host)
        {
            self.coordinator.store().retire_host(UnsharedHost(host))?;
        }
        Ok(())
    }

    fn execute(mut self) -> Result<Pruning> {
        state::save(&self.path, &self.record)?;
        while let Some(step) = self.record.next() {
            match step {
                Step::Profiles => self.profiles()?,
                Step::Boot => self.boot()?,
                Step::Roots => self.roots()?,
                Step::Host => self.host()?,
            }
            self.record.advance(&self.path, step)?;
        }
        Ok(self.record)
    }
}

/// Only a missing link counts as an already completed deletion.
fn link_present(link: &Path, target: &str, changed: &str) -> Result<bool> {
    match fs::symlink_metadata(link) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_symlink() && resolved(link)? == target,
                "{changed}"
            );
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

impl Coordinator {
    pub(super) fn prune_locked(
        &self,
        guard: &MachineLock,
        release: &str,
        overrides: &[String],
    ) -> Result<Pruning> {
        let path = self.prune_path(release)?;
        let saved = match self.saved_pruning(&path)? {
            Some(record) if record.complete() => return Ok(record),
            pending => pending,
        };
        let current = self.prune_preview(release, saved.as_ref(), overrides)?;
        ValidatedPrune::prepare(self, guard, path, saved, current)?.execute()
    }

    fn saved_pruning(&self, path: &Path) -> Result<Option<Pruning>> {
        if path.try_exists()? {
            Ok(Some(self.pruning_record(path)?))
        } else {
            Ok(None)
        }
    }

    /// Report or resume deletion of a confirmed release after rechecking every blocker.
    pub fn release_prune(
        &self,
        path: &Path,
        confirmation: Option<&str>,
        overrides: &[String],
    ) -> Result<impl Serialize> {
        let guard = MachineLock::acquire(
            &self.state,
            "Release pruning",
            "Inspect or remove an explicitly confirmed obsolete release",
            MachineOperation::Prune,
        )?;

        let release = path_text(path)?;
        if let Some(confirmation) = confirmation {
            ensure!(
                confirmation == release,
                "release pruning confirmation must match full path"
            );
            return Ok(ReleaseInventoryEntry::Recorded(Box::new(
                self.prune_locked(&guard, &release, overrides)?,
            )));
        }
        let saved = self.saved_pruning(&self.prune_path(&release)?)?;
        match saved {
            Some(record) if record.complete() => {
                Ok(ReleaseInventoryEntry::Recorded(Box::new(record)))
            }
            pending => Ok(ReleaseInventoryEntry::Preview(Box::new(
                self.prune_preview(&release, pending.as_ref(), overrides)?,
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Permission or path errors cannot confirm that a deletion succeeded.
    #[test]
    fn only_absence_completes_a_link_removal() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let file = directory.path().join("regular");
        fs::write(&file, "")?;
        assert!(!link_present(
            &directory.path().join("missing"),
            "",
            "changed"
        )?);
        assert!(link_present(&file.join("child"), "", "changed").is_err());
        assert!(link_present(&file, "", "changed").is_err());
        Ok(())
    }
}
