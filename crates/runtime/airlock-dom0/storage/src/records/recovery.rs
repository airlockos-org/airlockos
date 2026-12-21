//! Classify a generation without mutating the pool. Both transfer cancellation
//! and pool recovery use the same authenticated manifest and journal evidence.

use super::*;
use transaction::PoolTransaction;

/// Evidence retained under pool exclusion until repairs have been authorized.
pub(crate) struct GenerationRecovery {
    // Canonical path derived from the journal coordinates.
    path: PathBuf,
    // Observed manifest state before repairs.
    document: Document,
    // Only interrupted committed publications need to retain a manifest.
    prepared: Option<Box<GenerationManifest>>,
    // Verified next effect.
    step: Step,
}

impl GenerationRecovery {
    /// Authenticate identity, location and any independent retirement evidence.
    pub(crate) fn inspect(root: &Path, tx: &PoolTransaction, protected: bool) -> Result<Self> {
        let domain = tx.domain.as_deref().context("missing namespace")?;
        let number = tx.generation.context("missing generation")?.get();
        let path = manifest_path(root, domain, number)?;
        pool_path(root, &path)?;
        if tx.status == transaction::Status::Committed {
            ensure!(
                tx.manifest()? == path,
                "journal names another generation path"
            );
        }

        let manifest: Option<GenerationManifest> =
            path.try_exists()?.then(|| read(&path)).transpose()?;
        let document = if let Some(value) = &manifest {
            tx.check_generation(&value.transaction, &value.domain, value.generation.get())?;
            if tx.status == transaction::Status::Committed {
                check_location(root, &path, tx, value)?;
            }
            value.status.into()
        } else {
            Document::Missing
        };
        let retired = document != Document::Committed
            && retirement(root, domain, number)?.1.is_some_and(|prior| {
                matches!(
                    prior.status,
                    RetirementStatus::Retired | RetirementStatus::Discarded
                )
            });
        let step = generation::decide(
            tx.status.into(),
            document,
            Mode::Recover,
            protected,
            retired,
        )
        .with_context(|| format!("inconsistent generation evidence for {domain}/{number}"))?;
        let prepared = if step == Step::Finalize {
            let value = manifest.context("missing prepared manifest")?;
            if let Some(expected) = &value.details.registration_sha256 {
                let registration = path.with_file_name("registration");
                pool_path(root, &registration)?;
                ensure!(
                    hash(&registration)? == expected.as_str(),
                    "generation registration mismatch"
                );
            }
            views::verified_attachment(root, &value.store.binding)?;
            verified_root_image(root, value.details.root.as_ref())?;
            Some(Box::new(value))
        } else {
            None
        };
        Ok(Self {
            path,
            document,
            prepared,
            step,
        })
    }

    /// Directory whose ownership was checked against this transaction.
    pub(crate) fn directory(&self) -> Result<&Path> {
        self.path.parent().context("missing generation directory")
    }

    /// Authorized effect under the existing lock.
    pub(crate) fn step(&self) -> Step {
        self.step
    }

    /// Persist cancellation before releasing an incomplete generation.
    pub(crate) fn cancel(&mut self, journal: &Path, tx: &mut PoolTransaction) -> Result<()> {
        ensure!(self.step == Step::Abort, "generation cannot be aborted");
        tx.abort()?;
        write(journal, tx, 0o644)?;
        failpoint("generation-after-abort")?;
        self.step =
            generation::decide(tx.status.into(), self.document, Mode::Recover, false, false)
                .context("aborted admission cannot be discarded")?;
        ensure!(self.step == Step::Discard, "invalid cancellation");
        Ok(())
    }

    /// Complete a committed publication and settle any open selection request
    /// from the observed link. Recovery has no authority to replace the link.
    pub(crate) fn finish(
        mut self,
        root: &Path,
        journal: &Path,
        tx: &mut PoolTransaction,
    ) -> Result<Option<PathBuf>> {
        let mut finalized = None;
        if let Some(mut value) = self.prepared.take() {
            value.status = Status::Committed;
            value.recovered_at = Some(now());
            write(&self.path, &value, 0o644)?;
            failpoint("generation-after-recovery-finalize")?;
            self.document = value.status.into();
            finalized = Some(self.path);
        }
        ensure!(
            generation::decide(tx.status.into(), self.document, Mode::Recover, false, false)
                == Some(Step::Published),
            "generation is not published"
        );
        if tx.activation_pending() {
            let domain = tx.domain.as_deref().context("missing namespace")?;
            // An interrupted rename can be visible before its parent sync.
            sync_dir(&root.join("domains").join(domain))?;
            tx.record_activation(current(root, domain)?)?;
            write(journal, tx, 0o644)?;
        }
        Ok(finalized)
    }
}
