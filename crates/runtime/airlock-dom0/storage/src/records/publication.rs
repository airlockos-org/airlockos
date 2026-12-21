//! Publish generation records in the order authorized by the lifecycle.

use super::*;
use generation::Plan;

impl From<transaction::Status> for Journal {
    fn from(value: transaction::Status) -> Self {
        match value {
            transaction::Status::Preparing => Self::Preparing,
            transaction::Status::Committed => Self::Committed,
            transaction::Status::Aborted => Self::Aborted,
        }
    }
}

impl From<Status> for Document {
    fn from(value: Status) -> Self {
        match value {
            Status::Prepared => Self::Prepared,
            Status::Committed => Self::Committed,
        }
    }
}

/// One generation reserved under the pool lock. Both admission paths use the
/// same publication order so recovery can interpret every interrupted write.
pub(crate) struct GenerationPublication<'a> {
    // Verified retention and selection intent.
    plan: Plan,
    // Pool whose metadata must be checked again before cleanup.
    root: &'a Path,
    // Intent bound to the exact domain, generation and transaction.
    journal: transaction::PoolTransaction,
    // Durable commit decision consulted by recovery and error cleanup.
    journal_path: PathBuf,
    // Canonical location reserved before writing any generation artifacts.
    manifest_path: PathBuf,
}

impl<'a> GenerationPublication<'a> {
    /// Reserve a new directory and publish intent before admitting objects.
    pub(crate) fn begin(
        root: &'a Path,
        domain: &str,
        plan: Plan,
        id: &str,
        transferred: bool,
    ) -> Result<Self> {
        let id = component(id)?;
        let generation = plan.number();
        let publication = Self {
            root,
            journal: transaction::PoolTransaction::generation_intent(
                id,
                domain,
                generation,
                transferred,
                plan.requested(),
            )?,
            plan,
            journal_path: root.join("transactions").join(format!("{id}.json")),
            manifest_path: manifest_path(root, domain, generation)?,
        };
        let directory = publication.directory()?;
        pool_path(root, &publication.journal_path)?;
        pool_path(root, directory)?;
        ensure!(
            !publication.journal_path.try_exists()? && !directory.try_exists()?,
            "generation already reserved"
        );
        mkdir_all(
            directory
                .parent()
                .context("missing generations directory")?,
        )?;
        write(&publication.journal_path, &publication.journal, 0o644)?;
        failpoint("generation-after-reservation")?;
        mkdir(directory)?;
        Ok(publication)
    }

    /// Immutable generation identity and retention policy for the manifest.
    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Directory for this generation's view links and optional registration.
    pub(crate) fn directory(&self) -> Result<&Path> {
        self.manifest_path
            .parent()
            .context("missing generation directory")
    }

    fn require(&self, document: Document, expected: Step) -> Result<()> {
        ensure!(
            generation::decide(
                self.journal.status.into(),
                document,
                Mode::Publish,
                false,
                false
            ) == Some(expected),
            "invalid publication step {expected:?}"
        );
        Ok(())
    }

    /// Acknowledge each write before advancing to its successor.
    pub(crate) fn commit(
        &mut self,
        mut manifest: GenerationManifest,
    ) -> Result<(PathBuf, GenerationManifest)> {
        self.journal.check_generation(
            &manifest.transaction,
            &manifest.domain,
            manifest.generation.get(),
        )?;
        ensure!(
            manifest.status == Status::Prepared
                && manifest
                    .retention
                    .as_ref()
                    .is_some_and(|pin| pin.retain == self.plan.retained()),
            "manifest differs from publication plan"
        );
        self.require(Document::Missing, Step::Prepare)?;
        failpoint("generation-before-manifest")?;
        write(&self.manifest_path, &manifest, 0o644)?;
        failpoint("generation-after-manifest")?;

        self.require(manifest.status.into(), Step::Commit)?;
        self.journal.commit_generation(&self.manifest_path)?;
        write(&self.journal_path, &self.journal, 0o644)?;
        failpoint("generation-after-tx-commit")?;

        self.require(manifest.status.into(), Step::Finalize)?;
        manifest.status = Status::Committed;
        write(&self.manifest_path, &manifest, 0o644)?;
        failpoint("generation-after-manifest-commit")?;
        self.require(manifest.status.into(), Step::Published)?;
        Ok((self.manifest_path.clone(), manifest))
    }

    /// Only the original writer can request a switch. Read back the actual
    /// selection before acknowledging activation, including inactive admission.
    pub(crate) fn confirm_selection(
        &mut self,
        manifest: &GenerationManifest,
    ) -> Result<(Option<u64>, bool)> {
        let observed = match self
            .plan
            .selection(self.journal.status.into(), manifest.status.into())
        {
            Some(number) => select(self.root, &manifest.domain, number)?,
            None => current(self.root, &manifest.domain)?,
        };
        let activated = self
            .plan
            .confirm(observed)
            .context("unexpected selection after publication")?;
        if activated {
            failpoint("generation-before-activation-confirmation")?;
            self.journal.record_activation(observed)?;
            write(&self.journal_path, &self.journal, 0o644)?;
        }
        Ok((observed, activated))
    }

    /// A write error can follow a visible rename. Only the journal on disk can
    /// establish whether an interrupted transfer may discard its directory.
    pub(crate) fn abort_if_pending(self) -> Result<()> {
        let mut saved = transaction::PoolTransaction::read(self.root, &self.journal_path)?;
        saved.check_generation(
            &self.journal.id,
            self.journal
                .domain
                .as_deref()
                .context("missing generation namespace")?,
            self.journal
                .generation
                .context("missing reserved generation")?
                .get(),
        )?;
        if saved.status == transaction::Status::Committed {
            return Ok(());
        }
        let domain = saved.domain.clone().context("missing namespace")?;
        let number = self.plan.number();
        let protected = current(self.root, &domain)? == Some(number)
            || running_refs(self.root)?
                .iter()
                .any(|(_, record)| record.domain == domain && record.generation.get() == number);
        let mut recovery = GenerationRecovery::inspect(self.root, &saved, protected)?;
        if recovery.step() == Step::Abort {
            recovery.cancel(&self.journal_path, &mut saved)?;
        }
        ensure!(
            recovery.step() == Step::Discard,
            "transfer cannot be discarded"
        );
        forget(self.root, &domain, number, "interrupted-transfer")?;
        Ok(())
    }
}
