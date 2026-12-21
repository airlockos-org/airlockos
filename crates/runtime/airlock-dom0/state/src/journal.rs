//! The protected journal tracks unfinished deployment intent across boot fallback.
//! Early boot can change the selected projection while a different attempt needs recovery.

use crate::{optional, read, save, trusted_entries};
use airlock_machine_core::model::{Phase, Record, Selection, TransactionId};
use anyhow::{Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Access the deployment records of one machine without caching mutable state.
/// Writers must hold the machine lock or exclusive early-boot access to its sysroot.
pub struct Journal<'a> {
    // Machine state root, including any early-boot sysroot prefix.
    machine: &'a Path,
}

/// Fresh journal pair under the machine lock. A fallback may leave a different intent pending.
struct DeploymentJournals {
    // Attempt retained across a boot selection change.
    intent: Option<Record>,
    // Latest boot projection, absent when returning to the image baseline.
    boot: Option<Record>,
}

impl DeploymentJournals {
    fn after_fallback(&self, attempt: &TransactionId, selected: Option<&str>) -> bool {
        self.intent.as_ref().is_some_and(|pending| {
            &pending.intent.id == attempt && pending.progress.phase != Phase::Complete
        }) && self.boot.as_ref().map(|b| b.intent.id.as_str()) == selected
            && self
                .boot
                .as_ref()
                .is_none_or(|b| &b.intent.id != attempt && b.progress.phase.verified())
    }
}

/// Progress may lag in the history copy; immutable intent must never disagree.
pub fn same_intent(current: &Record, copy: &Record) -> Result<()> {
    ensure!(
        serde_json::to_value(&current.intent)? == serde_json::to_value(&copy.intent)?,
        "deployment journal identities disagree"
    );
    Ok(())
}

impl<'a> Journal<'a> {
    /// Address the machine directory without opening or creating any files.
    pub fn new(machine: &'a Path) -> Self {
        Self { machine }
    }

    /// Protected update intent, retained across changes to the boot projection.
    pub fn intent_path(&self) -> PathBuf {
        self.machine.join("deployment-intent.json")
    }

    /// Boot projection used for stage-one restoration and raw candidate fingerprints.
    pub fn latest_path(&self) -> PathBuf {
        self.machine.join("latest.json")
    }

    /// Selected release document restored by early boot.
    pub fn selection_path(&self) -> PathBuf {
        self.machine.join("selection.json")
    }

    /// Historical projection for one attempt. Use [Self::record] for current progress.
    pub fn history_path(&self, id: &TransactionId) -> PathBuf {
        self.machine
            .join("transactions")
            .join(id.as_str())
            .join("status.json")
    }

    /// Detect a restored boot selection while retaining a different interrupted attempt.
    pub fn after_fallback(&self, attempt: &TransactionId, selected: Option<&str>) -> Result<bool> {
        Ok(self
            .deployment_journals()?
            .after_fallback(attempt, selected))
    }

    /// Read the current selection, rejecting invalid absolute release paths.
    pub fn selection(&self) -> Result<Option<Selection>> {
        optional(&self.selection_path())
    }

    fn deployment_journals(&self) -> Result<DeploymentJournals> {
        let boot: Option<Record> = optional(&self.latest_path())?;
        let mut intent: Option<Record> = optional(&self.intent_path())?;
        if let (Some(pending), Some(selected)) = (&mut intent, &boot)
            && pending.intent.id == selected.intent.id
        {
            same_intent(pending, selected)?;
            // Stage one can finish an armed host selection after a lost loader reply.
            // Only that transition projects progress back onto the retained attempt.
            if pending.progress.phase == Phase::HostBootSelection
                && selected.progress.phase == Phase::RebootRequired
                && pending.progress.details.boot_binding.is_some()
                && pending.progress.details.boot_binding == selected.progress.details.boot_binding
                && pending.progress.verified_at.is_some()
                && pending.progress.verified_at == selected.progress.verified_at
            {
                pending.progress.phase = Phase::RebootRequired;
                pending
                    .progress
                    .host_selected
                    .clone_from(&selected.progress.host_selected);
            }
        }
        Ok(DeploymentJournals { intent, boot })
    }

    /// Read authoritative current intent, rejecting damage and conflicting identities.
    pub fn current(&self) -> Result<Option<Record>> {
        let DeploymentJournals { intent, boot } = self.deployment_journals()?;
        let saved = intent.is_some();
        let current = airlock_deployment_core::recovery::current_attempt(
            intent.map(|r| (r.progress.phase == Phase::Complete, r)),
            boot,
        );
        let Some(record) = &current else {
            let transactions = self.machine.join("transactions");
            ensure!(
                self.selection()?.is_none()
                    && (saved
                        || !transactions.try_exists()?
                        || fs::read_dir(transactions)?.next().is_none()),
                "missing authoritative deployment journal; inspect retained history"
            );
            return Ok(None);
        };
        let history = self.history_path(&record.intent.id);
        if let Some(copy) = optional::<Record>(&history)? {
            same_intent(record, &copy)?;
        }
        Ok(current)
    }

    /// Look up an attempt, preferring its authoritative progress over lagging history.
    pub fn record(&self, id: &TransactionId) -> Result<Record> {
        // Current progress is authoritative in the deployment journal. Its history copy may
        // lag if publication was interrupted; never recover from that stale copy.
        if let Some(current) = self.current()?
            && &current.intent.id == id
        {
            return Ok(current);
        }
        let r: Record = read(&self.history_path(id))?;
        ensure!(
            &r.intent.id == id,
            "transaction identity differs from filename"
        );
        Ok(r)
    }

    /// Include current intent even when its historical projection was not published.
    pub fn records(&self) -> Result<Vec<Record>> {
        let current = self.current()?;
        let mut records = Vec::new();
        for path in trusted_entries(&self.machine.join("transactions"))? {
            if current.as_ref().is_some_and(|r| {
                path.file_name().and_then(|n| n.to_str()) == Some(r.intent.id.as_str())
            }) {
                continue;
            }
            let record: Record = read(&path.join("status.json"))?;
            ensure!(
                path.file_name().and_then(|n| n.to_str()) == Some(record.intent.id.as_str()),
                "transaction identity differs from history filename"
            );
            records.push(record);
        }
        records.extend(current);
        Ok(records)
    }

    /// Publish an attempt under the caller's machine lock using trusted, durable writes.
    pub fn persist(&self, record: &Record) -> Result<()> {
        self.write_projections(record, save)
    }

    /// Write the journal copies in recovery order using the approval adapter's writer.
    ///
    /// The caller must hold the machine lock and acknowledge only durable writes.
    /// Archive a prior attempt before replacing it. Publish unfinished intent first
    /// and completed intent last so a partial commit always remains recoverable.
    pub fn write_projections(
        &self,
        record: &Record,
        mut write: impl FnMut(&Path, &Record) -> Result<()>,
    ) -> Result<()> {
        let latest = self.latest_path();
        let previous = self.current()?;
        if previous
            .as_ref()
            .is_none_or(|saved| saved.intent.id != record.intent.id)
        {
            ensure!(
                !self.history_path(&record.intent.id).try_exists()?,
                "transaction identity was already used"
            );
        }
        if let Some(previous) = previous {
            if previous.intent.id != record.intent.id {
                write(&self.history_path(&previous.intent.id), &previous)?;
            } else {
                same_intent(&previous, record)?;
            }
        }
        let intent = self.intent_path();
        if record.progress.phase != Phase::Complete {
            write(&intent, record)?;
        }
        write(&latest, record)?;
        write(&self.history_path(&record.intent.id), record)?;
        if record.progress.phase == Phase::Complete {
            write(&intent, record)?;
        }
        Ok(())
    }

    /// Adopt the existing journal before a boot can replace its projection. Keep the
    /// complete wire document so older installations retain extension fields too.
    /// The boot adapter supplies its sysroot-aware durable writer.
    pub fn preserve_for_boot(
        &self,
        write: impl FnOnce(&Path, &serde_json::Value) -> Result<()>,
    ) -> Result<Option<Record>> {
        let intent = self.intent_path();
        let saved: Option<Record> = optional(&intent)?;
        let Some(document) = optional::<serde_json::Value>(&self.latest_path())? else {
            return Ok(saved);
        };
        let record: Record = serde_json::from_value(document.clone())?;
        if let Some(previous) = &saved {
            if previous.intent.id == record.intent.id {
                same_intent(previous, &record)?;
            }
            if previous.progress.phase != Phase::Complete
                || record.progress.phase == Phase::Complete
            {
                return Ok(saved);
            }
        }
        let history = self.history_path(&record.intent.id);
        if let Some(copy) = optional(&history)? {
            same_intent(&record, &copy)?;
        }
        write(&intent, &document)?;
        Ok(Some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use airlock_machine_core::model::Plan;
    use serde_json::json;

    /// Reopen from disk after each projection. A crash must never mask unfinished work.
    #[test]
    fn completion_is_visible_only_after_both_projections() -> Result<()> {
        let root = tempfile::tempdir()?;
        let journal = Journal::new(root.path());
        let operation = json!({"id":"100", "authority":{"kind":"review_not_required"}});
        let mut record: Record = serde_json::from_value(json!({
            "id":"100", "boot_id":"00000000-0000-0000-0000-000000000001",
            "release":"/candidate", "previous":"/baseline", "revision":"a".repeat(40),
            "phase":"preflight", "plan":Plan::default(),
            "native_coordinator":"airlock-dom0-service-v3", "operation":operation,
            "release_fingerprint":"a".repeat(64), "previous_fingerprint":"b".repeat(64),
            "guest_generations":[
                {"operation":operation,"release":"/candidate","fingerprint":"a".repeat(64),"entries":[]}
            ],
        }))?;
        let history = journal.history_path(&record.intent.id);
        let project = |path: &Path, copy: &Record| -> Result<()> {
            fs::create_dir_all(path.parent().unwrap())?;
            fs::write(path, serde_json::to_vec(copy)?)?;
            Ok(())
        };

        journal.write_projections(&record, |path, copy| {
            project(path, copy)?;
            assert!(journal.intent_path().is_file());
            assert_eq!(journal.current()?.unwrap().progress.phase, Phase::Preflight);
            Ok(())
        })?;
        record.progress.phase = Phase::Complete;
        let mut observed = Vec::new();
        journal.write_projections(&record, |path, copy| {
            project(path, copy)?;
            observed.push(journal.current()?.unwrap().progress.phase);
            Ok(())
        })?;
        assert_eq!(
            observed,
            [Phase::Preflight, Phase::Preflight, Phase::Complete]
        );
        assert_eq!(read::<Record>(&history)?.progress.phase, Phase::Complete);
        Ok(())
    }
}
