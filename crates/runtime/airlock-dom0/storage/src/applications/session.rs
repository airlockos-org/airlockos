//! Durable ownership of one personal VM's boot pair and additional disks.
//! Keep the on-disk flags private. Switching and stopping cannot overlap.
//! Only the current generation pointer decides which side of a switch won.

use super::{LAYER, Slots, host_boot, personal};
use crate::{fs, generations, records, storage_plugin::Action, views};
use airlock_deployment_core::storage::staging::applications::lifecycle::{self, Boot, Committed};
use airlock_machine_core::model::APPLICATION_DISKS;
use airlock_nix_core::identity::{BootId, GenerationId};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// A logical generation and the attached pair that covers its authenticated objects.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    // Logical software selection for the next boot.
    pub(super) selected: GenerationId,
    // Physical generation serving the same inventory this boot.
    pub(super) covering: GenerationId,
}

/// One guest's durable disk ownership. The two Qubes callbacks can arrive in either order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Session {
    // A host restart destroys all guest instances, even without Stop callbacks.
    host: BootId,
    // Runtime namespace, also bound to the record's physical location.
    pub(super) domain: String,
    // Pair named in the immutable Qubes volume declarations.
    pub(super) configured: GenerationId,
    // Actual pair used by start, verify and stop during this VM boot.
    pub(super) boot: GenerationId,
    // The pointer selects one whole binding, never a mixture of the two.
    pub(super) active: Binding,
    // Persisted before switching current and cleared after publication.
    pending: Option<Binding>,
    // A stop callback began. No new boot may reuse a partially retired pair.
    stopping: bool,
    // Assignment order is the Xen slot order, including interrupted attachments.
    pub(super) layers: Vec<GenerationId>,
}

/// Valid interpretations of the existing session file before recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Active,
    Switching(Binding),
    Stopping,
}

impl Session {
    /// A first update and an untouched rollback both start from the observed pair.
    fn initial(domain: String, generation: GenerationId) -> Result<Self> {
        Ok(Self {
            host: host_boot()?,
            domain,
            configured: generation,
            boot: generation,
            active: Binding {
                selected: generation,
                covering: generation,
            },
            pending: None,
            stopping: false,
            layers: vec![],
        })
    }

    /// Resolve the record only in the protected pool namespace.
    pub(super) fn path(root: &Path, domain: &str) -> Result<PathBuf> {
        let path = root
            .join("domains")
            .join(fs::component(domain)?)
            .join("applications.json");
        fs::pool_path(root, &path)?;
        Ok(path)
    }

    /// Never reinterpret a corrupt or cross-guest record as the absence of an override.
    pub(super) fn read(root: &Path, domain: &str) -> Result<Option<Self>> {
        if !personal(domain) {
            return Ok(None);
        }
        let path = Self::path(root, domain)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let mut record: Self = fs::read(&path)?;
        if let Phase::Switching(pending) = record.validate(domain)? {
            record.pending = None;
            match lifecycle::committed(
                record.active.selected.get(),
                Some(pending.selected.get()),
                records::current(root, domain)?,
            )
            .context("application publication has an unrelated current pointer")?
            {
                Committed::Original => {}
                Committed::Pending => record.active = pending,
            }
        }
        Ok(Some(record))
    }

    pub(super) fn attached(&self, id: GenerationId) -> bool {
        self.boot == id || self.layers.contains(&id)
    }

    /// A logical alias may reuse a physical disk, but cannot shadow another
    /// disk already attached under its own generation number.
    fn covered(&self, binding: Binding) -> bool {
        self.attached(binding.covering)
            && (binding.selected == binding.covering || !self.attached(binding.selected))
    }

    fn validate(&self, domain: &str) -> Result<Phase> {
        ensure!(
            personal(domain) && self.domain == domain,
            "wrong application session owner"
        );
        ensure!(
            self.layers.len() <= APPLICATION_DISKS.len()
                && !self.layers.contains(&self.boot)
                && self.layers.iter().collect::<BTreeSet<_>>().len() == self.layers.len(),
            "invalid application disk ownership for {domain}"
        );
        ensure!(self.covered(self.active), "uncovered application selection");
        match (self.stopping, self.pending) {
            (false, None) => Ok(Phase::Active),
            (true, None) => Ok(Phase::Stopping),
            (false, Some(next)) if next.selected != self.active.selected && self.covered(next) => {
                Ok(Phase::Switching(next))
            }
            _ => anyhow::bail!("invalid application transition for {domain}"),
        }
    }

    /// Persist ownership before allowing hot attachment and before acknowledging selection.
    pub(super) fn save(&self, root: &Path) -> Result<()> {
        self.validate(&self.domain)?;
        fs::write(&Self::path(root, &self.domain)?, self, 0o600)
    }

    /// Journal both sides before moving the commit pointer. A crash after
    /// either durable write is resolved by the same reader on the next call.
    pub(super) fn publish(mut self, root: &Path, binding: Binding) -> Result<()> {
        if self.active == binding {
            return Ok(());
        }
        self.pending = Some(binding);
        self.save(root)?;
        generations::switch(root, &self.domain, binding.selected.get(), false)?;
        self.active = binding;
        self.pending = None;
        self.save(root)
    }

    pub(super) fn begin_stop(&mut self, root: &Path) -> Result<()> {
        if !self.stopping {
            self.stopping = true;
            self.save(root)?;
        }
        Ok(())
    }

    /// Missing or unreadable pins are never evidence of a running pair.
    pub(super) fn pinned(&self, root: &Path, id: GenerationId, volume: &str) -> Result<bool> {
        let path = records::running_path(root, &self.domain, id.get(), volume)?;
        fs::pool_path(root, &path)?;
        if !path.try_exists()? {
            return Ok(false);
        }
        records::running::RunningRef::read(root, &path)?;
        Ok(true)
    }

    /// A running guest must still own both physical boot volumes.
    pub(super) fn running(&self, root: &Path) -> Result<()> {
        ensure!(
            !self.stopping
                && self.host == host_boot()?
                && self.pinned(root, self.boot, "store")?
                && self.pinned(root, self.boot, "store-data")?,
            "missing boot volume pins for {}",
            self.domain
        );
        Ok(())
    }

    /// Choose from the two reviewed endpoints and authenticate the actual boot
    /// pins even if this VM was never visited in an interrupted rollout.
    pub(super) fn for_update(
        root: &Path,
        domain: String,
        from: u64,
        to: u64,
    ) -> Result<Option<Self>> {
        let saved = Self::read(root, &domain)?;
        let Some(current) = lifecycle::endpoint(
            from,
            to,
            records::current(root, &domain)?,
            saved.as_ref().map(|s| s.active.selected.get()),
        ) else {
            return Ok(None);
        };
        let session = match saved {
            Some(session) => session,
            None => Self::initial(domain, current.try_into()?)?,
        };
        session.running(root)?;
        Ok(Some(session))
    }

    /// Reuse an existing slot on rollback or reserve the next pair. Never evict
    /// an earlier generation on the basis of an untrusted guest's process list.
    pub(super) fn reserve(&mut self, id: GenerationId) -> Option<Slots> {
        if self.attached(id) {
            return Some(Slots::Reserved);
        }
        let pair = *APPLICATION_DISKS.get(self.layers.len())?;
        self.layers.push(id);
        Some(Slots::New(pair))
    }

    /// A new dom0 boot or an independently confirmed halt permits replaying
    /// missed Stop callbacks. No guest-supplied identity can trigger retirement.
    pub(super) fn release_boot(&mut self, root: &Path, host: BootId) -> Result<()> {
        self.detach(root, self.boot)?;
        for name in ["store", "store-data"] {
            records::running(root, &self.domain, self.boot.get(), name, false)?;
        }
        self.host = host;
        self.collapse(root)
    }

    /// Mapper removal also checks physical references held beyond the session.
    fn detach(&self, root: &Path, generation: GenerationId) -> Result<()> {
        let manifest = records::load_generation(root, &self.domain, generation.get())?;
        if views::has_receipt(root, &manifest)? {
            views::detach_generation(root, &self.domain, generation.get())?;
        }
        Ok(())
    }

    /// Keep the old application disks and delayed readers pinned until both boot
    /// volumes are gone. Deferred mapper removal retains independent physical pins.
    pub(super) fn collapse(&mut self, root: &Path) -> Result<()> {
        for layer in &self.layers {
            self.detach(root, *layer)?;
            records::running(root, &self.domain, layer.get(), LAYER, false)?;
        }
        self.layers.clear();
        self.boot = self.active.selected;
        self.active.covering = self.boot;
        self.stopping = false;
        self.save(root)
    }

    /// Recheck both pins after a stop. A crash after the last unpin can leave
    /// the old boot number in the session even though both disks are gone.
    pub(super) fn boot_action(&self, root: &Path, host: &BootId) -> Result<Option<Boot>> {
        let pinned = |volume| {
            if self.stopping {
                self.pinned(root, self.boot, volume)
            } else {
                Ok(false)
            }
        };
        Ok(lifecycle::resolve_boot(
            &self.host == host,
            self.stopping,
            pinned("store")?,
            pinned("store-data")?,
        ))
    }

    /// Stop can be retried on the old pair. Other callbacks must see only
    /// the next pair once both boot pins have been removed.
    pub(super) fn reconcile_boot(&mut self, root: &Path, action: Action) -> Result<()> {
        let host = host_boot()?;
        match self.boot_action(root, &host)? {
            Some(Boot::Release) => self.release_boot(root, host)?,
            _ if matches!(action, Action::Stop) => {}
            Some(Boot::Collapse) => self.collapse(root)?,
            Some(Boot::Continue) => {}
            None => anyhow::bail!("application boot pair is stopping"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
