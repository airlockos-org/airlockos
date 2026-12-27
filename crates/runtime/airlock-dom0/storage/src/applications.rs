//! Separate the immutable Qubes volume declarations, this boot's attached
//! pair and the approved selection for the next boot. All operations run under
//! the same admission lock as Qubes volume callbacks and physical retirement.

use crate::{
    fs, generations, records,
    storage_plugin::{Action, LifecycleRequest, ViewKind},
    views,
};
use airlock_deployment_core::storage::staging::applications::lifecycle::{self, Boot, Committed};
use airlock_machine_core::model::APPLICATION_DISKS;
use airlock_nix_core::identity::{BootId, GenerationId};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    path::{Path, PathBuf},
};

const DECLARATION: &str = "applications-configured";
const LAYER: &str = "applications-layer";

mod transition;

pub(crate) use transition::profile;
pub use transition::{Disk, Pending, Slots, available, prepare};

/// A logical generation and the attached pair that covers its authenticated objects.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    // Logical software selection for the next boot.
    selected: GenerationId,
    // Physical generation serving the same inventory this boot.
    covering: GenerationId,
}

/// One guest's durable disk ownership. The two Qubes callbacks can arrive in either order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    // A host restart destroys all guest instances, even without Stop callbacks.
    host: BootId,
    // Runtime namespace, also bound to the record's physical location.
    domain: String,
    // Pair named in the immutable Qubes volume declarations.
    configured: GenerationId,
    // Actual pair used by start, verify and stop during this VM boot.
    boot: GenerationId,
    // The pointer selects one whole binding, never a mixture of the two.
    active: Binding,
    // Persisted before switching current and cleared after publication.
    pending: Option<Binding>,
    // A stop callback began. No new boot may reuse a partially retired pair.
    stopping: bool,
    // Assignment order is the Xen slot order, including interrupted attachments.
    layers: Vec<GenerationId>,
}

/// Dom0's own boot identity is independent of the guest and Qubes volume state.
fn host_boot() -> Result<BootId> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .parse()?)
}

/// Restrict resolution to runtime pairs in personal VMs. Other Qubes pools
/// and builder or scratch volumes cannot redirect through this record.
pub fn personal(domain: &str) -> bool {
    airlock_machine_core::model::APPLICATION_GUESTS
        .iter()
        .any(|guest| crate::runtime_namespace(guest) == domain)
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
    fn path(root: &Path, domain: &str) -> Result<PathBuf> {
        let path = root
            .join("domains")
            .join(fs::component(domain)?)
            .join("applications.json");
        fs::pool_path(root, &path)?;
        Ok(path)
    }

    /// Never reinterpret a corrupt or cross-guest record as the absence of an override.
    fn read(root: &Path, domain: &str) -> Result<Option<Self>> {
        if !personal(domain) {
            return Ok(None);
        }
        let path = Self::path(root, domain)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let mut record: Self = fs::read(&path)?;
        record.validate(domain)?;
        if let Some(pending) = record.pending.take() {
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

    /// Each added generation has one slot and the selection is physically covered.
    fn validate(&self, domain: &str) -> Result<()> {
        let distinct = self.layers.iter().copied().collect::<BTreeSet<_>>();
        ensure!(
            personal(domain)
                && domain == self.domain
                && self.layers.len() <= APPLICATION_DISKS.len()
                && self.layers.len() == distinct.len()
                && !distinct.contains(&self.boot)
                && self
                    .pending
                    .is_none_or(|next| !self.stopping && next.selected != self.active.selected)
                && std::iter::once(self.active)
                    .chain(self.pending)
                    .all(|binding| {
                        (binding.covering == self.boot || distinct.contains(&binding.covering))
                            && (binding.selected == binding.covering
                                || (binding.selected != self.boot
                                    && !distinct.contains(&binding.selected)))
                    }),
            "invalid application disk ownership for {domain}"
        );
        Ok(())
    }

    /// Persist ownership before allowing hot attachment and before acknowledging selection.
    fn save(&self, root: &Path) -> Result<()> {
        self.validate(&self.domain)?;
        fs::write(&Self::path(root, &self.domain)?, self, 0o600)
    }

    /// Missing or unreadable pins are never evidence of a running pair.
    fn pinned(&self, root: &Path, id: GenerationId, volume: &str) -> Result<bool> {
        let path = records::running_path(root, &self.domain, id.get(), volume)?;
        fs::pool_path(root, &path)?;
        if !path.try_exists()? {
            return Ok(false);
        }
        records::running::RunningRef::read(root, &path)?;
        Ok(true)
    }

    /// A running guest must still own both physical boot volumes.
    fn running(&self, root: &Path) -> Result<()> {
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
    fn for_update(root: &Path, domain: String, from: u64, to: u64) -> Result<Option<Self>> {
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
    fn reserve(&mut self, id: GenerationId) -> bool {
        if self.boot == id || self.layers.contains(&id) {
            return true;
        }
        if self.layers.len() == APPLICATION_DISKS.len() {
            return false;
        }
        self.layers.push(id);
        true
    }

    /// A new dom0 boot or an independently confirmed halt permits replaying
    /// missed Stop callbacks. No guest-supplied identity can trigger retirement.
    fn release_boot(&mut self, root: &Path, host: BootId) -> Result<()> {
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
    fn collapse(&mut self, root: &Path) -> Result<()> {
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
    fn boot_action(&self, root: &Path, host: &BootId) -> Result<Option<Boot>> {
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
    fn reconcile_boot(&mut self, root: &Path, action: Action) -> Result<()> {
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

/// An interruption can leave the declaration pin just before creating or
/// just after removing a session. Inspect only this personal VM's namespace.
fn declarations(root: &Path, domain: &str) -> Result<Vec<GenerationId>> {
    if !personal(domain) {
        return Ok(Vec::new());
    }
    let directory = root.join("running").join(domain);
    fs::pool_path(root, &directory)?;
    let mut ids = Vec::new();
    for generation in fs::children(&directory)? {
        let path = generation.join(format!("{DECLARATION}.json"));
        fs::pool_path(root, &path)?;
        if path.try_exists()? {
            ids.push(records::running::RunningRef::read(root, &path)?.generation);
        }
    }
    Ok(ids)
}

/// Even a rollback to the original XML requires halted reconciliation if
/// a live override is still present. Recheck under both locks during install.
pub(crate) fn needs_reconciliation(root: &Path, domain: &str) -> Result<bool> {
    if !personal(domain) {
        return Ok(false);
    }
    let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    Ok(Session::read(root, domain)?.is_some() || !declarations(root, domain)?.is_empty())
}

/// Bind configuration evidence to both the logical selection and Qubes' still
/// unchanged, pinned volume declarations. A halted VM uses offline reconciliation.
pub(crate) fn configured(
    root: &Path,
    domain: &str,
    selected: GenerationId,
) -> Result<Option<GenerationId>> {
    if !personal(domain) {
        return Ok(None);
    }
    let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    let Some(session) = Session::read(root, domain)? else {
        return Ok(None);
    };
    session.running(root)?;
    ensure!(
        session.active.selected == selected
            && records::current(root, domain)? == Some(selected.get())
            && session.pinned(root, session.configured, DECLARATION)?,
        "unexpected live store selection"
    );
    Ok(Some(session.configured))
}

/// Resolve one Qubes runtime callback. Starting or verifying a new boot while
/// the durable selection and the current pointer disagree must fail closed.
pub(crate) fn resolve(request: &mut LifecycleRequest) -> Result<()> {
    let Some(identity) = request.identity.as_mut() else {
        return Ok(());
    };
    if !matches!(request.name.as_str(), "store" | "store-data") {
        return Ok(());
    }
    let root = &request.root;
    let Some(mut session) = Session::read(root, &identity.domain)? else {
        return Ok(());
    };
    ensure!(
        session.configured.get() == identity.generation.get()
            && session.pinned(root, session.configured, DECLARATION)?,
        "application volume declaration changed"
    );
    if !matches!(request.action, Action::Stop) {
        ensure!(
            records::current(root, &identity.domain)? == Some(session.active.selected.get()),
            "incomplete application selection"
        );
    }
    session.reconcile_boot(root, request.action)?;
    let declared = generations::load(root, root, &identity.domain, session.configured.get())?;
    let receipt = generations::load(root, root, &identity.domain, session.boot.get())?;
    identity.generation = NonZeroU64::new(session.boot.get()).context("invalid boot identity")?;
    let definition = &mut request.definition;
    ensure!(
        definition.manifest_path.as_ref() == Some(&declared.manifest),
        "unexpected application volume manifest"
    );
    definition.manifest_path = Some(receipt.manifest);
    match (request.name.as_str(), definition.view_kind) {
        ("store", ViewKind::MetadataImage) => {
            // Qubes retains the last resolved path in memory until stop. Its
            // persisted XML and the manifest must still name the declaration.
            ensure!(
                definition.blob_map_path.is_none()
                    && definition.blob_logical_size.is_none()
                    && matches!(definition.view_path.as_ref(), Some(path)
                        if path == &declared.metadata_image || path == &receipt.metadata_image),
                "unexpected application metadata volume"
            );
            definition.view_path = Some(if matches!(request.action, Action::Stop) {
                declared.metadata_image
            } else {
                receipt.metadata_image
            });
        }
        ("store-data", ViewKind::ErofsBlobMap) => {
            ensure!(
                definition.blob_map_path.as_ref() == Some(&declared.blob_map)
                    && definition.blob_logical_size.map(NonZeroU64::get)
                        == Some(declared.blob_logical_size),
                "unexpected application data volume"
            );
            definition.blob_map_path = Some(receipt.blob_map);
            definition.blob_logical_size = NonZeroU64::new(receipt.blob_logical_size);
        }
        _ => anyhow::bail!("wrong application volume slot"),
    }
    if matches!(request.action, Action::Stop) && !session.stopping {
        session.stopping = true;
        session.save(root)?;
    }
    Ok(())
}

/// Called under the same lock after a successful stop callback has unpinned its volume.
pub(crate) fn stopped(root: &Path, domain: &str) -> Result<()> {
    if let Some(mut session) = Session::read(root, domain)?
        && session.boot_action(root, &host_boot()?)? == Some(Boot::Collapse)
    {
        session.collapse(root)?;
    }
    Ok(())
}

/// Offline reconciliation replaces the Qubes pair and ends any live override.
/// Caller has rechecked that the VM is halted under the database and pool locks.
pub(crate) fn offline(root: &Path, domain: &str) -> Result<()> {
    if let Some(mut session) = Session::read(root, domain)? {
        session.release_boot(root, host_boot()?)?;
        let path = Session::path(root, domain)?;
        std::fs::remove_file(&path)?;
        fs::sync_dir(
            path.parent()
                .context("missing application state directory")?,
        )?;
    }
    for id in declarations(root, domain)? {
        records::running(root, domain, id.get(), DECLARATION, false)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
