//! Separate the immutable Qubes volume declarations, this boot's attached
//! pair and the approved selection for the next boot. All operations run under
//! the same admission lock as Qubes volume callbacks and physical retirement.

use crate::{
    fs, generations, records,
    storage_plugin::{Action, LifecycleRequest, ViewKind},
    views,
};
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

pub use transition::{Disk, Pending, Slots, available, prepare, selected_profile};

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
    // Logical software selection. Becomes the boot pair after both volumes stop.
    selected: GenerationId,
    // Physical generation with the same authenticated objects as selected.
    covering: GenerationId,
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
pub(crate) fn personal(domain: &str) -> bool {
    matches!(domain, "usr-home-runtime-store" | "usr-work-runtime-store")
}

impl Session {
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
        let record: Self = fs::read(&path)?;
        record.validate(domain)?;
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
                && (self.covering == self.boot || distinct.contains(&self.covering))
                && (self.selected == self.covering
                    || (self.selected != self.boot && !distinct.contains(&self.selected))),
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
            self.host == host_boot()?
                && self.pinned(root, self.boot, "store")?
                && self.pinned(root, self.boot, "store-data")?,
            "missing boot volume pins for {}",
            self.domain
        );
        Ok(())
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
        self.boot = self.selected;
        self.covering = self.selected;
        self.save(root)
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
        session.selected == selected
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
            records::current(root, &identity.domain)? == Some(session.selected.get()),
            "incomplete application selection"
        );
    }
    let host = host_boot()?;
    if session.host != host {
        session.release_boot(root, host)?;
    }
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
    Ok(())
}

/// Called under the same lock after a successful stop callback has unpinned its volume.
pub(crate) fn stopped(root: &Path, domain: &str) -> Result<()> {
    if let Some(mut session) = Session::read(root, domain)?
        && !session.pinned(root, session.boot, "store")?
        && !session.pinned(root, session.boot, "store-data")?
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
mod tests {
    use super::*;

    /// Compact fixture generation numbers stay positive.
    fn generation(id: u64) -> GenerationId {
        id.try_into().unwrap()
    }

    /// A crash outside the session lifetime cannot strand a declaration or
    /// let halted reconciliation release another volume or VM.
    #[test]
    fn offline_replays_declaration_retirement() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let home = "usr-home-runtime-store";
        let work = "usr-work-runtime-store";
        for (domain, volume) in [(home, DECLARATION), (work, DECLARATION), (home, "store")] {
            let path = records::running_path(root, domain, 7, volume)?;
            std::fs::create_dir_all(path.parent().unwrap())?;
            fs::write(
                &path,
                &serde_json::json!({
                    "schema":"airlock.closure-store.running-ref.v1", "status":"running",
                    "domain":domain, "generation":7, "volume":volume
                }),
                0o600,
            )?;
        }
        assert!(needs_reconciliation(root, home)?);
        offline(root, home)?;
        offline(root, home)?;
        assert!(!needs_reconciliation(root, home)?);
        assert!(needs_reconciliation(root, work)?);
        assert!(records::running_path(root, home, 7, "store")?.try_exists()?);
        Ok(())
    }

    /// Keeping the original pair and earlier layers permits a rollback even at capacity.
    #[test]
    fn repeated_upgrades_are_bounded_and_preserve_old_readers() -> Result<()> {
        let root = tempfile::tempdir()?;
        let domain = "usr-home-runtime-store";
        let mut s = Session {
            host: host_boot()?,
            domain: domain.into(),
            configured: generation(1),
            boot: generation(1),
            selected: generation(1),
            covering: generation(1),
            layers: vec![],
        };
        std::fs::create_dir_all(root.path().join("domains").join(domain))?;
        for i in 0..APPLICATION_DISKS.len() {
            let next = generation(i as u64 + 2);
            assert!(s.reserve(next));
            s.selected = next;
            s.covering = next;
            s.save(root.path())?;
            assert_eq!(Session::read(root.path(), domain)?, Some(s.clone()));
        }
        let full = s.clone();
        assert!(!s.reserve(generation(99)));
        assert!(s.reserve(s.boot) && s.reserve(generation(2)));
        assert_eq!(s, full);
        assert!(s.validate("usr-work-runtime-store").is_err());
        assert!(s.running(root.path()).is_err());
        s.selected = generation(99);
        s.covering = s.boot;
        s.validate(domain)?;
        s.covering = generation(100);
        assert!(s.validate(domain).is_err());
        s.selected = s.boot;
        s.covering = s.boot;
        s.layers[0] = s.boot;
        assert!(s.validate(domain).is_err());
        Ok(())
    }
}
