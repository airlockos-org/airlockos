//! Separate the immutable Qubes volume declarations, this boot's attached
//! pair and the approved selection for the next boot. All operations run under
//! the same admission lock as Qubes volume callbacks and physical retirement.

use crate::{
    fs, generations, records,
    storage_plugin::{Action, LifecycleRequest, ViewKind},
};
use airlock_deployment_core::storage::staging::applications::lifecycle::Boot;
use airlock_nix_core::identity::{BootId, GenerationId};
use anyhow::{Context, Result, ensure};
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

mod session;

use session::{Binding, Session};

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
    if matches!(request.action, Action::Stop) {
        session.begin_stop(root)?;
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
