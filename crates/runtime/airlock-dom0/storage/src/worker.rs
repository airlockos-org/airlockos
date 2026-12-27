//! One serialized disposable pins the shared immutable base independently of both guests.
//! Write the selected generation to the worker journal under the admission lock,
//! before publishing either pin. Cleanup can then replay from any interruption.
use crate::{
    builder,
    fs::LockedPool,
    host, records,
    views::attachment::{self, Owner},
};
use airlock_nix_core::{
    builder_store::DOMAIN,
    identity::{GenerationId, GuestName},
    runtime::protocol::worker::RetainedRoot,
};
use anyhow::{Context, Result, ensure};
use std::path::PathBuf;

pub(crate) mod binaries;

const VOLUME: &str = "disposable-worker";

/// Supply a build hint without changing selection or conferring admission authority.
/// The ordinary artifact receiver rechecks the retained disk against the descriptor.
pub fn retained_root(guest: &GuestName) -> Result<Option<RetainedRoot>> {
    let pool = LockedPool::open(host::POOL.into())?;
    let root = pool.root();
    let namespace = crate::runtime_namespace(guest.as_str());
    let Some(generation) = records::current(root, &namespace)? else {
        return Ok(None);
    };
    let manifest = records::load_generation(root, &namespace, generation)?;
    let details = &manifest.details;
    let (Some(source), Some(kernel), Some(artifact)) = (
        details.root_source(),
        details.kernel_name(),
        details.root.as_ref().and_then(|root| root.artifact()),
    ) else {
        return Ok(None);
    };
    artifact.validate()?;
    Ok(Some(RetainedRoot {
        domain: guest.clone(),
        system: manifest.system,
        source: source.parse()?,
        kernel: kernel.into(),
        artifact: artifact.clone(),
    }))
}

/// Select the currently admitted base independently of any running controller.
pub fn attach(record: impl FnOnce(GenerationId) -> Result<()>) -> Result<[PathBuf; 2]> {
    let pool = LockedPool::open(host::POOL.into())?;
    let root = pool.root();
    binaries::warm(root)?;
    let (_, descriptor) = builder::volume_configs(root, root, "airlock-closure", "sys-ctrl")?
        .context("builder base missing")?;
    let generation = descriptor.identity.generation;
    ensure!(
        descriptor.identity.domain.as_str() == DOMAIN,
        "wrong builder namespace"
    );
    let pin = records::running_path(root, DOMAIN, generation.get(), VOLUME)?;
    ensure!(!pin.try_exists()?, "worker storage already pinned");
    record(generation)?;
    records::running(root, DOMAIN, generation.get(), VOLUME, true)?;
    let mapping = attachment::attach_for(root, DOMAIN, generation.get(), Owner::Worker)?;
    Ok([descriptor.metadata_image, mapping.device().to_owned()])
}

/// Retain the logical pin through deferred detach. A missing pin also covers
/// an interrupted acquisition before the first storage effect.
pub fn release(generation: GenerationId) -> Result<()> {
    let pool = LockedPool::open(host::POOL.into())?;
    let root = pool.root();
    let pin = records::running_path(root, DOMAIN, generation.get(), VOLUME)?;
    if pin.try_exists()? {
        records::running::RunningRef::read(root, &pin)?;
        let detached =
            attachment::detach_generation_for(root, DOMAIN, generation.get(), Owner::Worker)?;
        ensure!(detached.released, "worker mapper retirement pending");
        std::fs::remove_file(&pin)?;
        airlock_fs::sync_published_parent(&pin)?;
    }
    Ok(())
}
