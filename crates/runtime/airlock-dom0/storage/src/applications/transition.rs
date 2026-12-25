//! Authenticate both selected releases and every older disk still visible to
//! this guest. Only previously admitted bytes can appear under a shared name.

use super::*;
use crate::{qubes_volume::filtered_device, runtime_namespace, views::source::Source};
use airlock_deployment_core::{
    boot::{SelectedGeneration, Selection},
    storage::staging::applications::{Update, compatible_pair},
};
use airlock_nix_core::{
    identity::{GuestName, InventoryHash},
    store_path::StorePath,
};
use std::collections::BTreeMap;

const POOL: &str = "/var/lib/airlock/closure-store";

/// Device sources derived from a committed generation under its pool lock.
pub struct Disk {
    /// Read-only immutable EROFS metadata file.
    pub metadata: PathBuf,
    /// Filtered, read-only mapper, never a pool segment.
    pub data: PathBuf,
}

/// The reservation persists on error. Qubes owns the boot lifecycle and is
/// the only authority that can retire a disk after an interrupted attachment.
pub struct Pending<'a> {
    // Keep the staged, executing authority borrowed until readback.
    update: &'a Update<'a>,
    // Exact reservation checked again when committing the new selection.
    session: Session,
    // Existing and new immutable pairs in slot order.
    disks: Vec<Disk>,
    // Frozen boot and generation inventories, in the same order.
    inventories: Vec<InventoryHash>,
    // Immutable application profile before this switch.
    previous: StorePath,
    // Root in the target admitted generation.
    next: StorePath,
}

/// The reserved basename must identify one distinct application root.
fn profile(paths: &[StorePath]) -> Result<Option<StorePath>> {
    let mut profiles = paths.iter().filter(|p| p.is_applications());
    let first = profiles.next().cloned();
    ensure!(
        profiles.next().is_none(),
        "ambiguous application generation"
    );
    Ok(first)
}

/// Read the expected guest selection from committed storage, never guest output.
pub fn selected_profile(name: &GuestName, generation: GenerationId) -> Result<Option<StorePath>> {
    let namespace = runtime_namespace(name.as_str());
    if !personal(&namespace) {
        return Ok(None);
    }
    let root = Path::new(POOL);
    let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    let record = records::load_generation(root, &namespace, generation.get())?;
    profile(
        record
            .store
            .paths
            .as_deref()
            .context("missing application inventory")?,
    )
}

/// Check admission and exact storage selection for each end of the transition.
fn admitted(root: &Path, guest: &GuestName, selection: &Selection) -> Result<Option<StorePath>> {
    let manifest = records::load_generation(
        root,
        &runtime_namespace(guest.as_str()),
        selection.generation,
    )?;
    let actual = generations::storage_identity(&manifest)?.into_selection(guest);
    ensure!(
        SelectedGeneration::check(actual, selection).is_some(),
        "changed application admission"
    );
    if !manifest.retained_transfer("sys-ctrl") {
        return Ok(None);
    }
    profile(
        manifest
            .store
            .paths
            .as_deref()
            .context("missing application inventory")?,
    )
}

/// A proposed update has no effect on the pool until checked execution requests it.
struct Proposal {
    // Either the pre-existing pins or a new reservation based on the running pair.
    session: Session,
    // Only known profile roots are eligible.
    previous: StorePath,
    // The target cannot be supplied by the guest.
    next: StorePath,
}

/// Preflight and execution share conservative fallback decisions.
fn proposal(root: &Path, a: &Selection, b: &Selection) -> Result<Option<Proposal>> {
    let guest: GuestName = a.domain.parse()?;
    let domain = runtime_namespace(guest.as_str());
    if !personal(&domain) || !compatible_pair(a, b) {
        return Ok(None);
    }
    let (Some(previous), Some(next)) = (admitted(root, &guest, a)?, admitted(root, &guest, b)?)
    else {
        return Ok(None);
    };
    if previous == next {
        return Ok(None);
    }
    let old = GenerationId::try_from(a.generation)?;
    let target = GenerationId::try_from(b.generation)?;
    let mut session = Session::read(root, &domain)?.unwrap_or(Session {
        domain,
        configured: old,
        boot: old,
        selected: old,
        layers: Vec::new(),
    });
    if ![old, target].contains(&session.selected)
        || ![Some(a.generation), Some(b.generation)]
            .contains(&records::current(root, &session.domain)?)
        || !session.reserve(target)
    {
        return Ok(None);
    }
    session.running(root)?;
    Ok(Some(Proposal {
        session,
        previous,
        next,
    }))
}

/// Only an observed running pair with enough spare slots may skip shutdown.
pub fn available(a: &Selection, b: &Selection) -> Result<bool> {
    let root = Path::new(POOL);
    let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    Ok(proposal(root, a, b)?.is_some())
}

/// Bind every overlapping object by byte digest and length, regardless of its
/// physical location after compaction. Each layer must add its own objects.
fn inventories(root: &Path, session: &Session, system: &str) -> Result<Vec<InventoryHash>> {
    let mut common = BTreeMap::new();
    let mut hashes = Vec::new();
    for id in std::iter::once(&session.boot).chain(&session.layers) {
        let manifest = records::load_generation(root, &session.domain, id.get())?;
        ensure!(
            manifest.system.as_str() == system,
            "different running NixOS system"
        );
        let source = Source::checked(root, manifest)?;
        let mut names = BTreeSet::new();
        let count = common.len();
        for object in source.objects() {
            let identity = (object.length, object.object_sha256.clone());
            ensure!(
                common
                    .entry(object.object.clone())
                    .or_insert_with(|| identity.clone())
                    == &identity,
                "conflicting immutable object {}",
                object.object
            );
            names.insert(object.object.clone());
        }
        ensure!(count < common.len(), "redundant application layer");
        hashes.push(InventoryHash::of(&names));
    }
    Ok(hashes)
}

/// Issue only a filtered mapper plus its paired metadata and exact inventory.
fn disk(root: &Path, domain: &str, generation: GenerationId) -> Result<Disk> {
    let id = generation.get();
    records::running(root, domain, id, LAYER, true)?;
    let receipt = generations::load(root, root, domain, id)?;
    let attached = views::attach(root, domain, id)?;
    let data = filtered_device(attached.device(), &attached.backing_paths, |path| {
        std::fs::canonicalize(path)
    })?;
    Ok(Disk {
        metadata: receipt.metadata_image,
        data,
    })
}

/// Pin before exposing any device to Xen. Reconciliation is repeatable after
/// process death without depending on guest cleanup or a successful reply.
pub fn prepare<'a>(update: &'a Update<'a>) -> Result<Pending<'a>> {
    let root = Path::new(POOL);
    let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    let (a, b) = update.pair();
    let Proposal {
        session,
        previous,
        next,
    } = proposal(root, a, b)?.context("application selection no longer eligible")?;
    let inventories = inventories(root, &session, &a.system)?;
    crate::domain::application_receipt(
        root,
        a.domain.parse()?,
        session.configured,
        session.selected,
    )?;
    records::running(
        root,
        &session.domain,
        session.configured.get(),
        DECLARATION,
        true,
    )?;
    session.save(root)?;
    let disks = session
        .layers
        .iter()
        .map(|id| disk(root, &session.domain, *id))
        .collect::<Result<_>>()?;
    Ok(Pending {
        update,
        session,
        disks,
        inventories,
        previous,
        next,
    })
}

impl Pending<'_> {
    /// Pairs in the exact order reserved for this boot.
    pub fn disks(&self) -> &[Disk] {
        &self.disks
    }

    /// Boot and layer membership digests for the guest-side mount checks.
    pub fn inventories(&self) -> &[InventoryHash] {
        &self.inventories
    }

    /// Only these two profile roots are acceptable during a retry.
    pub fn profiles(&self) -> (&StorePath, &StorePath) {
        (&self.previous, &self.next)
    }

    /// Commit only after checking guest selection and continued physical ownership.
    pub fn commit(mut self, observed: &StorePath) -> Result<crate::model::InstalledStorageReceipt> {
        ensure!(
            observed == &self.next,
            "application selection readback differs"
        );
        let root = Path::new(POOL);
        let _guard = fs::PoolLock::acquire(&root.join("admission.lock"))?;
        let (prior, next) = self.update.pair();
        let domain = &self.session.domain;
        ensure!(
            Session::read(root, domain)?.as_ref() == Some(&self.session)
                && [Some(prior.generation), Some(next.generation)]
                    .contains(&records::current(root, domain)?),
            "application session changed during activation"
        );
        self.session.running(root)?;
        self.session.selected = GenerationId::try_from(next.generation)?;
        let receipt = crate::domain::application_receipt(
            root,
            next.domain.parse()?,
            self.session.configured,
            self.session.selected,
        )?;
        self.session.save(root)?;
        generations::switch(root, domain, next.generation, false)?;
        Ok(receipt)
    }
}
