//! Guest lifecycle receipts and durable physical protection for guest and image mappings.

use super::{
    AttachedMap, MapExtent, Resolved, mapping::AttachedSegment, references_for_rows,
    verified_attachment,
};
use crate::{fs::*, records, runtime};
use airlock_deployment_core::retention::mapping::{self, Removal};
use airlock_deployment_core::retention::runtime::{Context as ReleaseContext, Phase, Presence};
use airlock_machine_core::model::{MapSegment, guest_store_layout};
use airlock_nix_core::{builder_store::Role, identity::ClosureHash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

fn dm_name(domain: &str, generation: u64, closure: &str) -> String {
    let name: String = domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "_.+-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    format!(
        "airlock-{name}-{generation}-{}",
        &closure[..closure.len().min(16)]
    )
}

/// A runtime mapping can outlive selection and the original running reference.
/// Keep its manifest addressable until detach or recovery releases the receipt.
/// The mapper name comes from committed inputs, never from parsing a device name.
pub(crate) fn has_receipt(
    root: &Path,
    manifest: &records::manifest::GenerationManifest,
) -> Result<bool> {
    let Some(closure) = &manifest.store.closure_hash else {
        // Only generations with a closure identity can be attached.
        return Ok(false);
    };
    let name = dm_name(
        &manifest.domain,
        manifest.generation.get(),
        closure.as_str(),
    );
    for owner in [
        Owner::Guest,
        Owner::Worker,
        Owner::Builder(Role::SysCtrl),
        Owner::Builder(Role::UsrAssistant),
    ] {
        let path = owner.receipt(root, &name);
        match std::fs::symlink_metadata(&path) {
            Ok(item) => {
                ensure!(item.is_file(), "invalid mapper receipt");
                return Ok(true);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

fn detach(name: &str, intent: Removal, before: impl FnOnce(Phase) -> Result<()>) -> Result<bool> {
    let observed = runtime::observe(name);
    ensure!(
        observed.presence() != Presence::Unknown,
        "unknown mapper presence: {name}"
    );
    let deferred = matches!(intent, Removal::Guest);
    let Some((target, phase)) = mapping::removal(&observed, intent) else {
        return Ok(false);
    };
    before(phase)?;
    crate::exec::device::remove_map(target, deferred)?;
    Ok(true)
}

/// Descriptive map fields copied to runtime receipts without becoming physical pins.
#[derive(Deserialize, Serialize)]
pub(super) struct MapLabels {
    /// Closure associated with the source map.
    pub(super) closure_hash: Option<ClosureHash>,
    /// Segment observations from the map.
    pub(super) segments: Option<Vec<MapSegment>>,
}

/// The owner and original pinned ranges survive relocation and deferred removal.
#[derive(Deserialize, Serialize)]
struct WrittenReference {
    // Required lifecycle and pins read by storage maintenance.
    #[serde(flatten)]
    reference: runtime::Reference,
    // Guest or temporary index build that created the mapping.
    domain: String,
    // Guest generation, or zero for a temporary index build.
    generation: u64,
    // Conventional path to the kernel device node.
    device: String,
    // Source map used to construct the kernel mapping.
    blob_map: PathBuf,
    // Labels copied from the map for diagnostics.
    #[serde(flatten)]
    labels: MapLabels,
    // Time of the latest recorded lifecycle transition.
    updated_at: String,
}

impl WrittenReference {
    fn new(
        name: &str,
        domain: &str,
        generation: u64,
        path: &Path,
        labels: MapLabels,
        rows: &[MapExtent],
    ) -> Result<Self> {
        let pins = references_for_rows(rows, &format!("runtime:{name}"))?;
        Ok(Self {
            reference: runtime::Reference::new(name, Phase::Preparing, pins)?,
            domain: domain.into(),
            generation,
            device: format!("/dev/mapper/{name}"),
            blob_map: path.into(),
            labels,
            updated_at: now(),
        })
    }

    fn owned(root: &Path, name: &str, domain: &str, generation: u64) -> Result<Self> {
        let path = root
            .join("runtime")
            .join(format!("{}.json", runtime::mapper_name(name)?));
        pool_path(root, &path)?;
        let record: Self = read(&path)?;
        runtime::check_identity(&path, &record.reference)?;
        ensure!(
            record.domain == domain && record.generation == generation,
            "mapper owner mismatch"
        );
        Ok(record)
    }

    fn publish(&mut self, root: &Path, phase: Phase) -> Result<()> {
        self.reference.phase = phase;
        self.updated_at = now();
        let name = runtime::mapper_name(&self.reference.name)?;
        write(
            &root.join("runtime").join(format!("{name}.json")),
            self,
            0o644,
        )
    }

    fn activate(&mut self, root: &Path, phase: Phase, prepared: bool) -> Result<()> {
        if !prepared {
            let existing = Self::owned(root, &self.reference.name, &self.domain, self.generation)?;
            ensure!(
                existing.reference.pins == self.reference.pins,
                "mapper physical pins changed"
            );
            match mapping::reuse(existing.reference.phase).context("mapper is retiring")? {
                mapping::Reuse::Keep => return Ok(()),
                mapping::Reuse::Complete => {}
            }
        }
        self.publish(root, phase)
    }
}

/// Immutable view coordinates shared by both mapper command receipts.
#[derive(Serialize)]
struct MapperReceipt<'a> {
    // Successful command completion marker.
    status: &'static str,
    // Original pool that owns the generation and its physical pin.
    pool_root: &'a Path,
    // Store namespace whose generation is attached or detached.
    domain: &'a str,
    // Generation addressed by the command.
    generation: u64,
    // Exact kernel mapping name produced for this generation.
    dm_name: String,
    // Device node in the filtered mapper namespace.
    device: PathBuf,
}

/// Each consumer owns a separate mapper even when it attaches the same immutable generation.
#[derive(Clone, Copy)]
pub(crate) enum Owner {
    Guest,
    Builder(Role),
    Worker,
}

impl Owner {
    fn name(self, base: &str) -> String {
        match self {
            Self::Guest => base.to_owned(),
            Self::Builder(role) => format!("{base}-{consumer}", consumer = role.name()),
            Self::Worker => format!("{base}-worker"),
        }
    }

    fn receipt(self, root: &Path, base: &str) -> std::path::PathBuf {
        root.join("runtime")
            .join(format!("{}.json", self.name(base)))
    }
}

#[test]
fn shared_consumers_never_retire_another_mapper() {
    let root = Path::new("/pool");
    let base = dm_name(airlock_nix_core::builder_store::DOMAIN, 42, &"a".repeat(64));
    let owners = [
        Owner::Builder(Role::SysCtrl),
        Owner::Builder(Role::UsrAssistant),
        Owner::Worker,
        Owner::Guest,
    ];
    let paths = owners.map(|owner| owner.receipt(root, &base));
    assert_eq!(
        paths
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        owners.len()
    );
    assert_eq!(Owner::Worker.name(&base), format!("{base}-worker"));
}

impl<'a> MapperReceipt<'a> {
    fn new(
        root: &'a Path,
        domain: &'a str,
        generation: u64,
        closure: &ClosureHash,
        owner: Owner,
    ) -> Self {
        let base = dm_name(domain, generation, closure.as_str());
        let dm_name = owner.name(&base);
        Self {
            status: "passed",
            pool_root: root,
            domain,
            generation,
            device: Path::new("/dev/mapper").join(&dm_name),
            dm_name,
        }
    }
}

/// Read-only mapping and the physical devices it references.
#[derive(Serialize)]
pub(crate) struct Attachment<'a> {
    // Attach command response protocol.
    schema: &'static str,
    // Attached generation and mapper identity.
    #[serde(flatten)]
    mapper: MapperReceipt<'a>,
    // Loop devices backing the mapper, in segment order.
    loops: Vec<String>,
    // Physical pool files that must never be exposed to the guest directly.
    pub(crate) backing_paths: Vec<PathBuf>,
    // Segment and loop relationships for diagnostics.
    segments: Vec<AttachedSegment>,
    // Canonical source of the mapping's extent layout.
    blob_map: PathBuf,
    // Whether guests can write to the mapped bytes.
    read_only: bool,
    // Storage adapter used to serve the immutable mapping.
    view_backend: &'static str,
}

impl Attachment<'_> {
    /// Return the path of the filtered mapper the kernel attached.
    pub(crate) fn device(&self) -> &Path {
        &self.mapper.device
    }
}

/// Mapper removal and pin outcome for a durable view.
#[derive(Serialize)]
pub(crate) struct Detachment<'a> {
    // Detach command response protocol.
    schema: &'static str,
    // Generation and mapper requested for removal.
    #[serde(flatten)]
    mapper: MapperReceipt<'a>,
    // Verified final absence and completed runtime pin release, even on replay.
    pub(crate) released: bool,
    // The kernel accepted removal, which can still be deferred.
    removed: bool,
    // Complete inventory confirmed absence and the existing pin was removed.
    runtime_ref_removed: bool,
}

pub(crate) fn attach<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
) -> Result<Attachment<'a>> {
    attach_for(root, domain, generation, Owner::Guest)
}

pub(crate) fn attach_for<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
    owner: Owner,
) -> Result<Attachment<'a>> {
    let store = records::load_generation(root, domain, generation)?.store;
    let closure = store
        .closure_hash
        .context("missing view closure identity")?;
    let mut mapper = MapperReceipt::new(root, domain, generation, &closure, owner);
    let map = verified_attachment(root, &store.binding)?;
    let path = store.binding.canonical_blob_map;

    let mut pin = WrittenReference::new(
        &mapper.dm_name,
        domain,
        generation,
        &path,
        map.labels,
        &map.geometry.rows.extents,
    )?;
    let mut prepared = false;
    let view = map.resolved.attach(root, &mapper.dm_name, false, |phase| {
        pin.publish(root, phase)?;
        prepared = true;
        Ok(())
    })?;
    pin.activate(root, view.phase, prepared)?;
    mapper.device = PathBuf::from(view.device);
    Ok(Attachment {
        schema: "airlock.closure-store.attach.v1",
        mapper,
        loops: view
            .segments
            .iter()
            .map(|segment| segment.device.clone())
            .collect(),
        backing_paths: view
            .segments
            .iter()
            .map(|segment| segment.blob.clone())
            .collect(),
        segments: view.segments,
        blob_map: path,
        read_only: true,
        view_backend: guest_store_layout::BACKEND,
    })
}

pub(crate) fn detach_generation<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
) -> Result<Detachment<'a>> {
    detach_generation_for(root, domain, generation, Owner::Guest)
}

pub(crate) fn detach_generation_for<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
    owner: Owner,
) -> Result<Detachment<'a>> {
    let store = records::load_generation(root, domain, generation)?.store;
    let closure = store
        .closure_hash
        .context("missing view closure identity")?;
    let mapper = MapperReceipt::new(root, domain, generation, &closure, owner);
    let name = &mapper.dm_name;
    let reference = root.join("runtime").join(format!("{name}.json"));

    let removed = detach(name, Removal::Guest, |phase| {
        WrittenReference::owned(root, name, domain, generation)?.publish(root, phase)
    })?;
    let observation = runtime::observe(name);
    ensure!(
        observation.presence() != Presence::Unknown,
        "unknown mapper removal outcome: {name}"
    );
    let request = observation.release(
        root.to_str().context("non-UTF-8 pool path")?.to_owned(),
        Phase::Retiring,
        ReleaseContext::Reconciliation,
    );
    let released = request.is_some();
    let runtime_ref_removed = released && reference.try_exists()?;
    if let Some(request) = request {
        // An absent mapper skips the removal callback. Still check ownership
        // before relinquishing a receipt left by an interrupted detach.
        if !removed && runtime_ref_removed {
            WrittenReference::owned(root, name, domain, generation)?;
        }
        runtime::release(request)?;
    }
    Ok(Detachment {
        schema: "airlock.closure-store.detach.v1",
        mapper,
        released,
        removed,
        runtime_ref_removed,
    })
}

// A temporary kernel mapping also needs a durable pin: process termination can
// leave the mapping alive after the admission lock has been released.
pub(super) struct IndexMapping<'a> {
    // Pool retaining all extents until the mapper has disappeared.
    root: &'a Path,
    // Unique build mapper identity shared with its runtime reference.
    name: &'a str,
    // None before durable preparation and after confirmed removal.
    phase: Option<Phase>,
}

impl<'a> IndexMapping<'a> {
    pub(super) fn new(root: &'a Path, name: &'a str) -> Self {
        Self {
            root,
            name,
            phase: None,
        }
    }

    pub(super) fn attach(
        &mut self,
        resolved: &Resolved,
        path: &Path,
        labels: MapLabels,
        rows: &[MapExtent],
    ) -> Result<AttachedMap> {
        let view = resolved.attach(self.root, self.name, true, |phase| {
            WrittenReference::new(self.name, "index-build", 0, path, labels, rows)?
                .publish(self.root, phase)?;
            self.phase = Some(phase);
            Ok(())
        })?;
        self.phase = Some(view.phase);
        Ok(view)
    }

    pub(super) fn release(&mut self) -> Result<()> {
        if let Some(phase) = self.phase {
            detach(self.name, Removal::Build(phase), |retiring| {
                self.phase = Some(retiring);
                Ok(())
            })?;
            let request = runtime::observe(self.name)
                .release(
                    self.root
                        .to_str()
                        .context("non-UTF-8 pool path")?
                        .to_owned(),
                    self.phase.context("missing index mapping phase")?,
                    ReleaseContext::Reconciliation,
                )
                .context("mapper disappearance is not confirmed")?;
            runtime::release(request)?;
            remove(
                &self
                    .root
                    .join("runtime")
                    .join(format!("{}.table", self.name)),
            )?;
            self.phase = None;
        }
        Ok(())
    }
}

impl Drop for IndexMapping<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!("index mapper cleanup failed; keeping physical pin: {error:#}");
        }
    }
}

/// Deferred removal must retain the precise extents pinned by the original
/// attachment, even when its canonical map is no longer available.
#[test]
fn retirement_keeps_original_pins_and_requires_the_saved_owner() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    ensure_pool(root)?;
    let name = "airlock-guest";
    let path = root.join("runtime/airlock-guest.json");
    let row = MapExtent {
        logical_offset: 0,
        segment_id: "000001".into(),
        segment_blob: crate::segments::blob(root, "000001")?,
        segment_offset: 1536,
        length: 512,
        object: "object".into(),
        object_sha256: "a".repeat(64),
    };
    let labels = MapLabels {
        closure_hash: None,
        segments: None,
    };
    let mut pin = WrittenReference::new(name, "guest", 1, &root.join("old-map"), labels, &[row])?;
    pin.publish(root, Phase::Preparing)?;
    pin.activate(root, Phase::Active, false)?;
    let before: serde_json::Value = read(&path)?;
    assert!(WrittenReference::owned(root, name, "other", 1).is_err());
    assert!(WrittenReference::owned(root, name, "guest", 2).is_err());
    pin.reference.pins[0].offset = 0;
    assert!(pin.activate(root, Phase::Active, false).is_err());
    pin.reference.pins[0].offset = 1536;
    assert_eq!(read::<serde_json::Value>(&path)?, before);
    WrittenReference::owned(root, name, "guest", 1)?.publish(root, Phase::Retiring)?;
    assert!(pin.activate(root, Phase::Active, false).is_err());
    let after: serde_json::Value = read(&path)?;
    assert_eq!(after["physical_references"], before["physical_references"]);
    let reference = runtime::load(root, &path)?;
    assert!(matches!(reference.phase, Phase::Retiring));
    assert_eq!(reference.pins[0].offset, 1536);
    Ok(())
}
