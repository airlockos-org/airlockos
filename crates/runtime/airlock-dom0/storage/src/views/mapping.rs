//! Resolve each pool file once and reconcile one verified layout under pool exclusion.
//! The filesystem and command boundary supplies evidence. Only the deployment core
//! chooses creation and accepts a live table.

use super::MapExtent;
use crate::{
    exec::device,
    fs::{atomic, failpoint},
    runtime, segments,
};
use airlock_deployment_core::retention::{
    mapping::{self, Extent, FileId, Layout, Loop, Setup, Target},
    runtime::{Observation, Phase},
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

struct Backing {
    // Canonical segment key for diagnostics.
    id: String,
    // Verified pool member.
    path: PathBuf,
    // File identity and size from one stat.
    file: FileId,
    // Length before any loop setup.
    capacity: u64,
}

/// Validated layout and the original correspondence between slots and files.
pub(super) struct Resolved {
    // Byte coordinates and expected file identities.
    layout: Layout,
    // One entry per segment in first-use order.
    backings: Vec<Backing>,
}

#[derive(Serialize)]
pub(super) struct AttachedSegment {
    // Physical segment that supplied the loop backing.
    id: String,
    /// Checked backing path inside the selected pool.
    pub(super) blob: PathBuf,
    /// Kernel loop device associated with that backing path.
    #[serde(rename = "loop")]
    pub(super) device: String,
}

/// Evidence returned only after an exact live table check.
pub(crate) struct AttachedMap {
    /// Segment to loop associations for diagnostics.
    pub(super) segments: Vec<AttachedSegment>,
    /// Device-mapper node supplied to the EROFS mount.
    pub(crate) device: String,
    /// Verified phase to publish in the guest reference.
    pub(super) phase: Phase,
}

impl Resolved {
    /// Resolve each distinct backing once before any external device operation.
    pub(super) fn check(root: &Path, size: u64, items: &[MapExtent]) -> Result<Self> {
        let mut slots = BTreeMap::new();
        let mut backings = Vec::new();
        let mut rows = Vec::with_capacity(items.len());
        for item in items {
            let slot = match slots.entry(item.segment_id.as_str()) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let path = segments::blob(root, &item.segment_id)?;
                    let metadata = fs::metadata(&path)?;
                    ensure!(metadata.is_file(), "retained backing is not a regular file");
                    let slot = backings.len();
                    backings.push(Backing {
                        id: item.segment_id.clone(),
                        path,
                        file: FileId {
                            device: metadata.dev(),
                            inode: metadata.ino(),
                        },
                        capacity: metadata.len(),
                    });
                    entry.insert(slot);
                    slot
                }
            };
            let backing = &backings[slot];
            ensure!(
                backing.path == item.segment_blob,
                "retained backing identity mismatch"
            );
            rows.push(Extent {
                start: item.logical_offset,
                length: item.length,
                offset: item.segment_offset,
                capacity: backing.capacity,
                file: backing.file,
                slot,
            });
        }
        let layout = Layout::check(size, rows)
            .context("invalid, unaligned or truncated device mapper extent")?;
        Ok(Self { layout, backings })
    }

    /// Run under the caller's protection, publishing a preparation before any creation.
    pub(super) fn attach(
        &self,
        root: &Path,
        name: &str,
        exclusive: bool,
        prepare: impl FnOnce(Phase) -> Result<()>,
    ) -> Result<AttachedMap> {
        self.reconcile(
            &mut Kernel,
            root,
            runtime::observe(name),
            exclusive,
            prepare,
        )
    }

    fn reconcile(
        &self,
        io: &mut impl Devices,
        root: &Path,
        observed: Observation,
        exclusive: bool,
        prepare: impl FnOnce(Phase) -> Result<()>,
    ) -> Result<AttachedMap> {
        let create = match mapping::setup(&observed, exclusive)
            .context("unknown mapper presence or occupied temporary mapper")?
        {
            Setup::Prepare(phase) => {
                prepare(phase)?;
                true
            }
            Setup::Reuse => false,
        };
        let mut segments = Vec::with_capacity(self.backings.len());
        let mut loops = Vec::with_capacity(self.backings.len());
        for backing in &self.backings {
            let (device, status) = io.associate(backing, create)?;
            segments.push(AttachedSegment {
                id: backing.id.clone(),
                blob: backing.path.clone(),
                device,
            });
            loops.push(status);
        }
        let name = observed.name().to_owned();
        let plan = self
            .layout
            .bind(observed, &loops)
            .context("loop does not match admitted backing")?;
        if let Some((name, targets)) = plan.creation() {
            let table = encode(targets)?;
            atomic(
                &root.join("runtime").join(format!("{name}.table")),
                table.as_bytes(),
                0o400,
            )?;
            failpoint("mapper-before-create")?;
            io.create(name, &table)?;
            failpoint("mapper-after-create")?;
        }
        let device = format!("/dev/mapper/{name}");
        let live = io.readback(&name, &device)?;
        let phase = plan
            .activate(&live.name, live.live_read_only, &live.targets)
            .with_context(|| {
                format!("live mapper does not match admitted read-only view: {name}")
            })?;
        Ok(AttachedMap {
            segments,
            device,
            phase,
        })
    }
}

fn encode(targets: &[Target]) -> Result<String> {
    let mut table = String::new();
    for target in targets {
        let Target {
            start,
            length,
            device,
            offset,
        } = *target;
        writeln!(
            table,
            "{start} {length} linear {major}:{minor} {offset}",
            major = device.major,
            minor = device.minor
        )?;
    }
    Ok(table)
}

trait Devices {
    fn associate(&mut self, backing: &Backing, create: bool) -> Result<(String, Loop)>;

    fn create(&mut self, name: &str, table: &str) -> Result<()>;

    fn readback(&mut self, name: &str, node: &str) -> Result<device::Live>;
}

struct Kernel;

impl Devices for Kernel {
    fn associate(&mut self, backing: &Backing, create: bool) -> Result<(String, Loop)> {
        device::attach_loop(
            backing.path.to_str().context("invalid backing path")?,
            backing.file,
            create,
        )
    }

    fn create(&mut self, name: &str, table: &str) -> Result<()> {
        device::create_map(name, table)
    }

    fn readback(&mut self, name: &str, node: &str) -> Result<device::Live> {
        device::live_table(name, node)
    }
}

#[cfg(test)]
mod tests;
