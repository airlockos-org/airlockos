//! Segment mutation under allocation exclusion. Publish an empty reservation
//! before the backing, then sync payloads before publishing their membership.
//! A failed append leaves the last recorded prefix intact for recovery.

use super::{Extent, SegmentHeader, SegmentRecord, blob, ids, metadata, record, segment_id};
use crate::{
    fs::*,
    records::transaction::{PoolTransaction, Status},
};
use airlock_deployment_core::retention::allocation::{
    self, Destination, Disposition, Inventory, Snapshot,
};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Read selection without treating an empty, malformed or redirected pointer as absence.
pub(crate) fn selected(root: &Path) -> Result<Option<String>> {
    let path = root.join("objects/current-segment");
    pool_path(root, &path)?;
    let id = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            ensure!(meta.is_file(), "invalid current segment pointer");
            fs::read_to_string(&path)?.trim().to_owned()
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    segment_id(&id)?;
    Ok(Some(id))
}

fn write_meta(root: &Path, value: &SegmentRecord) -> Result<()> {
    write(
        &metadata(root, &value.header.id)?,
        value,
        if value.header.sealed { 0o444 } else { 0o600 },
    )
}

/// How a new segment participates in ordinary append selection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Group {
    /// Selected until rollover or explicit sealing.
    Ordinary,
    /// A single oversized object bypasses ordinary selection.
    Dedicated,
    /// Already placed and validated by the artifact receiver.
    Received,
}

fn create_empty(path: &Path) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(path)?;
    file.sync_all()?;
    sync_dir(path.parent().context("missing segment parent")?)
}

/// Reserve an identity before creating any blob so interrupted creation always
/// leaves evidence that recovery can distinguish from interrupted deletion.
pub(super) fn reserve(
    root: &Path,
    target: u64,
    transaction: &str,
    group: Group,
) -> Result<SegmentRecord> {
    let existing = ids(root)?
        .into_iter()
        .map(|id| id.parse::<u64>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let next = allocation::reserve(&existing, target)
        .context("invalid segment capacity or exhausted identifiers")?;
    let id = format!("{next:06}");
    let path = blob(root, &id)?;
    let record = SegmentRecord {
        header: SegmentHeader {
            schema: record::Schema::V1,
            id: id.clone(),
            blob: path,
            status: record::Status::Open,
            sealed: false,
        },
        details: record::Details {
            created_at: Some(now()),
            created_by_transaction: Some(transaction.into()),
            target_bytes: Some(target),
            used_bytes: Some(0),
            object_count: Some(0),
            objects: Some(Vec::new()),
            oversized: Some(false),
            received: group == Group::Received,
            append_only_while_open: Some(true),
            immutable_after_seal: Some(true),
            ..record::Details::default()
        },
    };
    write_meta(root, &record)?;
    failpoint("segment-after-reservation")?;
    create_empty(&record.header.blob)?;
    failpoint("segment-after-create")?;
    if group == Group::Ordinary {
        atomic(
            &root.join("objects/current-segment"),
            format!("{id}\n").as_bytes(),
            0o644,
        )?;
    }
    Ok(record)
}

fn clear_selection(root: &Path, id: &str) -> Result<()> {
    if selected(root)?.as_deref() == Some(id) {
        let directory = root.join("objects");
        fs::remove_file(directory.join("current-segment"))?;
        sync_dir(&directory)?;
    }
    Ok(())
}

fn disposition(record: &SegmentRecord, snapshot: Snapshot) -> Result<Disposition> {
    record.inventory()?.reconcile(snapshot).with_context(|| {
        format!(
            "segment backing disagrees with publication: {}",
            record.header.id
        )
    })
}

/// Maintenance validates the same accounting as the writers. Missing sealed
/// files remain eligible for completion of a previously authorized unlink.
pub(crate) fn accounted_length(record: &SegmentRecord, selected: bool) -> Result<u64> {
    let snapshot = record.snapshot(selected, false, false)?;
    match disposition(record, snapshot)? {
        Disposition::MissingSealed => Ok(0),
        Disposition::Closed | Disposition::Appendable | Disposition::Seal(0) => {
            snapshot.length.context("missing segment backing")
        }
        _ => anyhow::bail!(
            "interrupted segment requires recovery: {}",
            record.header.id
        ),
    }
}

/// Check all fixed coordinates before installing staged bytes, then publish
/// membership only after the caller has synced the complete backing.
pub(super) fn publish_group(
    root: &Path,
    mut record: SegmentRecord,
    size: u64,
    objects: Vec<record::Member>,
    install: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    ensure!(
        !record.header.sealed && record.details.used_bytes == Some(0) && !objects.is_empty(),
        "invalid fixed group reservation"
    );
    let target = record
        .details
        .target_bytes
        .context("missing segment target")?;
    record.details.object_count = Some(u64::try_from(objects.len())?);
    record.details.objects = Some(objects);
    record.details.used_bytes = Some(size);
    record.details.oversized = Some(size > target);
    let checked = record.inventory()?;
    install(&record.header.blob)?;
    let snapshot = record.snapshot(false, false, true)?;
    ensure!(
        checked.reconcile(snapshot) == Some(Disposition::Seal(0)),
        "incomplete group backing"
    );
    failpoint("segment-before-group-accounting")?;
    write_meta(root, &record)
}

/// Finalize a verified prefix. Never absorb unrecorded bytes into the published inventory.
fn close(
    root: &Path,
    mut record: SegmentRecord,
    tail: u64,
    transaction: &str,
    reason: &str,
) -> Result<()> {
    failpoint("segment-before-seal")?;
    let file = File::open(&record.header.blob)?;
    ensure!(
        record
            .details
            .used_bytes
            .and_then(|used| used.checked_add(tail))
            == Some(file.metadata()?.len()),
        "segment changed during seal"
    );
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    file.sync_all()?;
    failpoint("segment-after-readonly")?;
    record.header.status = record::Status::Sealed;
    record.header.sealed = true;
    record.details.sealed_at = Some(now());
    record.details.sealed_by_transaction = Some(transaction.into());
    record.details.seal_reason = Some(reason.into());
    record.details.unpublished_bytes = tail;
    write_meta(root, &record)?;
    failpoint("segment-after-seal-record")?;
    clear_selection(root, &record.header.id)?;
    failpoint("segment-after-seal")
}

/// Explicit sealing requires the entire published backing. Only recovery can
/// quarantine an interrupted suffix or complete an empty reservation.
pub(crate) fn seal(root: &Path, id: &str, transaction: &str, reason: &str) -> Result<()> {
    let record = SegmentRecord::load(root, id)?;
    let snapshot = record.snapshot(selected(root)?.as_deref() == Some(id), false, true)?;
    match disposition(&record, snapshot)? {
        Disposition::Closed => clear_selection(root, id),
        Disposition::Seal(0) => close(root, record, 0, transaction, reason),
        _ => anyhow::bail!("segment requires recovery before sealing: {id}"),
    }
}

/// Physical repairs completed during a single recovery pass.
#[derive(Default, serde::Serialize)]
pub(crate) struct SegmentRecovery {
    // Open segments sealed because the transaction that created them aborted.
    sealed_aborted_segments: Vec<String>,
    // Open segments closed after interrupted creation, writes or sealing.
    sealed_interrupted_segments: Vec<String>,
    // Bytes excluded from membership on this pass, retained until normal reclamation.
    unpublished_segment_bytes: BTreeMap<String, u64>,
}

/// Inspect all allocations, including interrupted writes to a segment created
/// by an earlier transaction. Sealed deletion remnants belong to GC.
pub(crate) fn recover_segments(root: &Path, aborted: &BTreeSet<String>) -> Result<SegmentRecovery> {
    let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
    let current = selected(root)?;
    let all = ids(root)?;
    ensure!(
        current.as_ref().is_none_or(|id| all.contains(id)),
        "selected segment is missing"
    );
    let mut repaired = SegmentRecovery::default();
    for id in all {
        let record = SegmentRecord::load(root, &id)?;
        let tx = record
            .details
            .created_by_transaction
            .clone()
            .context("missing segment transaction")?;
        let abandoned = aborted.contains(&tx);
        let snapshot = record.snapshot(current.as_ref() == Some(&id), abandoned, false)?;
        let tail = match disposition(&record, snapshot)? {
            Disposition::Appendable => continue,
            Disposition::Closed | Disposition::MissingSealed => {
                if snapshot.selected {
                    clear_selection(root, &id)?;
                }
                continue;
            }
            Disposition::CreateEmpty => {
                create_empty(&record.header.blob)?;
                0
            }
            Disposition::Seal(tail) => tail,
        };
        let reason = if abandoned {
            "recovery-after-aborted-transaction"
        } else {
            "recovery-after-interruption"
        };
        close(root, record, tail, &tx, reason)?;
        if tail > 0 {
            repaired.unpublished_segment_bytes.insert(id.clone(), tail);
        }
        if abandoned {
            repaired.sealed_aborted_segments.push(id);
        } else {
            repaired.sealed_interrupted_segments.push(id);
        }
    }
    Ok(repaired)
}

/// A selected record, its checked totals and the observation taken under the same lock.
struct Current {
    // Exact record whose membership will be extended or closed.
    record: SegmentRecord,
    // Checked published coordinates and count.
    inventory: Inventory,
    // File length and lifecycle used in the append decision.
    snapshot: Snapshot,
}

impl Current {
    fn load(root: &Path, id: &str, transaction: &str) -> Result<Self> {
        let record = SegmentRecord::load(root, id)?;
        let inventory = record.inventory()?;
        // A prior worker may already have cancelled its transaction. The
        // current worker holds exclusion for its own in-progress admissions.
        let creator = record
            .details
            .created_by_transaction
            .as_deref()
            .context("missing segment transaction")?;
        let aborted = if creator == transaction {
            false
        } else {
            let path = root
                .join("transactions")
                .join(format!("{}.json", component(creator)?));
            pool_path(root, &path)?;
            path.try_exists()? && PoolTransaction::read(root, &path)?.status == Status::Aborted
        };
        let snapshot = record.snapshot(true, aborted, false)?;
        Ok(Self {
            record,
            inventory,
            snapshot,
        })
    }
}

/// Copy exactly the planned range and hash only the bytes being written.
fn copy_fragment(source: &mut File, backing: &mut File, size: u64) -> Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 1024 * 1024];
    let mut remaining = size;
    while remaining != 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        source.read_exact(&mut buffer[..count])?;
        backing.write_all(&buffer[..count])?;
        digest.update(&buffer[..count]);
        remaining -= count as u64;
    }
    ensure!(
        source.read(&mut buffer[..1])? == 0,
        "fragment grew during append"
    );
    Ok(hex(&digest.finalize()))
}

/// Commit one fragment to its planned position, then seal when required.
pub(crate) fn append(
    root: &Path,
    source: &Path,
    entry: &str,
    transaction: &str,
    target: u64,
) -> Result<Extent> {
    let mut source = File::open(source)?;
    let metadata = source.metadata()?;
    ensure!(metadata.is_file(), "invalid fragment source");
    let size = metadata.len();
    let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
    let current = if size > target {
        None
    } else {
        selected(root)?
            .map(|id| Current::load(root, &id, transaction))
            .transpose()?
    };
    let evidence = current.as_ref().map(|c| (&c.inventory, c.snapshot));
    let plan = allocation::append(evidence, size, target)
        .context("invalid fragment or segment requires recovery")?;
    let mut record = match plan.destination {
        Destination::Dedicated => reserve(root, target, transaction, Group::Dedicated)?,
        Destination::Fresh => reserve(root, target, transaction, Group::Ordinary)?,
        Destination::Current => current.context("missing selected segment")?.record,
        Destination::Rotate => {
            let previous = current.context("missing rollover segment")?.record;
            close(root, previous, 0, transaction, "target-size-rollover")?;
            reserve(root, target, transaction, Group::Ordinary)?
        }
    };
    let p = plan.placement;
    let path = &record.header.blob;
    let mut backing = OpenOptions::new().append(true).open(path)?;
    ensure!(
        backing.metadata()?.len() == plan.before,
        "segment changed before append"
    );
    backing.write_all(&[0; ALIGNMENT as usize][..(p.offset - plan.before) as usize])?;
    failpoint("segment-after-padding")?;
    let sha256 = copy_fragment(&mut source, &mut backing, size)?;
    ensure!(
        backing.metadata()?.len() == p.end,
        "segment changed during append"
    );
    backing.sync_all()?;
    failpoint("segment-after-data")?;
    record
        .details
        .objects
        .as_mut()
        .context("missing segment members")?
        .push(record::Member {
            entry: entry.into(),
            offset: p.offset,
            size,
            sha256: sha256.parse()?,
        });
    record.details.updated_at = Some(now());
    record.details.used_bytes = Some(p.end);
    record.details.object_count = Some(plan.count);
    record.details.oversized = Some(p.oversized);
    write_meta(root, &record)?;
    failpoint("segment-after-accounting")?;
    let extent = Extent {
        segment_id: record.header.id.clone(),
        segment_blob: path.clone(),
        segment_offset: p.offset,
        size,
        sha256,
    };
    if p.seal {
        let reason = if p.oversized {
            "oversized-object"
        } else {
            "target-size-reached"
        };
        close(root, record, 0, transaction, reason)?;
    }
    Ok(extent)
}

#[cfg(test)]
mod tests;
