//! Reference changes consume checked relocation and repair requests under the pool admission lock.
//! Atomic record writes and truthful byte/hash observations remain filesystem adapter obligations.

use super::{
    fs::*,
    physical, records,
    records::transaction::{Kind, PoolTransaction},
    segments, views,
};
use airlock_deployment_core::retention::relocation::{
    Entry, Identity, Location, MirrorPublication, MirrorRequest, MovePlan, Publication,
    PublishRequest, RefreshRequest, Snapshot, Transaction,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

/// Fingerprint the complete decoded record, including identity, location history and transaction fields.
fn revision(value: &Value) -> Result<String> {
    Ok(hex(&Sha256::digest(serde_json::to_vec(value)?)))
}

/// Bind physical coordinates to the original pool; recorded blob paths must agree with the segment.
fn location(root: &Path, extent: &segments::Extent) -> Result<Location> {
    ensure!(
        extent.segment_blob == segments::blob(root, &extent.segment_id)?,
        "relocation blob identity mismatch"
    );
    Ok(Location {
        pool: root
            .to_str()
            .context("non-UTF-8 relocation pool")?
            .to_owned(),
        segment: extent.segment_id.clone(),
        offset: extent.segment_offset,
        size: extent.size,
        digest: extent.sha256.clone(),
    })
}

/// Preserve full logical identity and the complete decoded-record fingerprint in one observation.
fn snapshot(
    root: &Path,
    name: &str,
    record: &segments::FragmentRecord,
    extent: &segments::Extent,
) -> Result<Snapshot> {
    ensure!(
        record.owner.name()? == name,
        "fragment owner identity mismatch"
    );
    let identity = match &record.owner {
        segments::FragmentOwner::Terminator {} => Identity {
            name: name.to_owned(),
            path: String::new(),
            tree_hash: String::new(),
        },
        segments::FragmentOwner::Package { identity } => identity.clone().into(),
    };
    Ok(Snapshot {
        identity,
        location: location(root, extent)?,
        revision: revision(&record.document)?,
    })
}

impl From<segments::ObjectIdentity> for Identity {
    fn from(value: segments::ObjectIdentity) -> Self {
        Self {
            name: value.entry,
            path: value.path,
            tree_hash: value.tree_hash.into(),
        }
    }
}

/// Capture the original checked record before the coordinator starts copying bytes.
pub(super) fn plan(
    root: &Path,
    name: &str,
    value: &segments::FragmentRecord,
    extent: &segments::Extent,
    transaction: &str,
) -> Result<MovePlan> {
    MovePlan::new(snapshot(root, name, value, extent)?, transaction.to_owned())
        .context("invalid relocation source")
}

/// Verify the actual appended bytes, then compare them with the captured original contents.
pub(super) fn copied(plan: MovePlan, extent: &segments::Extent) -> Result<PublishRequest> {
    let root = Path::new(&plan.source().location.pool);
    let checked = segments::check_extent(root, extent, true)?;
    plan.copied_extent(checked)
        .context("relocation replacement changes original contents or overlaps source")
}

/// Encode only the physical location preserved by the checked request.
fn extent(location: &Location) -> Result<segments::Extent> {
    let root = Path::new(&location.pool);
    Ok(segments::Extent {
        segment_id: location.segment.clone(),
        segment_blob: segments::blob(root, &location.segment)?,
        segment_offset: location.offset,
        size: location.size,
        sha256: location.digest.clone(),
    })
}

/// Read the original durable compaction intent rather than accepting a caller's execution flag.
fn transaction(request: &PublishRequest) -> Result<Transaction> {
    let root = Path::new(&request.source().location.pool);
    let id = component(request.transaction())?;
    let path = root.join("transactions").join(format!("{id}.json"));
    let record = PoolTransaction::read(root, &path)?;
    ensure!(
        record.kind == Some(Kind::Compaction),
        "relocation lacks a compaction transaction"
    );
    Ok(Transaction {
        pool: request.source().location.pool.clone(),
        id: record.id,
        phase: record.status.into(),
    })
}

/// Authenticate current source and durable attempt before handing publication to its private adapter.
pub(super) fn publish(request: PublishRequest) -> Result<()> {
    let source = request.source();
    let root = Path::new(&source.location.pool);
    let (value, old) = physical::object(root, &source.identity.name)?;
    let current = snapshot(root, &source.identity.name, &value, &old)?;
    let transaction = transaction(&request)?;
    let publication = request
        .confirm(&current, &transaction)
        .context("stale source or inactive compaction transaction")?;
    publish_checked(publication, value)
}

/// Replacement fields derived from the checked relocation. Other fragment fields are retained.
#[derive(serde::Serialize)]
struct FragmentUpdate<'a> {
    /// Complete location history after retiring the previous coordinates.
    locations: Vec<segments::LocationEntry>,
    /// Time the placement was replaced.
    relocated_at: String,
    /// Compaction operation that owns the new placement.
    relocated_by_transaction: &'a str,
    /// Current transaction in the published fragment metadata.
    transaction: &'a str,
}

fn patch_record(document: &mut Value, update: impl serde::Serialize) -> Result<()> {
    let Value::Object(fields) = serde_json::to_value(update)? else {
        anyhow::bail!("record update is not an object");
    };
    document
        .as_object_mut()
        .context("updated record is not an object")?
        .extend(fields);
    Ok(())
}

/// Publish canonical authority only after the proposed contents also pass mirror-repair preflight.
fn publish_checked(publication: Publication, record: segments::FragmentRecord) -> Result<()> {
    let segments::FragmentRecord {
        mut document,
        history,
        ..
    } = record;
    let request = publication.request();
    let source = request.source();
    let root = Path::new(&source.location.pool);
    let name = &source.identity.name;
    ensure!(
        revision(&document)? == source.revision,
        "publication record differs from checked source"
    );
    let replacement = extent(request.target())?;
    let transaction = request.transaction();
    let update = FragmentUpdate {
        locations: history.replace(&replacement, transaction),
        relocated_at: now(),
        relocated_by_transaction: transaction,
        transaction,
    };
    patch_record(&mut document, update)?;
    let updated = segments::FragmentRecord::from_document(document)?;
    let repair = prepare_mirror(snapshot(root, name, &updated, &replacement)?)?;

    write(
        &segments::object_metadata(root, name)?,
        &updated.document,
        0o444,
    )?;
    failpoint("compact-between-location-records")?;
    if let Some(repair) = repair {
        repair_mirror(repair)?;
    }
    Ok(())
}

/// A parsed mirror paired with the full document used for compare-and-swap.
#[derive(Deserialize)]
#[serde(try_from = "Value")]
struct MirrorRecord {
    /// Full nested fields covered by the existing journal fingerprint.
    document: Value,
    /// Checked object identity and placement projection.
    object: segments::ObjectRecord,
}

impl TryFrom<Value> for MirrorRecord {
    type Error = anyhow::Error;

    fn try_from(document: Value) -> Result<Self> {
        let object = segments::ObjectRecord::deserialize(&document)?;
        Ok(Self { document, object })
    }
}

/// Decode mirror coordinates without requiring retired backing bytes to still exist.
fn mirror_snapshot(root: &Path, name: &str, record: &MirrorRecord) -> Result<Snapshot> {
    let object = &record.object;
    object.identity.check_name(name)?;
    let extent = object.tar_fragment.history.current(root)?;
    Ok(Snapshot {
        identity: object.identity.clone().into(),
        location: location(root, &extent)?,
        revision: revision(&record.document)?,
    })
}

/// Preflight mirror identity and contents before any canonical publication.
fn prepare_mirror(canonical: Snapshot) -> Result<Option<MirrorRequest>> {
    if canonical.identity.name == ".tar-eof" {
        return Ok(None);
    }
    let root = Path::new(&canonical.location.pool);
    let path = root.join("objects/metadata").join(format!(
        "{name}.json",
        name = component(&canonical.identity.name)?
    ));
    pool_path(root, &path)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let mirror = mirror_snapshot(root, &canonical.identity.name, &read(&path)?)?;
    Ok(Some(MirrorRequest::new(canonical, mirror).context(
        "cannot repair changed object identity or contents",
    )?))
}

/// Consume canonical-to-mirror authority and refuse changed observations before updating the convenience copy.
fn repair_mirror(request: MirrorRequest) -> Result<bool> {
    let authority = request.canonical();
    let root = Path::new(&authority.location.pool);
    let name = &authority.identity.name;
    let (canonical, location) = physical::object(root, name)?;
    let current = snapshot(root, name, &canonical, &location)?;
    let path = root.join("objects/metadata").join(format!("{name}.json"));
    pool_path(root, &path)?;
    let object: MirrorRecord = read(&path)?;
    let mirror = mirror_snapshot(root, name, &object)?;
    let publication = request
        .confirm(&current, &mirror)
        .context("canonical record or mirror changed before repair")?;
    write_mirror(publication, canonical, object)
}

/// Write only the confirmed original mirror, with payload fingerprints checked against the permission.
fn write_mirror(
    publication: MirrorPublication,
    canonical: segments::FragmentRecord,
    mut mirror: MirrorRecord,
) -> Result<bool> {
    let request = publication.request();
    let authority = request.canonical();
    let root = Path::new(&authority.location.pool);
    let name = &authority.identity.name;
    ensure!(
        revision(&canonical.document)? == authority.revision
            && revision(&mirror.document)? == request.mirror().revision,
        "mirror payload differs from confirmed records"
    );
    if mirror.object.tar_fragment.document == canonical.document {
        return Ok(false);
    }

    #[derive(serde::Serialize)]
    struct MirrorUpdate<'a> {
        // Confirmed canonical fragment replacing this mirror's old placement.
        tar_fragment: &'a Value,
        // The updated object points at a segment rather than a materialized tree.
        tree_materialized: bool,
    }

    let patch = MirrorUpdate {
        tar_fragment: &canonical.document,
        tree_materialized: false,
    };
    patch_record(&mut mirror.document, patch)?;
    let path = root.join("objects/metadata").join(format!("{name}.json"));
    pool_path(root, &path)?;
    write(&path, &mirror.document, 0o644)?;
    Ok(true)
}

/// Recovery repairs only from the currently authenticated canonical record, without replaying a copy.
pub(super) fn reconcile(root: &Path, name: &str) -> Result<bool> {
    let (value, extent) = physical::object(root, name)?;
    match prepare_mirror(snapshot(root, name, &value, &extent)?)? {
        Some(request) => repair_mirror(request),
        None => Ok(false),
    }
}

/// Forward the checked map identity and complete replacement row without independently supplied coordinates.
fn refresh_entry(request: RefreshRequest) -> Result<(PathBuf, views::MapExtent)> {
    let path = PathBuf::from(request.map());
    let entry = request.apply();
    let extent = extent(&entry.location)?;
    Ok((
        path,
        views::MapExtent {
            logical_offset: entry.logical_offset,
            segment_id: extent.segment_id,
            segment_blob: extent.segment_blob,
            segment_offset: extent.segment_offset,
            length: extent.size,
            object: entry.object,
            object_sha256: extent.sha256,
        },
    ))
}

/// Refresh unpinned view placements while preserving each checked row's logical address and contents.
pub(super) fn refresh_maps(root: &Path) -> Result<Vec<PathBuf>> {
    let mut pinned = BTreeSet::new();
    for (_, reference) in records::running_refs(root)? {
        if matches!(
            reference.volume.as_str(),
            "host-retained" | "builder-persistent"
        ) {
            let path = reference
                .blob_map
                .context("retained reference lacks its blob map")?;
            pool_path(root, &path)?;
            pinned.insert(path);
        }
    }
    let mut paths = Vec::new();
    for directory in children(&root.join("views/by-closure"))? {
        pool_path(root, &directory)?;
        paths.push(directory.join("store.blob-map.json"));
    }
    for manifest in records::manifests(root)? {
        paths.push(
            manifest
                .parent()
                .context("missing generation parent")?
                .join("store.blob-map.json"),
        );
    }
    let mut refreshed = Vec::new();
    for path in paths {
        // Generation-local maps intentionally link to canonical views.
        if path.is_symlink() {
            continue;
        }
        pool_path(root, &path)?;
        if !path.try_exists()? || pinned.contains(&path) {
            continue;
        }
        let mut map: views::BlobMap = read(&path)?;
        let mut segments = BTreeMap::new();
        let mut changed = false;
        let mut verified = true;
        for item in &mut map.extents {
            let meta = segments::object_metadata(root, &item.object)?;
            if meta.try_exists()? {
                let (value, extent) = physical::object(root, &item.object)?;
                let original = Entry {
                    object: item.object.clone(),
                    logical_offset: item.logical_offset,
                    location: location(
                        root,
                        &segments::Extent {
                            segment_id: item.segment_id.clone(),
                            segment_blob: item.segment_blob.clone(),
                            segment_offset: item.segment_offset,
                            size: item.length,
                            sha256: item.object_sha256.clone(),
                        },
                    )?,
                };
                let request = RefreshRequest::new(
                    path.to_str().context("non-UTF-8 view path")?.to_owned(),
                    original,
                    snapshot(root, &item.object, &value, &extent)?,
                )
                .context("cannot refresh changed object identity or contents")?;
                let (target, replacement) = refresh_entry(request)?;
                ensure!(target == path, "refreshed entry names another view");
                changed |= (item.segment_id.as_str(), item.segment_offset)
                    != (replacement.segment_id.as_str(), replacement.segment_offset);
                *item = replacement;
            } else {
                verified = false;
            }
            // Unresolved entries keep their original placement and remain in the segment summary.
            let blob = segments::blob(root, &item.segment_id)?;
            ensure!(item.segment_blob == blob, "view blob identity mismatch");
            let meta = segments::SegmentHeader::load(root, &item.segment_id)?;
            segments.insert(
                item.segment_id.clone(),
                views::MapSegment {
                    id: item.segment_id.clone(),
                    blob,
                    size: fs::metadata(&item.segment_blob)?.len(),
                    status: meta.status,
                    extensions: Default::default(),
                },
            );
        }
        let new_segments: Vec<_> = segments.into_values().collect();
        changed |= map.segments.as_deref() != Some(new_segments.as_slice());
        if changed {
            map.segment_count = Some(new_segments.len());
            map.segments = Some(new_segments);
            map.refreshed_at = Some(now());
            write(&path, &map, 0o444)?;
            refreshed.push(path.clone());
        }
        // Every replacement row above passed the relocation identity gate.
        // Reissue even after an interrupted publication whose map is already current.
        if verified {
            map.certify(&path)?;
        }
    }
    Ok(refreshed)
}

#[cfg(test)]
mod tests;
