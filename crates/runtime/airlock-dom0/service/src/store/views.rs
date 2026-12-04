//! EROFS indexes describe a logical tar stream backed by immutable pool extents.
//! Device-mapper exposes that stream without copying package bytes into each VM.

use super::{
    fs::*,
    records,
    records::manifest::{StoreView, ViewObservations},
    runtime, segments,
};
use airlock_deployment_core::retention::runtime::{Context as ReleaseContext, Phase, Presence};
use airlock_machine_core::model::StoreMode;
use airlock_nix_core::{
    artifact::cache::{self, LogicalExtent, LogicalLayout},
    identity::{ClosureHash, FileHash},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

/// One contiguous part of the logical tar stream, bound to admitted object bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct MapExtent {
    /// Byte address in the virtual external-data device.
    pub(super) logical_offset: u64,
    /// Segment supplying this range.
    pub(super) segment_id: String,
    /// Pool-owned backing file, checked against the segment identity before use.
    pub(super) segment_blob: PathBuf,
    /// Starting byte address in the physical segment.
    pub(super) segment_offset: u64,
    /// Number of contiguous bytes exposed at the logical address.
    pub(super) length: u64,
    /// Nix basename, or the shared tar terminator marker.
    pub(super) object: String,
    /// Digest of this object's tar fragment.
    pub(super) object_sha256: String,
}

/// Segment metadata recorded beside the addressable extent rows.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub(super) struct MapSegment {
    /// Stable pool segment identity.
    pub(super) id: String,
    /// Backing file for this segment.
    pub(super) blob: PathBuf,
    /// Backing file length at the time of observation.
    pub(super) size: u64,
    /// Whether append operations remain possible.
    pub(super) status: segments::SegmentStatus,
    /// Layout-specific information retained with the segment record.
    #[serde(flatten)]
    pub(super) extensions: BTreeMap<String, Value>,
}

/// Physical placement and metadata published together for an EROFS view.
#[derive(Deserialize, Serialize)]
pub(super) struct BlobMap {
    /// Physical locations in logical tar order.
    pub(super) extents: Vec<MapExtent>,
    /// Distinct backing segments at publication, absent in legacy maps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) segments: Option<Vec<MapSegment>>,
    /// Count of backing segment records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) segment_count: Option<usize>,
    /// Timestamp of the latest relocation refresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) refreshed_at: Option<String>,
    /// Obsolete single-blob layouts are not supported.
    #[serde(
        rename = "central_blob",
        default,
        deserialize_with = "reject_central_blob",
        skip_serializing
    )]
    _legacy_blob: (),
    /// Logical view metadata retained unchanged during physical relocation.
    #[serde(flatten)]
    details: MapDetails,
    /// Additional fields carried through relocation.
    #[serde(flatten)]
    extensions: BTreeMap<String, Value>,
}

/// Canonical logical map fields shared by publication and relocation.
#[derive(Deserialize, Serialize)]
struct MapDetails {
    /// Format of an EROFS view's external-data map.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    schema: Option<Option<String>>,
    /// Closure whose fragments occupy the logical tar stream.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    closure_hash: Option<Option<ClosureHash>>,
    /// Filesystem exposed by the accompanying index.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    filesystem: Option<Option<String>>,
    /// Backend that presents the indexed tar stream.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    view_backend: Option<Option<String>>,
    /// Encoding of the external data addressed by the index.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    external_data_format: Option<Option<String>>,
    /// Canonical metadata image.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    metadata_image: Option<Option<PathBuf>>,
    /// Whole logical data size, including the shared trailer fragment.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    logical_size: Option<Option<u64>>,
    /// Number of package objects preceding the trailer.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    object_count: Option<Option<usize>>,
    /// Tar stream bytes excluding the trailer.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    object_data_bytes: Option<Option<u64>>,
    /// Package objects in exact logical stream order.
    #[serde(
        default,
        deserialize_with = "super::records::manifest::present",
        skip_serializing_if = "Option::is_none"
    )]
    objects: Option<Option<Vec<String>>>,
}

impl BlobMap {
    /// Resolve the typed logical layout used by cache identity and retention.
    fn logical_layout(&self) -> Result<LogicalLayout> {
        Ok(LogicalLayout {
            logical_size: self
                .details
                .logical_size
                .flatten()
                .context("missing logical map size")?,
            extents: self
                .extents
                .iter()
                .map(|row| {
                    Ok(LogicalExtent {
                        object: row.object.clone(),
                        object_sha256: row.object_sha256.parse()?,
                        logical_offset: row.logical_offset,
                        length: row.length,
                    })
                })
                .collect::<Result<_>>()?,
        })
    }

    /// Record the content and placement identities after checking this map for publication.
    pub(super) fn certify(&self, path: &Path) -> Result<()> {
        save_admission(
            path,
            &ViewAdmission {
                schema: ViewAdmissionSchema::V1,
                layout_sha256: cache::layout_hash(&self.logical_layout()?)?.parse()?,
                placement_sha256: placement_hash_for_rows(&self.extents)?,
            },
        )
    }
}

#[derive(Deserialize)]
pub(super) struct MapRows {
    /// Addressed physical extents, in logical tar order.
    pub(super) extents: Vec<MapExtent>,
    /// Deprecated backing form that cannot be used as a segmented view.
    #[serde(
        rename = "central_blob",
        default,
        deserialize_with = "reject_central_blob"
    )]
    _legacy_blob: (),
}

fn reject_central_blob<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom("unsupported single-blob map"))
}

#[derive(Deserialize)]
pub(super) struct MapGeometry {
    /// Size the complete ordered extents must cover.
    logical_size: u64,
    /// Extent layout shared with reference and relocation readers.
    #[serde(flatten)]
    rows: MapRows,
}

pub(super) fn extents(map: &Value) -> Result<Vec<MapExtent>> {
    Ok(MapRows::deserialize(map)?.extents)
}

/// Project the retained map to the same logical layout used by the build cache.
fn layout_hash(map: &Value) -> Result<String> {
    cache::layout_hash(&LogicalLayout::deserialize(map)?)
}

impl MapRows {
    /// Project physical pins from the recorded extent order.
    pub(super) fn references(
        &self,
        source: &str,
    ) -> Result<Vec<super::records::running::SegmentReference>> {
        references_for_rows(&self.extents, source)
    }
}

impl MapGeometry {
    /// Translate installed host backing paths to their physical pool prefix.
    pub(super) fn relocate_backings(&mut self, old: &str, new: &str) -> Result<()> {
        for item in &mut self.rows.extents {
            let path = item.segment_blob.to_str().context("invalid backing path")?;
            if let Some(suffix) = path.strip_prefix(old)
                && (suffix.is_empty() || suffix.starts_with('/'))
            {
                item.segment_blob = PathBuf::from(format!("{new}{suffix}"));
            }
        }
        Ok(())
    }

    /// Attach the decoded geometry after checking its backing identities and bounds.
    pub(super) fn attach(&self, root: &Path, name: &str) -> Result<AttachedMap> {
        attach_geometry(root, name, self.logical_size, &self.rows.extents)
    }

    /// Project the same physical pins used by retention.
    pub(super) fn references(
        &self,
        source: &str,
    ) -> Result<Vec<super::records::running::SegmentReference>> {
        self.rows.references(source)
    }
}

fn references_for_rows(
    rows: &[MapExtent],
    source: &str,
) -> Result<Vec<super::records::running::SegmentReference>> {
    rows.iter()
        .map(|item| {
            segments::segment_id(&item.segment_id)?;
            Ok(super::records::running::SegmentReference {
                segment_id: item.segment_id.clone(),
                source: Some(source.into()),
                entry: Some(item.object.clone()),
                offset: item.segment_offset,
                length: item.length,
                logical_offset: Some(item.logical_offset),
                extra: serde_json::Map::new(),
            })
        })
        .collect()
}

/// Canonical files required to authenticate an attached view.
#[derive(Deserialize, Serialize)]
pub(in crate::store) struct ViewBinding {
    /// Map located in the canonical closure directory rather than its generation symlink.
    pub(in crate::store) canonical_blob_map: PathBuf,
    /// Canonical metadata image, required for attachment but optional in older retention records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::store) canonical_metadata_image: Option<PathBuf>,
    /// Measurement stored by the view publisher, required before attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    integrity: Option<ViewIntegrity>,
}

/// Exact content observations bound to the map and its metadata image.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct ViewIntegrity {
    /// SHA-256 of the EROFS metadata image.
    metadata_sha256: FileHash,
    /// SHA-256 of the canonical logical tar layout.
    layout_sha256: FileHash,
}

impl ViewIntegrity {
    /// Measure the metadata bytes and the mount-independent layout.
    fn measure(metadata: &Path, map: &Value) -> Result<Self> {
        Ok(Self {
            metadata_sha256: hash(metadata)?.parse()?,
            layout_sha256: layout_hash(map)?.parse()?,
        })
    }
}

#[cfg(test)]
fn integrity(store: &Value) -> Result<Value> {
    let view = ViewBinding::deserialize(store)?;
    let metadata = view
        .canonical_metadata_image
        .context("missing metadata image")?;
    let map = read(&view.canonical_blob_map)?;
    Ok(serde_json::to_value(ViewIntegrity::measure(
        &metadata, &map,
    )?)?)
}

/// One index produced during this image command, before VM-specific builder metadata is injected.
#[derive(Clone)]
struct ImageIndex {
    // Immutable metadata image; each consuming closure receives its own copy.
    path: PathBuf,
    // Expected contents, checked again before reusing the saved image.
    sha256: String,
}

thread_local! {
    static IMAGE_INDEXES: std::cell::RefCell<Option<BTreeMap<String, ImageIndex>>> = const { std::cell::RefCell::new(None) };
}

/// Share only indexes created inside one reproducible preparation command, never a previous invocation.
pub(super) fn with_image_indexes<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Reset(
        // Restore a surrounding context on normal return, failure or unwinding.
        Option<BTreeMap<String, ImageIndex>>,
    );

    impl Drop for Reset {
        fn drop(&mut self) {
            IMAGE_INDEXES.set(self.0.take());
        }
    }

    let _reset = Reset(IMAGE_INDEXES.replace(Some(BTreeMap::new())));
    operation()
}

/// Reuse exact logical contents only after checking that the source index has not changed.
fn reuse_image_index(key: &str, destination: &Path) -> Result<bool> {
    let cached = IMAGE_INDEXES
        .with_borrow(|scope| scope.as_ref().and_then(|indexes| indexes.get(key)).cloned());
    let Some(cached) = cached else {
        return Ok(false);
    };
    ensure!(
        hash(&cached.path)? == cached.sha256,
        "shared image index checksum mismatch"
    );
    fs::copy(&cached.path, destination)?;
    ensure!(
        hash(destination)? == cached.sha256,
        "shared image index changed during reuse"
    );
    Ok(true)
}

/// Remember a completed common index; the logical-layout key also determines its reproducible UUID.
fn remember_image_index(key: String, path: &Path) -> Result<()> {
    let index = ImageIndex {
        path: path.to_owned(),
        sha256: hash(path)?,
    };
    IMAGE_INDEXES.with_borrow_mut(|scope| {
        if let Some(indexes) = scope {
            indexes.insert(key, index);
        }
    });
    Ok(())
}

/// A committed view whose geometry was decoded and checked against its backing files.
pub(super) struct VerifiedMap {
    /// Typed map observations forwarded with the runtime reference.
    labels: MapLabels,
    /// Checked extent order, coordinates and logical device size.
    geometry: MapGeometry,
}

impl VerifiedMap {
    /// Project physical pins without decoding the checked map a second time.
    pub(super) fn references(
        &self,
        source: &str,
    ) -> Result<Vec<super::records::running::SegmentReference>> {
        references_for_rows(&self.geometry.rows.extents, source)
    }
}

/// Check a committed view's content binding and current backing without reopening
/// package admission records or build-only file indexes. Admission and relocation
/// validate those records before publishing the checksums recorded by the generation.
fn checked_map(root: &Path, view: &ViewBinding) -> Result<(VerifiedMap, ViewIntegrity)> {
    let metadata = view
        .canonical_metadata_image
        .as_deref()
        .context("missing metadata image")?;
    for path in [metadata, view.canonical_blob_map.as_path()] {
        pool_path(root, path)?;
    }
    let map: Value = read(&view.canonical_blob_map)?;
    let measured = ViewIntegrity::measure(metadata, &map)?;
    ensure!(
        view.integrity.as_ref() == Some(&measured),
        "retained view checksum mismatch"
    );
    let mut backing = BTreeMap::new();
    let mut logical = 0;
    let geometry = MapGeometry::deserialize(&map)?;
    for item in &geometry.rows.extents {
        let (path, size) = match backing.entry(item.segment_id.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let path = segments::blob(root, &item.segment_id)?;
                let metadata = fs::metadata(&path)?;
                ensure!(metadata.is_file(), "retained backing is not a regular file");
                entry.insert((path, metadata.len()))
            }
        };
        ensure!(
            *path == item.segment_blob,
            "retained backing identity mismatch"
        );
        ensure!(
            item.logical_offset == logical
                && item.length > 0
                && item
                    .segment_offset
                    .checked_add(item.length)
                    .is_some_and(|end| end <= *size),
            "retained backing is truncated or non-contiguous"
        );
        logical = logical
            .checked_add(item.length)
            .context("logical extent overflow")?;
    }
    ensure!(
        logical == geometry.logical_size,
        "view logical length mismatch"
    );
    Ok((
        VerifiedMap {
            labels: MapLabels::deserialize(&map)?,
            geometry,
        },
        measured,
    ))
}

/// Bind placement independently of the physical pool mountpoint. Unlike the
/// logical layout hash, this includes segment identities and physical offsets.
fn placement_hash(map: &Value) -> Result<FileHash> {
    placement_hash_for_rows(&extents(map)?)
}

fn placement_hash_for_rows(rows: &[MapExtent]) -> Result<FileHash> {
    use sha2::{Digest, Sha256};

    let rows: Vec<_> = rows
        .iter()
        .map(|item| {
            (
                &item.object,
                &item.object_sha256,
                item.logical_offset,
                item.length,
                &item.segment_id,
                item.segment_offset,
            )
        })
        .collect();
    Ok(hex(&Sha256::digest(serde_json::to_vec(&rows)?)).parse()?)
}

/// Version of the durable view admission evidence.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
enum ViewAdmissionSchema {
    /// Receipt issued after measuring and checking an object map's placement.
    #[serde(rename = "airlock.closure-store.view-admission.v1")]
    V1,
}

/// Checked layout and backing placement of one canonical object map.
#[derive(Deserialize, PartialEq, Eq, Serialize)]
struct ViewAdmission {
    /// Accepted evidence format.
    schema: ViewAdmissionSchema,
    /// Layout identity also measured from the retained view.
    layout_sha256: FileHash,
    /// Physical segment identities and offsets used for this layout.
    placement_sha256: FileHash,
}

/// Root-owned admission evidence travels with its canonical view and is reclaimed with it.
pub(super) fn admission_path(map: &Path) -> PathBuf {
    map.with_extension("admission.json")
}

/// Publish only after object admission or checked relocation has validated every row.
/// Atomic publication fails closed after interruption: a changed map cannot use an old receipt.
pub(super) fn certify_map(path: &Path, map: &Value) -> Result<()> {
    let receipt = ViewAdmission {
        schema: ViewAdmissionSchema::V1,
        layout_sha256: layout_hash(map)?.parse()?,
        placement_sha256: placement_hash(map)?,
    };
    save_admission(path, &receipt)
}

fn save_admission(path: &Path, receipt: &ViewAdmission) -> Result<()> {
    let path = admission_path(path);
    // Recovery and no-op maintenance preserve already published evidence.
    if !path.is_symlink()
        && path.try_exists()?
        && read::<ViewAdmission>(&path).is_ok_and(|old| &old == receipt)
    {
        return Ok(());
    }
    write(&path, receipt, 0o444)
}

/// Reuse admission evidence while checking the selected generation and actual backing.
/// No package records, package payloads or build indexes are opened at VM startup.
pub(super) fn verified_attachment(root: &Path, view: &ViewBinding) -> Result<VerifiedMap> {
    let (map, measured) = checked_map(root, view)?;
    let path = admission_path(&view.canonical_blob_map);
    pool_path(root, &path)?;
    let admitted: ViewAdmission = read(&path)?;
    ensure!(
        admitted.layout_sha256 == measured.layout_sha256
            && admitted.placement_sha256 == placement_hash_for_rows(&map.geometry.rows.extents)?,
        "view admission does not match retained placement"
    );
    Ok(map)
}

/// Authenticate a newly assembled view against already admitted object identities.
/// Unchanged package payloads are reused; only their small extent records are read.
pub(super) fn verify(root: &Path, binding: &ViewBinding) -> Result<Vec<MapExtent>> {
    let (map, _) = checked_map(root, binding)?;
    let extents = map.geometry.rows.extents;
    for item in &extents {
        let fragment: segments::FragmentRecord =
            read(&segments::object_metadata(root, &item.object)?)?;
        ensure!(
            fragment.owner.name()? == item.object,
            "fragment owner identity mismatch"
        );
        ensure!(
            fragment
                .history
                .extents()
                .any(|location| location.segment_id == item.segment_id
                    && location.segment_offset == item.segment_offset
                    && location.size == item.length
                    && location.sha256 == item.object_sha256),
            "view extent differs from admitted object"
        );
    }
    Ok(extents)
}

fn reconstruct(root: &Path, size: u64, rows: &[MapExtent], target: &Path) -> Result<()> {
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(target)?;
    for item in rows {
        let path = segments::blob(root, &item.segment_id)?;
        ensure!(path == item.segment_blob, "backing identity mismatch");
        let mut source = File::open(path)?;
        source.seek(SeekFrom::Start(item.segment_offset))?;
        output.seek(SeekFrom::Start(item.logical_offset))?;
        ensure!(
            std::io::copy(&mut source.take(item.length), &mut output)? == item.length,
            "truncated view extent"
        );
    }
    output.set_len(size)?;
    output.sync_all()?;
    Ok(())
}

pub(super) fn dm_name(domain: &str, generation: u64, closure: &str) -> String {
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

fn dm_presence(name: &str) -> Result<Presence> {
    let presence = runtime::observe(name).presence();
    ensure!(
        presence != Presence::Unknown,
        "unknown mapper presence: {name}"
    );
    Ok(presence)
}

pub(super) fn detach(name: &str, deferred: bool) -> Result<bool> {
    if dm_presence(name)? == Presence::Absent {
        return Ok(false);
    }
    let mut args = vec!["remove"];
    if deferred {
        args.push("--deferred");
    }
    args.push(name);
    command(&tool("dmsetup", "AIRLOCK_DMSETUP"), &args, None)?;
    Ok(true)
}

#[derive(Serialize)]
struct AttachedSegment {
    /// Physical segment that supplied the loop backing.
    id: String,
    /// Checked backing path inside the selected pool.
    blob: PathBuf,
    /// Kernel loop device associated with that backing path.
    #[serde(rename = "loop")]
    device: String,
}

/// Mapped view and its actual loop and device-mapper devices.
pub(super) struct AttachedMap {
    /// Segment to loop-device associations, used in attachment diagnostics.
    segments: Vec<AttachedSegment>,
    /// Device-mapper node supplied to the EROFS mount.
    pub device: String,
}

fn attach_geometry(root: &Path, name: &str, size: u64, items: &[MapExtent]) -> Result<AttachedMap> {
    let mut backings = BTreeMap::new();
    let mut logical = 0;
    for item in items {
        ensure!(
            item.logical_offset == logical
                && item.length > 0
                && [item.logical_offset, item.length, item.segment_offset]
                    .iter()
                    .all(|n| n % 512 == 0),
            "invalid device mapper extent"
        );
        logical = logical
            .checked_add(item.length)
            .context("logical size overflow")?;
        let path = segments::blob(root, &item.segment_id)?;
        ensure!(path == item.segment_blob, "blob map backing escapes pool");
        backings.insert(item.segment_id.clone(), path);
    }
    ensure!(logical == size, "blob map size mismatch");

    let mut devices = BTreeMap::new();
    let mut results = Vec::new();
    let losetup = tool("losetup", "AIRLOCK_LOSETUP");
    for (id, path) in backings {
        pool_path(root, &path)?;
        let path_text = path.to_str().context("invalid backing path")?;
        let existing = command(
            &losetup,
            &["-j", path_text, "--output", "NAME", "--noheadings"],
            None,
        )?;
        let device = if let Some(device) = existing
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
        {
            command(&losetup, &["-c", device], None)?;
            device.to_owned()
        } else {
            command(
                &losetup,
                &["--find", "--show", "--read-only", path_text],
                None,
            )?
            .trim()
            .to_owned()
        };
        ensure!(device.starts_with("/dev/loop"), "invalid loop device");
        results.push(AttachedSegment {
            id: id.clone(),
            blob: path,
            device: device.clone(),
        });
        devices.insert(id, device);
    }

    let mut table = String::new();
    for item in items {
        table.push_str(&format!(
            "{logical} {length} linear {device} {offset}\n",
            logical = item.logical_offset / 512,
            length = item.length / 512,
            device = devices.get(&item.segment_id).context("missing device")?,
            offset = item.segment_offset / 512,
        ));
    }

    let dmsetup = tool("dmsetup", "AIRLOCK_DMSETUP");
    if dm_presence(name)? == Presence::Absent {
        atomic(
            &root.join("runtime").join(format!("{name}.table")),
            table.as_bytes(),
            0o400,
        )?;
        failpoint("mapper-before-create")?;
        command(&dmsetup, &["-r", "create", name], Some(table.as_bytes()))?;
        failpoint("mapper-after-create")?;
    }

    command(&dmsetup, &["mknodes", name], None)?;
    Ok(AttachedMap {
        segments: results,
        device: format!("/dev/mapper/{name}"),
    })
}

/// Descriptive map fields copied to runtime receipts without becoming physical pins.
#[derive(Deserialize, Serialize)]
struct MapLabels {
    /// Closure associated with the source map.
    closure_hash: Option<ClosureHash>,
    /// Segment observations from the map.
    segments: Option<Vec<MapSegment>>,
}

/// Geometry and diagnostic labels needed when retaining a retiring mapper reference.
#[derive(Deserialize)]
struct RuntimeMap {
    /// Ordered extents used to compute protection.
    #[serde(flatten)]
    rows: MapRows,
    /// Informational source labels.
    #[serde(flatten)]
    labels: MapLabels,
}

fn runtime_reference(
    root: &Path,
    name: &str,
    domain: &str,
    generation: u64,
    path: &Path,
    map: &RuntimeMap,
    status: Phase,
) -> Result<()> {
    runtime_reference_for_rows(
        root, name, domain, generation, path, (&map.labels, &map.rows.extents), status,
    )
}

fn runtime_reference_for_rows(
    root: &Path,
    name: &str,
    domain: &str,
    generation: u64,
    path: &Path,
    (labels, rows): (&MapLabels, &[MapExtent]),
    status: Phase,
) -> Result<()> {
    #[derive(Serialize)]
    struct WrittenReference<'a> {
        /// Required lifecycle and pins read by storage maintenance.
        #[serde(flatten)]
        reference: runtime::Reference,
        /// Guest or temporary index build that created the mapping.
        domain: &'a str,
        /// Guest generation, or zero for a temporary index build.
        generation: u64,
        /// Conventional path to the kernel device node.
        device: String,
        /// Source map used to construct the kernel mapping.
        blob_map: &'a Path,
        /// Labels copied from the map for diagnostics.
        #[serde(flatten)]
        labels: &'a MapLabels,
        /// Time of the latest recorded lifecycle transition.
        updated_at: String,
    }

    let pins = references_for_rows(rows, &format!("runtime:{name}"))?;
    write(
        &root
            .join("runtime")
            .join(format!("{}.json", component(name)?)),
        &WrittenReference {
            reference: runtime::Reference::new(name, status, pins)?,
            domain,
            generation,
            device: format!("/dev/mapper/{name}"),
            blob_map: path,
            labels,
            updated_at: now(),
        },
        0o644,
    )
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

impl<'a> MapperReceipt<'a> {
    fn new(root: &'a Path, domain: &'a str, generation: u64, closure: &ClosureHash) -> Self {
        let dm_name = dm_name(domain, generation, closure.as_str());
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
pub(super) struct Attachment<'a> {
    // Attach command response protocol.
    schema: &'static str,
    // Attached generation and mapper identity.
    #[serde(flatten)]
    mapper: MapperReceipt<'a>,
    // Loop devices backing the mapper, in segment order.
    loops: Vec<String>,
    // Physical pool files that must never be exposed to the guest directly.
    pub(super) backing_paths: Vec<PathBuf>,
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
    pub(super) fn device(&self) -> &Path {
        &self.mapper.device
    }
}

/// Mapper removal and pin outcome for a durable view.
#[derive(Serialize)]
pub(super) struct Detachment<'a> {
    // Detach command response protocol.
    schema: &'static str,
    // Generation and mapper requested for removal.
    #[serde(flatten)]
    mapper: MapperReceipt<'a>,
    // The kernel accepted removal, which can still be deferred.
    removed: bool,
    // Complete inventory confirmed absence and the existing pin was removed.
    runtime_ref_removed: bool,
}

pub(super) fn attach<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
) -> Result<Attachment<'a>> {
    let store = records::load_generation(root, domain, generation)?.store;
    let closure = store
        .closure_hash
        .context("missing view closure identity")?;
    let mut mapper = MapperReceipt::new(root, domain, generation, &closure);
    let map = verified_attachment(root, &store.binding)?;
    let path = store.binding.canonical_blob_map;

    runtime_reference_for_rows(
        root,
        &mapper.dm_name,
        domain,
        generation,
        &path,
        (&map.labels, &map.geometry.rows.extents),
        Phase::Preparing,
    )?;
    let view = map.geometry.attach(root, &mapper.dm_name)?;
    mapper.device = PathBuf::from(view.device);
    runtime_reference_for_rows(
        root,
        &mapper.dm_name,
        domain,
        generation,
        &path,
        (&map.labels, &map.geometry.rows.extents),
        Phase::Active,
    )?;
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
        view_backend: "erofs-objectmap",
    })
}

pub(super) fn detach_generation<'a>(
    root: &'a Path,
    domain: &'a str,
    generation: u64,
) -> Result<Detachment<'a>> {
    let store = records::load_generation(root, domain, generation)?.store;
    let closure = store
        .closure_hash
        .context("missing view closure identity")?;
    let mapper = MapperReceipt::new(root, domain, generation, &closure);
    let name = &mapper.dm_name;
    let path = store.binding.canonical_blob_map;
    let map: RuntimeMap = read(&path)?;
    let reference = root.join("runtime").join(format!("{name}.json"));

    let removed = detach(name, true)?;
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
    let runtime_ref_removed = request.is_some() && reference.try_exists()?;
    if let Some(request) = request {
        runtime::release(request)?;
    } else {
        runtime_reference(root, name, domain, generation, &path, &map, Phase::Retiring)?;
    }
    Ok(Detachment {
        schema: "airlock.closure-store.detach.v1",
        mapper,
        removed,
        runtime_ref_removed,
    })
}

/// A frozen closure and optional predecessor used to assemble one exact EROFS view.
pub(super) struct ViewRequest<'a> {
    /// Pool containing the canonical immutable fragments.
    pub(super) root: &'a Path,
    /// New generation directory receiving links to the canonical view.
    pub(super) generation_dir: &'a Path,
    /// Sorted complete set of logical Nix store roots.
    pub(super) paths: &'a [String],
    /// Digest binding system, root, kernel and store roots.
    pub(super) closure: &'a str,
    /// Admission transaction that owns newly appended bytes.
    pub(super) transaction: &'a str,
    /// Rollover limit for ordinary object segments.
    pub(super) target: u64,
    /// Previously admitted objects whose payload bytes need not be reread.
    pub(super) trusted: &'a BTreeSet<String>,
    /// Prior view to authenticate before replacing it; cached file metadata is independent of membership.
    pub(super) previous: Option<&'a ViewBinding>,
    /// Source identity recorded by release admission and loaded by guest configuration.
    pub(super) source: &'a str,
    /// Guest's metadata frontend device.
    pub(super) device: &'a str,
    /// Guest's package-data frontend device.
    pub(super) blob_device: &'a str,
    /// Guest's immutable store mountpoint.
    pub(super) mountpoint: &'a str,
}

/// Preparation measurements shared by local admission and artifact transfer reports.
#[derive(Default, Deserialize, Serialize)]
pub(super) struct IndexPreparation {
    // Object headers reused from checked cached indexes.
    index_reused_objects: usize,
    // Object headers assembled for the first time.
    index_new_objects: usize,
    // Wall time spent assembling an index when the view did not already exist.
    index_build_seconds: f64,
}

/// Canonical storage view and the accounting for this materialization request.
pub(super) struct MaterializedView {
    /// Store record used directly by the generation writer and loader.
    pub(super) store: StoreView,
    /// Whether this request assembled any new view files.
    pub(super) created: bool,
    /// Index construction measurements for diagnostic reports.
    pub(super) preparation: IndexPreparation,
}

#[derive(Deserialize, Serialize)]
enum ViewSchema {
    /// Immutable EROFS metadata with extents into an external tar stream.
    #[serde(rename = "airlock.closure-store.view-erofs-objectmap.v1")]
    V1,
}

/// Manifest kept beside the canonical files and shared by their publisher and reuse path.
#[derive(Deserialize, Serialize)]
struct CanonicalView {
    // Published view format.
    schema: ViewSchema,
    // Complete closure whose objects the view exposes.
    closure_hash: ClosureHash,
    // Filesystem read by the guest kernel.
    filesystem: String,
    // Adapter used to read metadata and external file data.
    view_backend: String,
    // Layout of the backing byte stream.
    external_data_format: String,
    // Canonical EROFS metadata file shared by equivalent generations.
    metadata_image: PathBuf,
    // Canonical address map providing external package bytes.
    blob_map: PathBuf,
    // Complete list of retained object names.
    object_refs: PathBuf,
    // Number of indexed objects, excluding the tar trailer.
    object_count: usize,
    // Total size of indexed object bytes, excluding the tar trailer.
    object_data_bytes: u64,
    // Whether the view is immutable.
    read_only: bool,
    // Whether the metadata image embeds every package rather than referencing the data map.
    image_contains_materialized_store_copy: bool,
    // Number of predecessor index layers needed to reconstruct the view.
    index_depth: u64,
}

// A temporary kernel mapping also needs a durable pin: process termination can
// leave the mapping alive after the admission lock has been released.
struct IndexMapping<'a> {
    // Pool retaining all extents until the mapper has disappeared.
    root: &'a Path,
    // Unique build mapper identity shared with its runtime reference.
    name: &'a str,
    // Failed cleanup must leave the durable reference available for recovery.
    active: bool,
}

impl<'a> IndexMapping<'a> {
    fn new(
        root: &'a Path,
        name: &'a str,
        map_path: &Path,
        labels: &MapLabels,
        rows: &[MapExtent],
    ) -> Result<Self> {
        runtime_reference_for_rows(
            root,
            name,
            "index-build",
            0,
            map_path,
            (labels, rows),
            Phase::Preparing,
        )?;
        Ok(Self {
            root,
            name,
            active: true,
        })
    }

    fn release(&mut self) -> Result<()> {
        if self.active {
            detach(self.name, false)?;
            let request = runtime::observe(self.name)
                .release(
                    self.root
                        .to_str()
                        .context("non-UTF-8 pool path")?
                        .to_owned(),
                    Phase::Retiring,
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
            self.active = false;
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

pub(super) fn materialize(request: ViewRequest<'_>) -> Result<MaterializedView> {
    let ViewRequest {
        root,
        generation_dir,
        paths,
        closure,
        transaction,
        target,
        trusted,
        previous,
        source,
        device,
        blob_device,
        mountpoint,
    } = request;
    let identity: ClosureHash = closure.parse()?;
    let store_paths = paths
        .iter()
        .map(|path| path.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let directory = root.join("views/by-closure").join(identity.as_str());
    mkdir_all(&directory)?;
    let metadata = directory.join("store.erofs");
    let blob_path = directory.join("store.blob-map.json");
    let object_refs = directory.join("object-refs");
    let view_manifest = directory.join("manifest.json");

    let mut created = false;
    let mut preparation = IndexPreparation::default();
    if !metadata.is_file()
        || !blob_path.is_file()
        || !object_refs.is_file()
        || !view_manifest.is_file()
    {
        let depth = 0;
        if let Some(previous) = previous.filter(|_| !image_build()) {
            verified_attachment(root, previous)?;
        }
        let order: Vec<_> = paths
            .iter()
            .map(|path| entry(path).map(str::to_owned))
            .collect::<Result<_>>()?;
        // Finish the only append before taking per-segment snapshots. The caller
        // holds pool exclusion throughout assembly, so these observations stay valid.
        let eof = segments::eof(root, transaction, target)?;
        let mut reused = 0;
        let mut items = Vec::new();
        let mut segments = BTreeMap::new();
        let mut logical = 0u64;
        super::progress::detail("Assembling object map");
        let mut mapping = airlock_nix_core::runtime::progress::Span::start("assembling_object_map");
        for name in order
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(".tar-eof"))
        {
            let fragment;
            let record = if name == ".tar-eof" {
                &eof
            } else {
                fragment =
                    read::<segments::FragmentRecord>(&segments::object_metadata(root, name)?)?;
                &fragment
            };
            let extent =
                record.extent(root, name, !trusted.contains(&format!("/nix/store/{name}")))?;
            ensure!(
                extent.size % 512 == 0 && extent.segment_offset % 512 == 0,
                "object extent not tar aligned"
            );
            if let std::collections::btree_map::Entry::Vacant(slot) =
                segments.entry(extent.segment_id.clone())
            {
                let segment_meta = segments::SegmentHeader::load(root, &extent.segment_id)?;
                slot.insert(MapSegment {
                    id: extent.segment_id.clone(),
                    blob: extent.segment_blob.clone(),
                    size: fs::metadata(&extent.segment_blob)?.len(),
                    status: segment_meta.status,
                    extensions: BTreeMap::new(),
                });
            }
            items.push(MapExtent {
                logical_offset: logical,
                segment_id: extent.segment_id,
                segment_blob: extent.segment_blob,
                segment_offset: extent.segment_offset,
                length: extent.size,
                object: name.to_owned(),
                object_sha256: extent.sha256,
            });
            logical = logical
                .checked_add(extent.size)
                .context("logical size overflow")?;
            let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
            metrics.objects_completed = Some(items.len() as u64);
            metrics.objects_total = Some((order.len() + 1) as u64);
            metrics.segments_read = Some(segments.len() as u64);
            mapping.update(metrics);
        }

        mapping.complete();

        let placements = BlobMap {
            extents: items,
            segment_count: Some(segments.len()),
            segments: Some(segments.into_values().collect()),
            refreshed_at: None,
            _legacy_blob: (),
            details: MapDetails {
                schema: Some(Some("airlock.closure-store.blob-map.v1".into())),
                closure_hash: Some(Some(identity.clone())),
                filesystem: Some(Some("erofs".into())),
                view_backend: Some(Some("erofs-objectmap".into())),
                external_data_format: Some(Some("posix-tar-index".into())),
                metadata_image: Some(Some(metadata.clone())),
                logical_size: Some(Some(logical)),
                object_count: Some(Some(order.len())),
                object_data_bytes: Some(Some(logical - 1024)),
                objects: Some(Some(order.clone())),
            },
            extensions: Default::default(),
        };
        // Host receipts hash the file bytes, so retain the established sorted encoding.
        let map = serde_json::to_value(&placements)?;
        let temporary_metadata = tempfile::NamedTempFile::new_in(&directory)?;
        let started = std::time::Instant::now();
        // A VM's system/generation identify its manifest, but do not alter these EROFS bytes.
        let image_key = image_build()
            .then(|| cache::layout_hash(&placements.logical_layout()?))
            .transpose()?;
        let shared = match &image_key {
            Some(key) => {
                super::image_cache::index(key, temporary_metadata.path())?
                    || reuse_image_index(key, temporary_metadata.path())?
            }
            None => false,
        };
        if shared {
            super::progress::detail("Reusing verified shared EROFS index");
        } else if !image_build() {
            // Reassemble only file metadata. The external data map contains
            // exactly this closure, including after replacements and removals.
            // Cached headers avoid rereading unchanged package fragments and
            // building temporary loop/device-mapper devices for index input.
            let mut source = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
            {
                let mut archive = tar::Builder::new(std::io::BufWriter::new(source.as_file_mut()));
                let mut indexing =
                    airlock_nix_core::runtime::progress::Span::start("assembling_file_index");
                for (completed, item) in placements.extents.iter().enumerate() {
                    let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
                    metrics.objects_completed = Some(completed as u64);
                    metrics.objects_total = Some(order.len() as u64);
                    metrics.indexes_reused = Some(reused as u64);
                    indexing.update(metrics);
                    if item.object == ".tar-eof" {
                        continue;
                    }
                    let entries = segments::index(root, &item.object)?;
                    reused += 1;
                    airlock_nix_core::artifact::fragment::append_index(
                        &mut archive,
                        &entries,
                        &item.object,
                        item.logical_offset,
                        item.length,
                    )?;
                }
                archive.into_inner()?.flush()?;
                let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
                metrics.objects_completed = Some(order.len() as u64);
                metrics.objects_total = Some(order.len() as u64);
                metrics.indexes_reused = Some(reused as u64);
                indexing.update(metrics);
                indexing.complete();
            }
            command(
                &tool("mkfs.erofs", "AIRLOCK_MKFS_EROFS"),
                &[
                    "--quiet",
                    "--tar=ddtaridx",
                    temporary_metadata
                        .path()
                        .to_str()
                        .context("invalid metadata path")?,
                    source
                        .path()
                        .to_str()
                        .context("invalid index source path")?,
                ],
                None,
            )?;
        } else {
            let mut temporary = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
            let source_mode = std::env::var("AIRLOCK_CLOSURE_STORE_INDEX_SOURCE")
                .unwrap_or_else(|_| "auto".to_owned());
            ensure!(
                ["auto", "file", "dm"].contains(&source_mode.as_str()),
                "invalid index source mode"
            );

            let name = format!(
                "airlock-build-{closure}-{transaction}",
                closure = &closure[..16],
                transaction = &transaction[..8]
            );
            let use_dm = source_mode == "dm"
                || (source_mode == "auto" && rustix::process::geteuid().is_root());
            let mut mapping = if use_dm {
                Some(IndexMapping::new(
                    root,
                    &name,
                    &blob_path,
                    &MapLabels {
                        closure_hash: placements.details.closure_hash.clone().flatten(),
                        segments: placements.segments.clone(),
                    },
                    &placements.extents,
                )?)
            } else {
                None
            };
            let dm_view = if use_dm {
                match attach_geometry(root, &name, logical, &placements.extents) {
                    Ok(value) => Some(value),
                    Err(error) if source_mode == "dm" => return Err(error),
                    Err(error) => {
                        mapping
                            .as_mut()
                            .context("missing index pin")?
                            .release()
                            .with_context(|| format!("index mapper setup failed: {error:#}"))?;
                        None
                    }
                }
            } else {
                None
            };
            if dm_view.is_none() {
                reconstruct(root, logical, &placements.extents, temporary.path())?;
                temporary.flush()?;
            }

            let source = dm_view
                .as_ref()
                .map(|view| view.device.clone())
                .unwrap_or_else(|| temporary.path().to_string_lossy().into_owned());
            let mut args = vec!["--quiet".to_owned(), "--tar=i".to_owned()];
            if let Some(key) = &image_key {
                args.extend([
                    "-T".into(),
                    "1".into(),
                    "-U".into(),
                    format!(
                        "{first}-{second}-{third}-{fourth}-{fifth}",
                        first = &key[..8],
                        second = &key[8..12],
                        third = &key[12..16],
                        fourth = &key[16..20],
                        fifth = &key[20..32]
                    ),
                ]);
            }
            args.extend([
                temporary_metadata.path().to_string_lossy().into_owned(),
                source,
            ]);

            super::progress::detail("Building EROFS metadata index");
            let result = command(
                &tool("mkfs.erofs", "AIRLOCK_MKFS_EROFS"),
                &args.iter().map(String::as_str).collect::<Vec<_>>(),
                None,
            );
            let cleanup = mapping.as_mut().map(IndexMapping::release).transpose();
            result?;
            cleanup?;
        }

        let reused = if shared { paths.len() } else { reused };

        preparation = IndexPreparation {
            index_reused_objects: reused,
            index_new_objects: paths.len() - reused,
            index_build_seconds: started.elapsed().as_secs_f64(),
        };
        failpoint("view-after-metadata-build")?;
        temporary_metadata.as_file().sync_all()?;
        fs::set_permissions(temporary_metadata.path(), fs::Permissions::from_mode(0o444))?;
        temporary_metadata
            .persist(&metadata)
            .map_err(|error| error.error)?;
        write(&blob_path, &map, 0o444)?;
        atomic(
            &object_refs,
            format!("{}\n", order.join("\n")).as_bytes(),
            0o444,
        )?;
        failpoint("view-after-metadata-publish")?;
        write(
            &view_manifest,
            &CanonicalView {
                schema: ViewSchema::V1,
                closure_hash: identity.clone(),
                filesystem: "erofs".into(),
                view_backend: "erofs-objectmap".into(),
                external_data_format: "posix-tar-index".into(),
                metadata_image: metadata.clone(),
                blob_map: blob_path.clone(),
                object_refs: object_refs.clone(),
                object_count: order.len(),
                object_data_bytes: logical - 1024,
                read_only: true,
                image_contains_materialized_store_copy: false,
                index_depth: depth,
            },
            0o644,
        )?;
        sync_dir(&directory)?;
        if let Some(key) = image_key {
            remember_image_index(key, &metadata)?;
        }
        created = true;
    }

    let map: Value = read(&blob_path)?;
    let view: CanonicalView = read(&view_manifest)?;
    ensure!(
        view.closure_hash == identity
            && view.metadata_image == metadata
            && view.blob_map == blob_path
            && view.object_refs == object_refs
            && view.object_count == paths.len()
            && view.read_only
            && !view.image_contains_materialized_store_copy
            && view.filesystem == "erofs"
            && view.view_backend == "erofs-objectmap"
            && view.external_data_format == "posix-tar-index",
        "canonical view manifest does not describe the assembled view"
    );

    #[derive(Deserialize)]
    struct MapMeasurements {
        // Complete mapped length, including any tar trailer.
        logical_size: u64,
        // Number of physical segments reported by the map publisher.
        segment_count: Option<usize>,
        // Length of installed object data declared by the map, when recorded.
        object_data_bytes: Option<u64>,
        // Segment descriptions retained for diagnostics across map layouts.
        segments: Option<Vec<MapSegment>>,
    }

    let measurements = MapMeasurements::deserialize(&map)?;
    ensure!(
        measurements
            .object_data_bytes
            .is_none_or(|size| size == view.object_data_bytes),
        "view and map object lengths differ"
    );
    let binding = ViewBinding {
        canonical_blob_map: blob_path.clone(),
        canonical_metadata_image: Some(metadata.clone()),
        integrity: Some(ViewIntegrity::measure(&metadata, &map)?),
    };
    let extent_count = verify(root, &binding)?.len();
    certify_map(&blob_path, &map)?;
    mkdir_all(generation_dir)?;
    for (name, source) in [
        ("store.erofs", &metadata),
        ("store.blob-map.json", &blob_path),
        ("object-refs", &object_refs),
    ] {
        let target = generation_dir.join(name);
        remove(&target)?;
        symlink(relative_path(source, generation_dir)?, target)?;
    }
    sync_dir(generation_dir)?;
    let image = generation_dir.join("store.erofs");
    let observations = ViewObservations {
        filesystem: Some(Some(view.filesystem)),
        view_dir: Some(Some(directory)),
        object_refs: Some(Some(generation_dir.join("object-refs"))),
        object_data_bytes: Some(measurements.object_data_bytes),
        object_extent_count: Some(Some(extent_count)),
        segment_count: Some(measurements.segment_count),
        segments: Some(measurements.segments),
        image_contains_materialized_store_copy: Some(Some(
            view.image_contains_materialized_store_copy,
        )),
        index_depth: Some(Some(view.index_depth)),
        read_only: Some(Some(view.read_only)),
        segment_target_bytes: Some(Some(target)),
        image_created: None,
        preparation: None,
    };

    Ok(MaterializedView {
        store: StoreView {
            binding,
            closure_hash: Some(identity),
            source: Some(source.into()),
            paths: Some(store_paths),
            mode: Some(StoreMode::SharedClosure),
            mountpoint: Some(mountpoint.into()),
            device: Some(device.into()),
            blob_device: Some(blob_device.into()),
            view_backend: Some(view.view_backend),
            metadata_image: Some(image.clone()),
            image: Some(
                image
                    .to_str()
                    .context("non-UTF-8 generation image path")?
                    .into(),
            ),
            canonical_image: Some(
                metadata
                    .to_str()
                    .context("non-UTF-8 canonical image path")?
                    .into(),
            ),
            canonical_object_refs: Some(object_refs),
            blob_map: Some(generation_dir.join("store.blob-map.json")),
            blob_logical_size: Some(measurements.logical_size),
            blob_volume: Some("store-data".into()),
            object_count: Some(u64::try_from(view.object_count)?),
            observations,
            properties: Default::default(),
        },
        created,
        preparation,
    })
}

#[cfg(test)]
mod image_index_tests {
    use super::*;

    /// Build one admitted immutable view without kernel devices or external tools.
    fn admitted_view(root: &Path, object: &str) -> Result<(Value, Value)> {
        ensure_pool(root)?;
        let backing = segments::blob(root, "000001")?;
        fs::write(&backing, vec![0u8; 1024])?;
        let directory = root.join("views/by-closure/example");
        fs::create_dir_all(&directory)?;
        let metadata = directory.join("store.erofs");
        fs::write(&metadata, "immutable filesystem metadata")?;
        let path = directory.join("store.blob-map.json");
        let map = json!({"logical_size":512,"extents":[{
            "logical_offset":0,"segment_id":"000001","segment_blob":backing,
            "segment_offset":0,"length":512,"object":object,"object_sha256":"a".repeat(64)
        }]});
        write(&path, &map, 0o644)?;
        write(
            &segments::object_metadata(root, object)?,
            &json!({
                "schema":"airlock.closure-store.object-tar-fragment.v1",
                "path":format!("/nix/store/{object}"),"entry":object,"tree_hash":"b".repeat(64),
                "locations":[{"status":"current","segment_id":"000001","segment_offset":0,"size":512,"sha256":"a".repeat(64)}]
            }),
            0o644,
        )?;
        let mut store = json!({"canonical_metadata_image":metadata,"canonical_blob_map":path});
        store["integrity"] = integrity(&store)?;
        verify(root, &ViewBinding::deserialize(&store)?)?;
        certify_map(&path, &map)?;
        Ok((store, map))
    }

    /// Commit one fixture generation using the production transaction/manifest format.
    fn committed_generation(
        root: &Path,
        domain: &str,
        store: &Value,
        builder: &Value,
        system: &str,
    ) -> Result<PathBuf> {
        let path = records::manifest_path(root, domain, 1)?;
        let transaction = format!("fixture-{domain}");
        write(
            &path,
            &json!({"schema":GENERATION_SCHEMA,"status":"committed","domain":domain,
            "generation":1,"transaction":transaction,"system":system,"store":store,"builder":builder}),
            0o644,
        )?;
        write(
            &root
                .join("transactions")
                .join(format!("{transaction}.json")),
            &json!({"schema":"airlock.closure-store.transaction.v1","id":transaction,
                "domain":domain,"generation":1,"status":"committed","manifest":path}),
            0o644,
        )?;
        Ok(path)
    }

    /// Cached publication requires committed admission, current builder descriptors
    /// and intact immutable images. Collection is a miss; corruption fails closed.
    #[test]
    fn completed_publication_rechecks_storage_before_reuse() -> Result<()> {
        use airlock_nix_core::build_cache::{DOMAIN, Request, SCHEMA, registration_hash};
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let derivation = format!("/nix/store/{hash}-recipe.drv", hash = "a".repeat(32));
        let registration = "immutable registration bytes";
        let request = Request {
            schema: SCHEMA.into(),
            review_authorization: "c".repeat(64).parse()?,
            revision: "f".repeat(40).parse()?,
            lock_hash: "b".repeat(64).parse()?,
            target: None,
            result: format!("/nix/store/{hash}-result", hash = "d".repeat(32)).parse()?,
            derivation: derivation.parse()?,
            paths: BTreeMap::from([(derivation.parse()?, 512)]),
            metadata: BTreeMap::from([(derivation.parse()?, 512)]),
            registration_sha256: registration_hash(registration)?,
        };
        let (mut store, map) = admitted_view(root, entry(&derivation)?)?;
        store["blob_logical_size"] = map["logical_size"].clone();
        store["closure_hash"] = json!("e".repeat(64));
        let namespace = super::super::runtime_namespace(DOMAIN);
        let path = committed_generation(root, &namespace, &store, &Value::Null, &derivation)?;
        fs::write(path.parent().unwrap().join("registration"), registration)?;
        let mut receipt = json!({"schema":"airlock.closure-store.admission.v1","status":"passed",
            "transport":"qrexec","domain":DOMAIN,"generation":1,"current_generation":null,
            "activated":false,"retained":true,"manifest":path,"system":derivation,"root_source":"",
            "root_artifact":null,"kernel_name":"","closure_hash":"e".repeat(64),
            "source_revision":request.revision,"lock_hash":request.lock_hash,
            "build_publication":{"schema":SCHEMA,"request_hash":request.fingerprint()?,
                "result":request.result,"build":"complete","admission":"complete","publication":"complete",
                "adoption":"next-stopped-start","activated":false,"views":{}}});
        for role in ["sys-ctrl", "usr-assistant"] {
            let domain = format!("{role}-build-store");
            let image = root.join(format!("{role}.erofs"));
            fs::write(&image, "builder index")?;
            fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
            let builder = json!({"schema":format!("airlock.{role}-build-store.v1"),"domain":domain,
                "generation":1,"closure_hash":store["closure_hash"],"metadata_image":image,
                "metadata_image_sha256":hash(&image)?,"registration_sha256":hash(path.parent().unwrap().join("registration").as_path())?});
            let builder_path = committed_generation(root, &domain, &store, &builder, &derivation)?;
            fs::write(
                builder_path.parent().unwrap().join("registration"),
                registration,
            )?;
            records::running(root, &domain, 1, "builder-persistent", true)?;
            write(
                &root.join("builders").join(format!("{role}.json")),
                &builder,
                0o644,
            )?;
            receipt["build_publication"]["views"][role] = builder;
        }
        let receipt = serde_json::from_value(receipt)?;
        let check = || super::super::build_cache::completed_at(root, &request, &receipt);
        assert!(check()?);
        let descriptor = root.join("builders/sys-ctrl.json");
        let original: Value = read(&descriptor)?;
        let mut changed = original.clone();
        changed["generation"] = json!(2);
        write(&descriptor, &changed, 0o644)?;
        assert!(!check()?);
        write(&descriptor, &original, 0o644)?;
        let image = root.join("sys-ctrl.erofs");
        fs::set_permissions(&image, fs::Permissions::from_mode(0o644))?;
        fs::write(&image, "damaged index")?;
        assert!(check().is_err());
        fs::remove_file(path)?;
        assert!(!check()?);
        Ok(())
    }

    /// Boot reuses admission without opening package records, but rejects changed
    /// placement, missing/truncated backing, redirected paths and damaged metadata.
    #[test]
    fn retained_attachment_reuses_admission_and_checks_current_storage() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let (store, map) = admitted_view(root, "package")?;
        let binding = ViewBinding::deserialize(&store)?;
        let path = &binding.canonical_blob_map;
        fs::write(
            segments::object_metadata(root, "package")?,
            "not parsed at startup",
        )?;
        assert!(verify(root, &binding).is_err());
        let attached = verified_attachment(root, &binding)?;
        assert_eq!(serde_json::to_value(&attached.geometry.rows.extents)?, map["extents"]);
        assert_eq!(serde_json::to_value(&attached.labels.segments)?, map["segments"]);

        let mut changed = map.clone();
        changed["extents"][0]["segment_offset"] = json!(512);
        write(path, &changed, 0o644)?;
        assert!(verified_attachment(root, &binding).is_err());
        write(path, &map, 0o644)?;
        assert!(verified_attachment(root, &binding).is_ok());

        let blob = segments::blob(root, "000001")?;
        fs::write(&blob, vec![0u8; 256])?;
        assert!(verified_attachment(root, &binding).is_err());
        fs::remove_file(&blob)?;
        assert!(verified_attachment(root, &binding).is_err());
        let outside = fixture.path().join("outside");
        fs::write(&outside, vec![0u8; 1024])?;
        symlink(&outside, &blob)?;
        assert!(verified_attachment(root, &binding).is_err());
        fs::remove_file(&blob)?;
        fs::write(&blob, vec![0u8; 1024])?;
        fs::write(
            binding
                .canonical_metadata_image
                .as_deref()
                .context("fixture metadata missing")?,
            "damaged",
        )?;
        assert!(verified_attachment(root, &binding).is_err());
        Ok(())
    }

    /// A map changed by maintenance cannot use stale evidence. Only a checked
    /// replacement publication restores startup, independently of the pool mountpoint.
    #[test]
    fn admission_binds_placement_and_survives_pool_relocation() -> Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().join("pool");
        let (store, mut map) = admitted_view(&root, "package")?;
        let binding = ViewBinding::deserialize(&store)?;
        let path = &binding.canonical_blob_map;
        fs::remove_file(admission_path(path))?;
        assert!(verified_attachment(&root, &binding).is_err());
        map["extents"][0]["segment_offset"] = json!(512);
        write(path, &map, 0o644)?;
        certify_map(path, &map)?;
        assert!(verified_attachment(&root, &binding).is_ok());

        let mut typed = BlobMap::deserialize(&map)?;
        let logical_hash = cache::layout_hash(&typed.logical_layout()?)?;
        assert_eq!(logical_hash, layout_hash(&map)?);
        let original_placement = placement_hash_for_rows(&typed.extents)?;
        typed.extents[0].segment_offset += 512;
        assert_ne!(placement_hash_for_rows(&typed.extents)?, original_placement);
        assert_eq!(cache::layout_hash(&typed.logical_layout()?)?, logical_hash);

        let relocated = fixture.path().join("relocated");
        let mut geometry = MapGeometry::deserialize(&map)?;
        let pins = serde_json::to_value(geometry.references("host-upper")?)?;
        geometry.relocate_backings(&root.to_string_lossy(), &relocated.to_string_lossy())?;
        let mut relocated_wire = map;
        super::super::prepared::relocate(
            &mut relocated_wire,
            &root.to_string_lossy(),
            &relocated.to_string_lossy(),
        );
        assert_eq!(
            serde_json::to_value(&geometry.rows.extents)?,
            serde_json::to_value(extents(&relocated_wire)?)?,
        );
        assert_eq!(
            serde_json::to_value(geometry.references("host-upper")?)?,
            pins
        );
        fs::rename(&root, &relocated)?;
        super::super::prepared::relocate_pool(
            &relocated,
            &root.to_string_lossy(),
            &relocated.to_string_lossy(),
        )?;
        let mut store = store;
        super::super::prepared::relocate(
            &mut store,
            &root.to_string_lossy(),
            &relocated.to_string_lossy(),
        );
        assert!(verified_attachment(&relocated, &ViewBinding::deserialize(&store)?).is_ok());
        Ok(())
    }

    /// Common indexes remain content-bound, reject corruption and cannot escape their preparation scope.
    #[test]
    fn reuse_requires_the_same_layout_and_unchanged_index() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let original = temporary.path().join("index.erofs");
        let destination = temporary.path().join("copy.erofs");
        fs::write(&original, "verified index")?;
        let map = json!({"logical_size":512,"extents":[{"logical_offset":0,"segment_id":"000001","segment_blob":"/pool/one.blob","segment_offset":0,"length":512,"object":"package","object_sha256":"a".repeat(64)}]});
        let key = layout_hash(&map)?;

        with_image_indexes(|| {
            remember_image_index(key.clone(), &original)?;
            assert!(reuse_image_index(&key, &destination)?);
            assert_eq!(fs::read(&original)?, fs::read(&destination)?);
            let mut changed = map.clone();
            changed["extents"][0]["object_sha256"] = json!("b".repeat(64));
            assert!(!reuse_image_index(&layout_hash(&changed)?, &destination)?);

            fs::write(&original, "damaged index")?;
            assert!(reuse_image_index(&key, &destination).is_err());
            assert_eq!(fs::read(&destination)?, b"verified index");
            Ok(())
        })?;
        assert!(!reuse_image_index(&key, &destination)?);
        Ok(())
    }
}
