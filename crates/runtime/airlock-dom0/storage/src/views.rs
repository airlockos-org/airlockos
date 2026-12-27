//! EROFS indexes describe a logical tar stream backed by immutable pool extents.
//! Device-mapper exposes that stream without copying package bytes into each VM.

pub(super) mod attachment;

pub(crate) mod source;

mod mapping;

use super::{fs::*, records::manifest::StoreView, segments};
pub(super) use airlock_machine_core::model::{IndexPreparation, MapSegment, ViewBinding};
use airlock_machine_core::model::{StoreMode, ViewIntegrity, ViewObservations, guest_store_layout};
use airlock_nix_core::{
    artifact::cache::{self, LogicalExtent, LogicalLayout},
    identity::{ClosureHash, FileHash},
};
use anyhow::{Context, Result, ensure};
use attachment::{IndexMapping, MapLabels};
pub(super) use attachment::{attach, detach_generation, has_receipt};
use mapping::{AttachedMap, Resolved};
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

/// Pool exclusion keeps each segment stable throughout construction or relocation.
fn include_segment(
    root: &Path,
    summaries: &mut BTreeMap<String, MapSegment>,
    id: &str,
    blob: &Path,
) -> Result<()> {
    ensure!(
        blob == segments::blob(root, id)?,
        "view blob identity mismatch"
    );
    if !summaries.contains_key(id) {
        let header = segments::SegmentHeader::load(root, id)?;
        summaries.insert(
            id.to_owned(),
            MapSegment {
                id: id.to_owned(),
                blob: blob.to_owned(),
                size: fs::metadata(blob)?.len(),
                status: header.status,
                extensions: BTreeMap::new(),
            },
        );
    }
    Ok(())
}

/// Only checked replacements can renew admission. Unresolved rows retain their original backing.
pub(super) fn refresh_map(
    root: &Path,
    path: &Path,
    mut resolve: impl FnMut(&MapExtent) -> Result<Option<MapExtent>>,
) -> Result<bool> {
    let mut map: BlobMap = read(path)?;
    let mut summaries = BTreeMap::new();
    let mut changed = false;
    let mut verified = true;
    for item in &mut map.extents {
        if let Some(replacement) = resolve(item)? {
            changed |= (item.segment_id.as_str(), item.segment_offset)
                != (replacement.segment_id.as_str(), replacement.segment_offset);
            *item = replacement;
        } else {
            verified = false;
        }
        include_segment(root, &mut summaries, &item.segment_id, &item.segment_blob)?;
    }

    let segments: Vec<_> = summaries.into_values().collect();
    changed |= map.segments.as_deref() != Some(segments.as_slice());
    if changed {
        map.segment_count = Some(segments.len());
        map.segments = Some(segments);
        map.refreshed_at = Some(now());
        write(path, &map, 0o444)?;
    }
    // Reissue after an interrupted publication even if the map is already current.
    if verified {
        map.certify(path)?;
    }
    Ok(changed)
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
    fn check_binding(
        &self,
        root: &Path,
        metadata: &Path,
        binding: &ViewBinding,
    ) -> Result<(Resolved, ViewIntegrity)> {
        let measured = measure_view_integrity(metadata, self)?;
        ensure!(
            binding.integrity.as_ref() == Some(&measured),
            "retained view checksum mismatch"
        );
        let size = self
            .details
            .logical_size
            .flatten()
            .context("missing logical map size")?;
        Ok((Resolved::check(root, size, &self.extents)?, measured))
    }

    /// Metadata image whose installed coordinate follows the relocated pool.
    pub(super) fn metadata_path_mut(&mut self) -> Option<&mut PathBuf> {
        self.details.metadata_image.as_mut()?.as_mut()
    }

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
    fn certify(&self, path: &Path) -> Result<()> {
        self.certify_layout(path, cache::layout_hash(&self.logical_layout()?)?.parse()?)
    }

    fn certify_layout(&self, path: &Path, layout_sha256: FileHash) -> Result<()> {
        save_admission(
            path,
            &ViewAdmission {
                schema: ViewAdmissionSchema::V1,
                layout_sha256,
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

/// Compare the typed projection against the independently decoded wire layout.
#[cfg(test)]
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
    /// Decode exactly the host map bytes authenticated by the boot receipt.
    pub(super) fn authenticated(root: &Path, path: &Path, expected: &FileHash) -> Result<Self> {
        use sha2::{Digest, Sha256};

        pool_path(root, path)?;
        ensure!(path.is_file(), "missing host blob map");
        let bytes = fs::read(path)?;
        ensure!(
            hex(&Sha256::digest(&bytes)) == expected.as_str(),
            "host blob_map checksum mismatch"
        );
        Ok(serde_json::from_slice(&bytes)?)
    }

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
        // The protected host generation owns this mapping through boot.
        Resolved::check(root, self.logical_size, &self.rows.extents)?.attach(
            root,
            name,
            false,
            |_| Ok(()),
        )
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
            })
        })
        .collect()
}

/// Measure the metadata bytes and the mount-independent layout.
fn measure_view_integrity(metadata: &Path, map: &BlobMap) -> Result<ViewIntegrity> {
    Ok(ViewIntegrity {
        metadata_sha256: hash(metadata)?.parse()?,
        layout_sha256: cache::layout_hash(&map.logical_layout()?)?.parse()?,
    })
}

#[cfg(test)]
fn integrity(store: &Value) -> Result<Value> {
    let view = ViewBinding::deserialize(store)?;
    let metadata = view
        .canonical_metadata_image
        .context("missing metadata image")?;
    let map = read(&view.canonical_blob_map)?;
    Ok(serde_json::to_value(measure_view_integrity(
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
    // Checked backing identities retained for attachment without another filesystem pass.
    resolved: Resolved,
}

impl VerifiedMap {
    /// Locate an object only within this generation's authenticated store view.
    pub(super) fn object(&self, name: &str) -> Result<&MapExtent> {
        self.geometry
            .rows
            .extents
            .iter()
            .find(|row| row.object == name)
            .with_context(|| {
                format!(
                    "account declaration references an object outside the guest closure: {name}"
                )
            })
    }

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
    let map: BlobMap = read(&view.canonical_blob_map)?;
    let (resolved, measured) = map.check_binding(root, metadata, view)?;
    let geometry = MapGeometry {
        logical_size: map
            .details
            .logical_size
            .flatten()
            .context("missing logical map size")?,
        rows: MapRows {
            extents: map.extents,
            _legacy_blob: (),
        },
    };
    Ok((
        VerifiedMap {
            labels: MapLabels {
                closure_hash: map.details.closure_hash.flatten(),
                segments: map.segments,
            },
            geometry,
            resolved,
        },
        measured,
    ))
}

/// Bind placement independently of the physical pool mountpoint. Unlike the
/// logical layout hash, this includes segment identities and physical offsets.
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
    verify_fragments(root, &extents)?;
    Ok(extents)
}

fn verify_fragments<'a>(
    root: &Path,
    extents: impl IntoIterator<Item = &'a MapExtent>,
) -> Result<()> {
    for item in extents {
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
    Ok(())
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
    /// Only shared builder generations may retain a previous package order.
    pub(super) builder: bool,
    /// Source identity recorded by release admission and loaded by guest configuration.
    pub(super) source: &'a str,
    /// Guest's metadata frontend device.
    pub(super) device: &'a str,
    /// Guest's package-data frontend device.
    pub(super) blob_device: &'a str,
    /// Guest's immutable store mountpoint.
    pub(super) mountpoint: &'a str,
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
    /// Immutable EROFS metadata and its independently measured logical layout.
    #[serde(rename = "airlock.closure-store.view-erofs-objectmap.v2")]
    V2,
}

/// Manifest kept beside the canonical files and shared by their publisher and reuse path.
#[derive(Deserialize, Serialize)]
pub(super) struct CanonicalView {
    // Published view format.
    schema: ViewSchema,
    // Identity measured before publication, preserved through physical relocation.
    integrity: ViewIntegrity,
    // Complete closure whose objects the view exposes.
    closure_hash: ClosureHash,
    // Filesystem read by the guest kernel.
    filesystem: String,
    // Adapter used to read metadata and external file data.
    view_backend: String,
    // Layout of the backing byte stream.
    external_data_format: String,
    /// Canonical EROFS metadata file shared by equivalent generations.
    pub(super) metadata_image: PathBuf,
    /// Canonical address map providing external package bytes.
    pub(super) blob_map: PathBuf,
    /// Complete list of retained object names.
    pub(super) object_refs: PathBuf,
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
    // Consecutive private extensions since a full build. Each result is self-contained.
    #[serde(default, skip_serializing_if = "is_zero")]
    extensions_since_rebuild: u8,
}

pub(super) const BY_CLOSURE: &str = "views/by-closure";
const METADATA: &str = "store.erofs";
const BLOB_MAP: &str = "store.blob-map.json";
const OBJECT_REFS: &str = "object-refs";

pub(super) fn map_path(directory: &Path) -> PathBuf {
    directory.join(BLOB_MAP)
}

/// Files published together for a closure and checked again before binding a generation.
pub(super) struct ViewFiles {
    /// Canonical directory named by the requested closure.
    pub(super) directory: PathBuf,
    /// EROFS metadata referencing the external tar stream.
    pub(super) metadata: PathBuf,
    /// Physical extent map for the stream.
    pub(super) blob_path: PathBuf,
    /// Ordered membership used by pool accounting.
    pub(super) object_refs: PathBuf,
    /// Last file published after all three inputs.
    view_manifest: PathBuf,
}

impl ViewFiles {
    /// Derive expected files independently of any paths persisted in a generation.
    pub(super) fn canonical(root: &Path, identity: &ClosureHash) -> Self {
        let directory = root.join(BY_CLOSURE).join(identity.as_str());
        Self {
            metadata: directory.join(METADATA),
            blob_path: map_path(&directory),
            object_refs: directory.join(OBJECT_REFS),
            view_manifest: directory.join("manifest.json"),
            directory,
        }
    }
}

fn is_zero(count: &u8) -> bool {
    *count == 0
}

mod construction;
mod extension;

#[cfg(feature = "live-store-lab")]
pub mod increment;

fn references(order: &[String]) -> String {
    let mut bytes = order.join("\n");
    bytes.push('\n');
    bytes
}

/// One extent per requested object, in order, followed by exactly one tar terminator.
fn stream_bytes(rows: &[MapExtent], order: &[String], logical: u64) -> Result<u64> {
    let (end, objects) = rows.split_last().context("missing tar trailer")?;
    ensure!(
        !order.is_empty()
            && objects.iter().map(|e| &e.object).eq(order)
            && end.object == ".tar-eof"
            && end.length == segments::TRAILER_BYTES
            && end.logical_offset.checked_add(end.length) == Some(logical),
        "view extent order or trailer differs from closure"
    );
    Ok(end.logical_offset)
}

/// Only a readback of the committed files can authorize generation links.
struct CheckedView {
    // Measured EROFS metadata and layout, identical for fresh builds and cache hits.
    binding: ViewBinding,
    // Complete publication describing this closure.
    view: CanonicalView,
    // Same decoded map used for integrity, geometry and object checks.
    map: BlobMap,
}

impl ViewFiles {
    fn check(
        &self,
        root: &Path,
        identity: &ClosureHash,
        sorted: &[String],
        builder: bool,
    ) -> Result<CheckedView> {
        for path in [
            &self.metadata,
            &self.blob_path,
            &self.object_refs,
            &self.view_manifest,
        ] {
            pool_path(root, path)?;
        }
        let view: CanonicalView = read(&self.view_manifest)?;
        ensure!(
            view.closure_hash == *identity
                && view.metadata_image == self.metadata
                && view.blob_map == self.blob_path
                && view.object_refs == self.object_refs
                && view.object_count == sorted.len()
                && view.extensions_since_rebuild <= extension::LIMIT
                && (builder || view.extensions_since_rebuild == 0)
                && view.read_only
                && !view.image_contains_materialized_store_copy
                && view.filesystem == "erofs"
                && view.view_backend == guest_store_layout::BACKEND
                && view.external_data_format == "posix-tar-index"
                && view.index_depth == 0,
            "canonical view manifest does not describe the assembled view"
        );
        let map: BlobMap = read(&self.blob_path)?;
        let order = map
            .details
            .objects
            .as_ref()
            .and_then(Option::as_deref)
            .context("missing canonical object inventory")?;
        ensure!(
            extension::matches(order, sorted, builder),
            "view membership differs from requested closure"
        );
        let expected = references(order);
        let mut actual = Vec::new();
        File::open(&self.object_refs)?
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut actual)?;
        ensure!(
            actual == expected.as_bytes(),
            "view object references differ from closure"
        );
        let logical = map
            .details
            .logical_size
            .flatten()
            .context("missing logical map size")?;
        let bytes = stream_bytes(&map.extents, order, logical)?;
        ensure!(
            map.details.closure_hash.as_ref().and_then(Option::as_ref) == Some(identity)
                && map.details.object_count.flatten() == Some(order.len())
                && map.details.object_data_bytes.flatten() == Some(bytes)
                && bytes == view.object_data_bytes,
            "canonical view membership differs from closure"
        );
        let binding = ViewBinding {
            canonical_blob_map: self.blob_path.clone(),
            canonical_metadata_image: Some(self.metadata.clone()),
            integrity: Some(view.integrity.clone()),
        };
        map.check_binding(root, &self.metadata, &binding)?;
        verify_fragments(root, &map.extents)?;
        map.certify_layout(&self.blob_path, view.integrity.layout_sha256.clone())?;
        Ok(CheckedView { binding, view, map })
    }
}

pub(super) fn materialize(request: ViewRequest<'_>) -> Result<MaterializedView> {
    let ViewRequest {
        root,
        generation_dir,
        paths,
        closure,
        target,
        source,
        device,
        blob_device,
        mountpoint,
        ..
    } = request;
    let identity: ClosureHash = closure.parse()?;
    let store_paths = paths
        .iter()
        .map(|path| path.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let order = paths
        .iter()
        .map(|path| entry(path).map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    let files = ViewFiles::canonical(root, &identity);
    mkdir_all(&files.directory)?;
    let built = if files.metadata.is_file()
        && files.blob_path.is_file()
        && files.object_refs.is_file()
        && files.view_manifest.is_file()
    {
        None
    } else {
        Some(construction::build(&request, &identity, &files, &order)?)
    };

    let CheckedView { binding, view, map } =
        files.check(root, &identity, &order, request.builder)?;
    let extent_count = map.extents.len();
    let object_data_bytes = map.details.object_data_bytes.flatten();
    let ViewFiles {
        directory,
        metadata,
        blob_path,
        object_refs,
        ..
    } = files;
    mkdir_all(generation_dir)?;
    for (name, source) in [
        (METADATA, &metadata),
        (BLOB_MAP, &blob_path),
        (OBJECT_REFS, &object_refs),
    ] {
        let target = generation_dir.join(name);
        remove(&target)?;
        symlink(relative_path(source, generation_dir)?, target)?;
    }
    sync_dir(generation_dir)?;
    let image = generation_dir.join(METADATA);
    let observations = ViewObservations {
        filesystem: Some(Some(view.filesystem)),
        view_dir: Some(Some(directory)),
        object_refs: Some(Some(generation_dir.join(OBJECT_REFS))),
        object_data_bytes: Some(object_data_bytes),
        object_extent_count: Some(Some(extent_count)),
        segment_count: Some(map.segment_count),
        segments: Some(map.segments),
        image_contains_materialized_store_copy: Some(Some(
            view.image_contains_materialized_store_copy,
        )),
        index_depth: Some(Some(view.index_depth)),
        segment_target_bytes: Some(Some(target)),
        image_created: None,
        preparation: None,
    };

    Ok(MaterializedView {
        store: StoreView {
            read_only: Some(Some(view.read_only)),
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
            blob_map: Some(generation_dir.join(BLOB_MAP)),
            blob_logical_size: map.details.logical_size.flatten(),
            blob_volume: Some("store-data".into()),
            object_count: Some(u64::try_from(view.object_count)?),
            observations,
        },
        created: built.is_some(),
        preparation: built.unwrap_or_default(),
    })
}

#[cfg(test)]
mod image_index_tests {
    use super::*;
    use crate::records;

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
        BlobMap::deserialize(&map)?.certify(&path)?;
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

    /// Cached publication requires committed admission, the current builder descriptor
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
                "adoption":"next-stopped-start","activated":false}});
        let domain = "shared-build-store";
        let image = root.join("shared.erofs");
        fs::write(&image, "builder index")?;
        fs::set_permissions(&image, fs::Permissions::from_mode(0o444))?;
        let builder = json!({"schema":"airlock.shared-build-store.v1","domain":domain,"consumers":["sys-ctrl","usr-assistant"],
                "generation":1,"closure_hash":store["closure_hash"],"metadata_image":image,
                "metadata_image_sha256":hash(&image)?,"registration_sha256":hash(path.parent().unwrap().join("registration").as_path())?});
        let builder_path = committed_generation(root, domain, &store, &builder, &derivation)?;
        fs::write(
            builder_path.parent().unwrap().join("registration"),
            registration,
        )?;
        for role in airlock_nix_core::builder_store::Role::ALL {
            records::running(root, domain, 1, role.pin(), true)?;
        }
        write(&root.join("builders/shared.json"), &builder, 0o644)?;
        receipt["build_publication"]["base"] = builder;
        let receipt = serde_json::from_value(receipt)?;
        let check = || super::super::build_cache::completed_at(root, &request, &receipt);
        assert!(check()?);
        for role in airlock_nix_core::builder_store::Role::ALL {
            records::running(root, domain, 1, role.pin(), false)?;
            assert!(check().is_err());
            records::running(root, domain, 1, role.pin(), true)?;
        }
        let descriptor = root.join("builders/shared.json");
        let original: Value = read(&descriptor)?;
        let mut changed = original.clone();
        changed["generation"] = json!(2);
        write(&descriptor, &changed, 0o644)?;
        assert!(!check()?);
        write(&descriptor, &original, 0o644)?;
        let image = root.join("shared.erofs");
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
        assert_eq!(
            serde_json::to_value(&attached.geometry.rows.extents)?,
            map["extents"]
        );
        assert_eq!(
            serde_json::to_value(&attached.labels.segments)?,
            map["segments"]
        );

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
        BlobMap::deserialize(&map)?.certify(path)?;
        assert!(verified_attachment(&root, &binding).is_ok());

        let mut typed = BlobMap::deserialize(&map)?;
        let logical_hash = cache::layout_hash(&typed.logical_layout()?)?;
        assert_eq!(logical_hash, layout_hash(&map)?);
        let original_placement = placement_hash_for_rows(&typed.extents)?;
        typed.extents[0].segment_offset += 512;
        assert_ne!(placement_hash_for_rows(&typed.extents)?, original_placement);
        assert_eq!(cache::layout_hash(&typed.logical_layout()?)?, logical_hash);

        let relocated = fixture.path().join("relocated");
        let expected = hash(path)?.parse()?;
        let mut geometry = MapGeometry::authenticated(&root, path, &expected)?;
        let mut changed = map.clone();
        changed["extents"][0]["segment_offset"] = json!(0);
        write(path, &changed, 0o644)?;
        assert!(MapGeometry::authenticated(&root, path, &expected).is_err());
        assert_eq!(geometry.rows.extents[0].segment_offset, 512);
        write(path, &map, 0o644)?;
        let pins = serde_json::to_value(geometry.references("host-upper")?)?;
        geometry.relocate_backings(&root.to_string_lossy(), &relocated.to_string_lossy())?;
        assert_eq!(
            geometry.rows.extents[0].segment_blob,
            segments::blob(&relocated, "000001")?
        );
        assert_eq!(
            serde_json::to_value(geometry.references("host-upper")?)?,
            pins
        );
        fs::rename(&root, &relocated)?;
        super::super::prepared::relocate_pool(&relocated, &root, &relocated)?;
        let mut relocated_binding = binding;
        relocated_binding.canonical_blob_map =
            relocated.join("views/by-closure/example/store.blob-map.json");
        relocated_binding.canonical_metadata_image =
            Some(relocated.join("views/by-closure/example/store.erofs"));
        let map: BlobMap = read(&relocated_binding.canonical_blob_map)?;
        assert_eq!(
            serde_json::to_value(&geometry.rows.extents)?,
            serde_json::to_value(map.extents)?
        );
        assert!(verified_attachment(&relocated, &relocated_binding).is_ok());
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
