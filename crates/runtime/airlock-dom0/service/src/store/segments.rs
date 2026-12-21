//! Append-only segments hold canonical tar fragments; sealed segments never accept writes.
//! Each published extent records its segment, bounds and content digest.

use super::fs::*;
use airlock_deployment_core::retention::relocation::{
    Location,
    extent::{Backing, CheckedExtent},
};
use airlock_nix_core::{artifact::fragment::IndexEntry, identity::FileHash};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

mod image;

pub(super) use image::install_image;

mod location;

pub(super) use location::History;

mod record;

mod object;

use object::ObjectAdmission;

pub(super) use object::{ObjectIdentity, ObjectRecord};

pub(super) use record::{
    Header as SegmentHeader, Record as SegmentRecord, Status as SegmentStatus,
};

/// Claimed physical identity of one immutable fragment inside a pool segment.
/// Use `check_extent` before relying on the current backing bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Extent {
    /// Numeric segment identity, independent of its mount location.
    pub(super) segment_id: String,
    /// Canonical backing file inside the pool.
    pub(super) segment_blob: PathBuf,
    /// Byte offset from the beginning of that backing file.
    pub(super) segment_offset: u64,
    /// Number of bytes belonging to this fragment.
    pub(super) size: u64,
    /// Digest of exactly the recorded byte range.
    pub(super) sha256: String,
}

pub(super) fn segment_id(value: &str) -> Result<&str> {
    ensure!(
        value.len() >= 6 && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid segment id"
    );
    Ok(value)
}

/// Members of the canonical map required by an immutable prepared generation.
#[derive(Deserialize)]
struct PreparedMembers {
    /// Segment files named by the map.
    segments: Vec<PreparedSegment>,
    /// Object names with retained metadata and optional builder indexes.
    objects: Vec<String>,
}

#[derive(Deserialize)]
struct PreparedSegment {
    /// Pool-local identity used to name the segment and its metadata file.
    id: String,
}

fn segment_blob(id: &str) -> Result<String> {
    Ok(format!("objects/segments/{id}.blob", id = segment_id(id)?))
}

fn segment_header(id: &str) -> Result<String> {
    Ok(format!("objects/segments/{id}.json", id = segment_id(id)?))
}

fn fragment_record(name: &str) -> Result<String> {
    Ok(format!(
        "objects/blob-metadata/{name}.json",
        name = component(name)?
    ))
}

fn index_record(name: &str) -> Result<String> {
    Ok(format!(
        "objects/file-indexes/{name}.json",
        name = component(name)?
    ))
}

fn mirror_record(name: &str) -> Result<String> {
    Ok(format!(
        "objects/metadata/{name}.json",
        name = component(name)?
    ))
}

/// Prepared images require all package records. The shared terminator has no index or mirror.
pub(super) fn include_prepared_files(
    map: &Path,
    files: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    let members: PreparedMembers = read(map)?;
    for segment in members.segments {
        files.insert(segment_blob(&segment.id)?);
        files.insert(segment_header(&segment.id)?);
    }
    files.insert(fragment_record(".tar-eof")?);
    for name in members.objects {
        files.insert(fragment_record(&name)?);
        if name != ".tar-eof" {
            files.insert(index_record(&name)?);
            files.insert(mirror_record(&name)?);
        }
    }
    Ok(())
}

fn member(root: &Path, relative: String) -> Result<PathBuf> {
    let path = root.join(relative);
    pool_path(root, &path)?;
    Ok(path)
}

pub(super) fn blob(root: &Path, id: &str) -> Result<PathBuf> {
    member(root, segment_blob(id)?)
}

pub(super) fn metadata(root: &Path, id: &str) -> Result<PathBuf> {
    member(root, segment_header(id)?)
}

pub(super) fn object_metadata(root: &Path, entry: &str) -> Result<PathBuf> {
    member(root, fragment_record(entry)?)
}

pub(super) fn mirror(root: &Path, entry: &str) -> Result<PathBuf> {
    member(root, mirror_record(entry)?)
}

/// Build-only file headers live apart from the small admitted extent identity.
pub(super) fn file_index(root: &Path, entry: &str) -> Result<PathBuf> {
    member(root, index_record(entry)?)
}

pub(super) fn ids(root: &Path) -> Result<Vec<String>> {
    let mut ids = std::collections::BTreeSet::new();
    for path in children(&root.join("objects/segments"))? {
        if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("json" | "blob")
        ) {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .context("invalid segment filename")?;
            if segment_id(stem).is_ok() {
                ids.insert(stem.to_owned());
            }
        }
    }
    let mut ids: Vec<_> = ids.into_iter().collect();
    ids.sort_by_key(|id| id.parse::<u64>().unwrap_or(u64::MAX));
    Ok(ids)
}

fn write_meta(root: &Path, value: &SegmentRecord) -> Result<()> {
    write(
        &metadata(root, &value.header.id)?,
        value,
        if value.header.sealed { 0o444 } else { 0o600 },
    )
}

fn create(root: &Path, target: u64, transaction: &str, oversized: bool) -> Result<String> {
    let next = ids(root)?
        .iter()
        .map(|id| id.parse::<u64>())
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .context("segment ids exhausted")?;
    let id = format!("{next:06}");
    let path = blob(root, &id)?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.sync_all()?;
    sync_dir(path.parent().context("missing segment parent")?)?;
    write_meta(
        root,
        &SegmentRecord {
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
                oversized: Some(oversized),
                append_only_while_open: Some(true),
                immutable_after_seal: Some(true),
                ..record::Details::default()
            },
        },
    )?;
    failpoint("segment-after-create")?;
    if !oversized {
        atomic(
            &root.join("objects/current-segment"),
            format!("{id}\n").as_bytes(),
            0o644,
        )?;
    }
    Ok(id)
}

pub(super) fn seal(root: &Path, id: &str, transaction: &str, reason: &str) -> Result<()> {
    let mut value = SegmentRecord::load(root, id)?;
    if value.header.sealed {
        return Ok(());
    }
    failpoint("segment-before-seal")?;
    fs::set_permissions(&value.header.blob, fs::Permissions::from_mode(0o400))?;
    value.header.status = record::Status::Sealed;
    value.header.sealed = true;
    value.details.sealed_at = Some(now());
    value.details.sealed_by_transaction = Some(transaction.into());
    value.details.seal_reason = Some(reason.into());
    value.details.used_bytes = Some(fs::metadata(&value.header.blob)?.len());
    write_meta(root, &value)?;
    let current = root.join("objects/current-segment");
    if current.try_exists()? && fs::read_to_string(&current)?.trim() == id {
        remove(&current)?;
    }
    failpoint("segment-after-seal")
}

fn current(root: &Path) -> Result<Option<String>> {
    let reference = root.join("objects/current-segment");
    pool_path(root, &reference)?;
    if !reference.try_exists()? {
        return Ok(None);
    }
    let id = fs::read_to_string(&reference)?.trim().to_owned();
    if !id.is_empty() && metadata(root, &id)?.try_exists()? && blob(root, &id)?.try_exists()? {
        let value = SegmentRecord::load(root, &id)?;
        if !value.header.sealed && value.details.oversized != Some(true) {
            return Ok(Some(id));
        }
    }
    remove(&reference)?;
    Ok(None)
}

pub(super) fn append(
    root: &Path,
    source: &Path,
    entry: &str,
    transaction: &str,
    target: u64,
) -> Result<Extent> {
    ensure!(target >= 512, "segment target must be at least 512 bytes");
    let size = fs::metadata(source)?.len();
    ensure!(size > 0 && size % 512 == 0, "unaligned tar fragment");
    let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
    let oversized = size > target;
    let mut id = if oversized {
        create(root, target, transaction, true)?
    } else {
        current(root)?.map_or_else(|| create(root, target, transaction, false), Ok)?
    };
    let mut value = SegmentRecord::load(root, &id)?;
    let end = fs::metadata(blob(root, &id)?)?.len();
    if !oversized
        && value
            .details
            .object_count
            .context("invalid segment object count")?
            > 0
        && end.div_ceil(ALIGNMENT) * ALIGNMENT + size > target
    {
        seal(root, &id, transaction, "target-size-rollover")?;
        id = create(root, target, transaction, false)?;
        value = SegmentRecord::load(root, &id)?;
    }

    let count = value
        .details
        .object_count
        .context("invalid segment object count")?
        .checked_add(1)
        .context("segment object count overflow")?;
    let objects = value
        .details
        .objects
        .as_mut()
        .context("invalid segment objects")?;
    let path = value.header.blob.clone();
    let mut backing = OpenOptions::new().read(true).write(true).open(&path)?;
    let end = backing.seek(SeekFrom::End(0))?;
    let offset = end.div_ceil(ALIGNMENT) * ALIGNMENT;
    backing.write_all(&vec![0; (offset - end) as usize])?;
    let mut source = File::open(source)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 1024 * 1024];
    let mut copied = 0;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        backing.write_all(&buffer[..count])?;
        digest.update(&buffer[..count]);
        copied += count as u64;
    }
    ensure!(copied == size, "fragment changed during append");
    backing.sync_all()?;
    let sha256 = hex(&digest.finalize());
    objects.push(record::Member {
        entry: entry.into(),
        offset,
        size,
        sha256: sha256.parse()?,
    });
    value.details.updated_at = Some(now());
    value.details.used_bytes = Some(offset + size);
    value.details.object_count = Some(count);
    write_meta(root, &value)?;
    if oversized || offset + size >= target {
        seal(
            root,
            &id,
            transaction,
            if oversized {
                "oversized-object"
            } else {
                "target-size-reached"
            },
        )?;
    }
    Ok(Extent {
        segment_id: id,
        segment_blob: path,
        segment_offset: offset,
        size,
        sha256,
    })
}

fn resolve_extent(root: &Path, history: &History, verify: bool) -> Result<Extent> {
    let claimed = history.current(root)?;
    let checked = check_extent(root, &claimed, verify)?;
    let location = checked.location();
    Ok(Extent {
        segment_id: location.segment.clone(),
        segment_blob: checked.backing().into(),
        segment_offset: location.offset,
        size: location.size,
        sha256: location.digest.clone(),
    })
}

/// Check native coordinates directly; only the open canonical file supplies bytes and metadata.
/// Pool path/symlink checks and byte hashing remain ordinary Rust adapters. The verified
/// value binds their supplied observation to the complete original location and bounded range.
pub(super) fn check_extent(root: &Path, extent: &Extent, verify: bool) -> Result<CheckedExtent> {
    let path = blob(root, &extent.segment_id)?;
    let mut file = File::open(&path)?;
    let metadata = file.metadata()?;
    let checked = CheckedExtent::check(
        Location {
            pool: root.to_str().context("non-UTF-8 extent pool")?.to_owned(),
            segment: extent.segment_id.clone(),
            offset: extent.segment_offset,
            size: extent.size,
            digest: extent.sha256.clone(),
        },
        extent
            .segment_blob
            .to_str()
            .context("non-UTF-8 extent backing")?,
        Backing {
            path: path
                .to_str()
                .context("non-UTF-8 segment backing")?
                .to_owned(),
            length: metadata.len(),
            regular: metadata.is_file(),
        },
    )
    .context("invalid fragment backing, digest or byte range")?;
    let location = checked.location();
    let offset = location.offset;
    let size = location.size;
    let digest = &location.digest;
    let key = VerificationKey {
        identity: (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ),
        region: (offset, size, digest.clone()),
    };
    let cached = verify
        && VERIFICATION.with_borrow_mut(|scope| {
            scope.as_mut().is_some_and(|scope| {
                if scope.checked.contains(&key) {
                    scope.hits += 1;
                    true
                } else {
                    false
                }
            })
        });
    if verify && !cached {
        file.seek(SeekFrom::Start(offset))?;
        let mut digest_actual = Sha256::new();
        let mut remaining = checked.end() - offset;
        let mut buffer = [0; 1024 * 1024];
        while remaining > 0 {
            let count = file.read(&mut buffer[..remaining.min(1024 * 1024) as usize])?;
            ensure!(count > 0, "segment extent truncated");
            digest_actual.update(&buffer[..count]);
            remaining -= count as u64;
        }
        let after = file.metadata()?;
        ensure!(
            (
                metadata.dev(),
                metadata.ino(),
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec()
            ) == (
                after.dev(),
                after.ino(),
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            ),
            "segment changed during verification"
        );
        ensure!(
            hex(&digest_actual.finalize()) == *digest,
            "segment extent checksum mismatch"
        );
        VERIFICATION.with_borrow_mut(|scope| {
            if let Some(scope) = scope {
                scope.bytes += size;
                scope.checked.insert(key);
            }
        });
    }
    Ok(checked)
}

pub(super) use airlock_nix_core::artifact::create_tar_fragment as tar_fragment;

/// Logical owner carried by a physical record, independent of its location history.
#[derive(Deserialize, Serialize)]
#[serde(tag = "schema")]
pub(super) enum FragmentOwner {
    /// Placement and identity of an admitted package fragment.
    #[serde(rename = "airlock.closure-store.object-tar-fragment.v1")]
    Package {
        /// Identity that must agree with the object mirror.
        #[serde(flatten)]
        identity: ObjectIdentity,
    },
    /// Shared zero trailer with no Nix path or package digest.
    #[serde(rename = "airlock.closure-store.tar-eof.v1")]
    Terminator {},
}

impl FragmentOwner {
    /// Resolve the recorded basename, reserving the trailer name for its own schema.
    pub(super) fn name(&self) -> Result<&str> {
        match self {
            Self::Package { identity } => {
                ensure!(
                    identity.entry != ".tar-eof",
                    "package claims the tar terminator name"
                );
                identity.check_name(&identity.entry)?;
                Ok(&identity.entry)
            }
            Self::Terminator {} => Ok(".tar-eof"),
        }
    }
}

/// A decoded fragment, retaining its original document for relocation fingerprints.
pub(super) struct FragmentRecord {
    /// Original wire fields, including extensions covered by relocation fingerprints.
    document: Value,
    /// Fragment owner decoded before checking the expected filename.
    pub(super) owner: FragmentOwner,
    /// Checked selection of the current extent from the recorded location history.
    pub(super) history: History,
}

impl Serialize for FragmentRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.document.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FragmentRecord {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::from_document(Value::deserialize(decoder)?).map_err(serde::de::Error::custom)
    }
}

impl FragmentRecord {
    /// Bind the complete canonical document to its typed owner and location history.
    pub(super) fn from_document(document: Value) -> Result<Self> {
        let owner = FragmentOwner::deserialize(&document)?;
        let history = History::decode(&document)?;
        Ok(Self {
            document,
            owner,
            history,
        })
    }

    /// Replace the placement while retaining every other field covered by the revision.
    pub(super) fn relocated(mut self, replacement: &Extent, transaction: &str) -> Result<Self> {
        let locations = self.history.replace(replacement, transaction);
        let fields = self
            .document
            .as_object_mut()
            .context("fragment record is not an object")?;
        fields.insert("locations".into(), serde_json::to_value(locations)?);
        fields.insert("relocated_at".into(), Value::String(now()));
        for key in ["relocated_by_transaction", "transaction"] {
            fields.insert(key.into(), Value::String(transaction.into()));
        }
        self.history = History::decode(&self.document)?;
        Ok(self)
    }

    /// Compare complete placement documents, including fields excluded from extent checks.
    pub(super) fn matches_placement(&self, placement: &object::Placement) -> bool {
        self.document == placement.document
    }

    /// Validate the owner and open the selected extent against the physical pool.
    pub(super) fn extent(&self, root: &Path, name: &str, verify: bool) -> Result<Extent> {
        ensure!(
            self.owner.name()? == name,
            "fragment owner identity mismatch"
        );
        resolve_extent(root, &self.history, verify)
    }
}

pub(super) fn reusable(root: &Path, path: &str) -> Result<Option<ObjectAdmission>> {
    let name = entry(path)?;
    let object = mirror(root, name)?;
    let fragment = object_metadata(root, name)?;
    if !object.try_exists()? || !fragment.try_exists()? {
        return Ok(None);
    }
    let value: ObjectRecord = read(&object)?;
    let fragment: FragmentRecord = read(&fragment)?;
    let current = fragment.extent(root, name, false)?;
    ensure!(
        value.identity.path == path
            && matches!(fragment.owner, FragmentOwner::Package { identity } if identity == value.identity),
        "object admission identity mismatch"
    );
    ensure!(
        resolve_extent(root, &value.tar_fragment.history, false)? == current,
        "object extent identity mismatch"
    );
    Ok(Some(ObjectAdmission::new(value, false)))
}

/// One validated object inside a disposable incoming segment.
pub(super) struct ReceivedFragment<'a> {
    /// Logical Nix store root declared by the validated manifest.
    pub(super) logical: &'a str,
    /// Aligned byte offset in the incoming file.
    pub(super) offset: u64,
    /// Exact canonical tar fragment length.
    pub(super) size: u64,
    /// Digests and metadata computed by the receiver, never trusted from the sender.
    pub(super) identity: &'a airlock_nix_core::artifact::fragment::Identity,
}

/// Publish validated incoming bytes without copying them into another backing file.
/// The caller holds admission exclusion. An interrupted publication leaves only
/// ordinary segment/transaction records for existing recovery and GC to inspect.
pub(super) fn publish_received(
    root: &Path,
    incoming: &Path,
    fragments: &[ReceivedFragment<'_>],
    transaction: &str,
    target: u64,
) -> Result<std::collections::BTreeSet<String>> {
    ensure!(!fragments.is_empty(), "empty received segment");
    let mut ordered: Vec<_> = fragments.iter().collect();
    ordered.sort_by_key(|fragment| fragment.offset);
    let size = fs::metadata(incoming)?.len();
    let mut end = 0;
    let mut objects = Vec::with_capacity(ordered.len());
    for fragment in &ordered {
        let object = entry(fragment.logical)?;
        ensure!(
            fragment.offset >= end
                && fragment.offset % ALIGNMENT == 0
                && fragment.size > 0
                && fragment.size % 512 == 0,
            "invalid received extent"
        );
        end = fragment
            .offset
            .checked_add(fragment.size)
            .context("received extent overflow")?;
        ensure!(end <= size, "received extent is truncated");
        objects.push(record::Member {
            entry: object.into(),
            offset: fragment.offset,
            size: fragment.size,
            sha256: fragment.identity.sha256.parse()?,
        });
    }
    let _lock = PoolLock::acquire(&root.join("objects/segments.lock"))?;
    // Do not select this segment for ordinary append: its extents are already fixed.
    let id = create(root, target, transaction, true)?;
    let backing = blob(root, &id)?;
    let file = File::open(incoming)?;
    file.set_permissions(fs::Permissions::from_mode(0o400))?;
    file.sync_all()?;
    fs::rename(incoming, &backing)?;
    sync_dir(backing.parent().context("missing segment parent")?)?;
    sync_dir(incoming.parent().context("missing staging parent")?)?;
    let mut metadata = SegmentRecord::load(root, &id)?;
    metadata.details.used_bytes = Some(size);
    metadata.details.object_count = Some(objects.len() as u64);
    metadata.details.oversized = Some(size > target);
    metadata.details.objects = Some(objects);
    write_meta(root, &metadata)?;
    seal(root, &id, transaction, "received-artifact")?;
    failpoint("artifact-after-segment-publish")?;

    let mut result = std::collections::BTreeSet::new();
    for fragment in fragments {
        let extent = Extent {
            segment_id: id.clone(),
            segment_blob: backing.clone(),
            segment_offset: fragment.offset,
            size: fragment.size,
            sha256: fragment.identity.sha256.clone(),
        };
        let identity = ObjectIdentity::new(fragment.logical, &fragment.identity.tree_hash)?;
        let fragment_record = publish_fragment(
            root,
            &identity,
            &extent,
            transaction,
            &fragment.identity.index,
        )?;
        let object = ObjectRecord::new(identity, fragment_record, None);
        write(&mirror(root, &object.identity.entry)?, &object, 0o644)?;
        result.insert(fragment.logical.to_owned());
    }
    Ok(result)
}

/// Bind a durable extent to locally derived file metadata before any generation can reference it.
fn publish_fragment(
    root: &Path,
    identity: &ObjectIdentity,
    location: &Extent,
    transaction: &str,
    index: &[airlock_nix_core::artifact::fragment::IndexEntry],
) -> Result<object::Placement> {
    // A failed earlier admission may have published only one of the paired
    // records. Never let that incomplete state overwrite an established tree
    // identity with a different payload under the same Nix store name.
    let fragment_path = object_metadata(root, &identity.entry)?;
    if fragment_path.try_exists()? {
        let existing: FragmentOwner = read(&fragment_path)?;
        ensure!(
            existing.name()? == identity.entry,
            "fragment owner identity mismatch"
        );
        ensure!(
            matches!(existing, FragmentOwner::Package { identity: owner } if owner == *identity),
            "existing fragment identity mismatch"
        );
    }
    let mirror_path = mirror(root, &identity.entry)?;
    if mirror_path.try_exists()? {
        let existing: ObjectRecord = read(&mirror_path)?;
        ensure!(
            existing.identity == *identity,
            "existing object identity mismatch"
        );
    }
    failpoint("object-after-append")?;

    #[derive(Serialize)]
    struct WrittenFragment<'a> {
        /// Object identity common to the fragment and its mirror.
        #[serde(flatten)]
        owner: FragmentOwner,
        /// Format of the admitted raw tar data.
        format: &'static str,
        /// Time the fragment was admitted.
        admitted_at: String,
        /// Transaction that wrote the physical bytes.
        transaction: &'a str,
        /// Initially selected physical placement.
        locations: [location::Entry; 1],
        /// Binds the cached file headers to the verified fragment.
        index_sha256: FileHash,
    }

    let index_bytes = serde_json::to_vec(index)?;
    let value = WrittenFragment {
        owner: FragmentOwner::Package {
            identity: identity.clone(),
        },
        format: "posix-tar-fragment-v1",
        admitted_at: now(),
        transaction,
        locations: [location::Entry::new(location, transaction)],
        index_sha256: hex(&Sha256::digest(&index_bytes)).parse()?,
    };
    write(&file_index(root, &identity.entry)?, &index, 0o444)?;
    write(&fragment_path, &value, 0o644)?;
    failpoint("object-after-metadata")?;
    serde_json::to_value(value)?.try_into()
}

/// Read the file index authenticated when the package fragment was admitted.
pub(super) fn index(root: &Path, name: &str) -> Result<Vec<IndexEntry>> {
    #[derive(Deserialize)]
    struct IndexChecksum {
        // Digest binding the file index to the admitted package fragment.
        index_sha256: FileHash,
    }

    let expected: IndexChecksum = read(&object_metadata(root, name)?)?;
    let index: Vec<IndexEntry> = read(&file_index(root, name)?)?;
    ensure!(
        expected.index_sha256.as_str() == hex(&Sha256::digest(serde_json::to_vec(&index)?)),
        "cached file index checksum mismatch"
    );
    Ok(index)
}

pub(super) fn admit_fragment(
    root: &Path,
    logical: &str,
    fragment: &Path,
    tree_hash: &str,
    transaction: &str,
    target: u64,
) -> Result<ObjectAdmission> {
    let identity = ObjectIdentity::new(logical, tree_hash)?;
    let name = &identity.entry;
    let cached = super::image_cache::fragment(logical)?;
    if let Some(cached) = &cached {
        ensure!(
            cached.identity.tree_hash == tree_hash && cached.path == fragment,
            "cached fragment admission mismatch"
        );
    }
    let meta = object_metadata(root, name)?;
    let existing = if meta.try_exists()? {
        Some(read::<FragmentRecord>(&meta)?)
    } else {
        None
    };
    let (value, admitted) = if let Some(value) = existing {
        ensure!(
            matches!(&value.owner, FragmentOwner::Package { identity: owner } if owner == &identity),
            "existing object identity mismatch"
        );
        let extent = value.extent(root, name, true)?;
        if let Some(cached) = &cached {
            ensure!(
                extent.sha256 == cached.identity.sha256 && extent.size == cached.identity.size,
                "cached object extent mismatch"
            );
        }
        (
            object::Placement {
                document: value.document,
                history: value.history,
            },
            false,
        )
    } else {
        let (location, index_source, offset) =
            if let Some(placement) = cached.as_ref().and_then(|item| item.placement.as_ref()) {
                check_extent(root, placement, true)?;
                (
                    placement.clone(),
                    placement.segment_blob.as_path(),
                    placement.segment_offset,
                )
            } else {
                (
                    append(root, fragment, name, transaction, target)?,
                    fragment,
                    0,
                )
            };
        if let Some(cached) = &cached {
            ensure!(
                location.sha256 == cached.identity.sha256 && location.size == cached.identity.size,
                "cached fragment checksum mismatch"
            );
        }
        let index = airlock_nix_core::artifact::fragment::index(
            File::open(index_source)?,
            offset,
            location.size,
        )?;
        let value = publish_fragment(root, &identity, &location, transaction, &index)?;
        (value, true)
    };

    let object_path = mirror(root, name)?;
    let old: Option<ObjectRecord> = if object_path.try_exists()? {
        Some(read(&object_path)?)
    } else {
        None
    };
    ensure!(
        old.as_ref()
            .is_none_or(|record| record.identity == identity),
        "object tree identity mismatch"
    );

    let admitted = admitted || old.is_none();
    let object = ObjectRecord::new(identity, value, old.and_then(|record| record.admitted_at));
    write(&object_path, &object, 0o644)?;
    Ok(ObjectAdmission::new(object, admitted))
}

pub(super) fn admit(
    root: &Path,
    logical: &str,
    physical: &Path,
    transaction: &str,
    target: u64,
) -> Result<ObjectAdmission> {
    if let Some(cached) = super::image_cache::fragment(logical)? {
        // These descriptors are explicit Nix build inputs, not a sender-supplied runtime cache.
        // Verify bytes while appending; unchanged packages need no source rehash or tar rebuild.
        if let Some(value) = reusable(root, logical)? {
            let extent = resolve_extent(root, &value.object.tar_fragment.history, true)?;
            ensure!(
                value.tree_hash().as_str() == cached.identity.tree_hash
                    && extent.sha256 == cached.identity.sha256
                    && extent.size == cached.identity.size,
                "cached object identity mismatch"
            );
            return Ok(value);
        }
        return admit_fragment(
            root,
            logical,
            &cached.path,
            &cached.identity.tree_hash,
            transaction,
            target,
        );
    }

    let source = physical.join(entry(logical)?);
    let digest = tree_hash(&source)?;
    if image_build()
        && let Some(value) = reusable(root, logical)?
    {
        // Image preparation visits the same immutable packages for several views.
        // Recheck the source tree and backing bytes, without serializing another tar.
        ensure!(
            value.tree_hash().as_str() == digest,
            "existing object hash mismatch"
        );
        resolve_extent(root, &value.object.tar_fragment.history, true)?;
        return Ok(value);
    }

    let temporary = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
    tar_fragment(&source, temporary.path())?;
    admit_fragment(
        root,
        logical,
        temporary.path(),
        &digest,
        transaction,
        target,
    )
}

pub(super) fn eof(root: &Path, transaction: &str, target: u64) -> Result<FragmentRecord> {
    let path = object_metadata(root, ".tar-eof")?;
    if path.try_exists()? {
        let value: FragmentRecord = read(&path)?;
        value.extent(root, ".tar-eof", true)?;
        return Ok(value);
    }
    let mut temporary = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
    temporary.write_all(&[0; 1024])?;
    #[derive(Serialize)]
    struct WrittenTerminator<'a> {
        /// Schema reserved for the shared tar trailer.
        #[serde(flatten)]
        owner: FragmentOwner,
        /// Physical placements of the shared trailer.
        locations: [location::Entry; 1],
        /// Time the trailer was admitted.
        admitted_at: String,
        /// Transaction that wrote the trailer bytes.
        transaction: &'a str,
    }

    let extent = append(root, temporary.path(), ".tar-eof", transaction, target)?;
    let value = WrittenTerminator {
        owner: FragmentOwner::Terminator {},
        locations: [location::Entry::new(&extent, transaction)],
        admitted_at: now(),
        transaction,
    };
    write(&path, &value, 0o644)?;
    Ok(serde_json::from_value(serde_json::to_value(value)?)?)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VerificationKey {
    // Device and inode identify the open backing file rather than a replaceable pathname.
    identity: (u64, u64, u64, i64, i64, i64, i64),
    // Byte range and expected digest distinguish independent extents in the same segment.
    region: (u64, u64, String),
}

#[derive(Default)]
struct Verification {
    // Only extents checked within this admission-locked operation may be reused.
    checked: std::collections::BTreeSet<VerificationKey>,
    // Actual payload bytes reread during the current maintenance operation.
    bytes: u64,
    // Repeated checks avoided because open-file identity and expected range match.
    hits: u64,
}

thread_local! {
    static VERIFICATION: std::cell::RefCell<Option<Verification>> = const { std::cell::RefCell::new(None) };
}

/// Payload checks performed within the operation's verification scope.
#[derive(Serialize)]
struct VerificationMeasurements {
    /// Payload bytes actually reread and hashed during the operation.
    payload_bytes_hashed: u64,
    /// Checks served by the scoped cache.
    cache_hits: u64,
    /// Wall-clock time the verification scope was active.
    elapsed_seconds: f64,
}

/// Successful operation and the measurements observed while it ran.
pub(super) struct VerifiedOperation<T> {
    // Operation-specific fields kept typed until the command emits its reply.
    outcome: T,
    // Measurements from the enclosing scope take precedence in the flat reply.
    verification: VerificationMeasurements,
}

impl<T: Serialize> Serialize for VerifiedOperation<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error;

        let output = serde_json::to_value(&self.outcome).map_err(S::Error::custom)?;
        let mut fields: serde_json::Map<String, Value> =
            serde_json::from_value(output).map_err(S::Error::custom)?;
        fields.insert(
            "verification".into(),
            serde_json::to_value(&self.verification).map_err(S::Error::custom)?,
        );
        fields.serialize(serializer)
    }
}

/// Run with an isolated cache, restoring the previous scope on return or unwind.
pub(super) fn with_verification<T>(
    operation: impl FnOnce() -> Result<T>,
) -> Result<VerifiedOperation<T>> {
    struct Reset(
        // Previous operation scope restored if validation or publication fails.
        Option<Verification>,
    );

    impl Drop for Reset {
        fn drop(&mut self) {
            VERIFICATION.set(self.0.take());
        }
    }

    let _reset = Reset(VERIFICATION.replace(Some(Verification::default())));
    let started = std::time::Instant::now();
    let outcome = operation()?;
    let verification = VERIFICATION.with_borrow(|scope| {
        let scope = scope.as_ref().expect("verification scope is active");
        VerificationMeasurements {
            payload_bytes_hashed: scope.bytes,
            cache_hits: scope.hits,
            elapsed_seconds: started.elapsed().as_secs_f64(),
        }
    });
    Ok(VerifiedOperation {
        outcome,
        verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prepared_members_cover_package_records_and_shared_terminator() -> Result<()> {
        let root = tempfile::tempdir()?;
        let map = root.path().join("map.json");
        let mut files = std::collections::BTreeSet::new();
        write(
            &map,
            &json!({"segments": [{"id":"000001"}], "objects":["pkg", "pkg"]}),
            0o600,
        )?;
        include_prepared_files(&map, &mut files)?;
        let expected = [
            blob(root.path(), "000001")?,
            metadata(root.path(), "000001")?,
            object_metadata(root.path(), "pkg")?,
            mirror(root.path(), "pkg")?,
            file_index(root.path(), "pkg")?,
            object_metadata(root.path(), ".tar-eof")?,
        ];
        assert_eq!(files.len(), expected.len());
        for path in expected {
            assert!(files.contains(path.strip_prefix(root.path())?.to_str().unwrap()));
        }
        write(
            &map,
            &json!({"segments": [], "objects":["../escape"]}),
            0o600,
        )?;
        assert!(include_prepared_files(&map, &mut files).is_err());
        Ok(())
    }

    /// A fragment occupies an interior byte range; its neighboring bytes are not part of its digest.
    fn fragment() -> Result<(tempfile::TempDir, Extent)> {
        let temporary = tempfile::tempdir()?;
        fs::create_dir_all(temporary.path().join("objects/segments"))?;
        let path = blob(temporary.path(), "000001")?;
        fs::write(&path, b"prefix:fragment:suffix")?;
        let extent = Extent {
            segment_id: "000001".into(),
            segment_blob: path,
            segment_offset: 7,
            size: 8,
            sha256: hex(&Sha256::digest(b"fragment")),
        };
        Ok((temporary, extent))
    }

    /// The native path checks exactly the requested bytes and invalidates cached hashes after changes.
    #[test]
    fn typed_extent_checks_the_original_range_and_cache_identity() -> Result<()> {
        let (temporary, claimed) = fragment()?;
        let root = temporary.path();
        let result = with_verification(|| {
            let checked = check_extent(root, &claimed, true)?;
            assert_eq!(checked.location().offset, 7);
            assert_eq!(checked.end(), 15);
            assert_eq!(checked.backing(), claimed.segment_blob.to_str().unwrap());
            let failed = with_verification(|| -> Result<()> {
                check_extent(root, &claimed, true)?;
                anyhow::bail!("nested verification failed")
            });
            assert!(failed.is_err());
            check_extent(root, &claimed, true)?;
            Ok(json!({"status": "passed", "verification": "superseded"}))
        })?;
        let report = serde_json::to_value(result)?;
        assert_eq!(report["status"], "passed");
        assert_eq!(report["verification"]["payload_bytes_hashed"], 8);
        assert_eq!(report["verification"]["cache_hits"], 1);

        with_verification(|| {
            check_extent(root, &claimed, true)?;
            let mut file = OpenOptions::new().write(true).open(&claimed.segment_blob)?;
            file.seek(SeekFrom::Start(claimed.segment_offset))?;
            file.write_all(b"changed!")?;
            file.sync_all()?;
            assert!(check_extent(root, &claimed, true).is_err());
            // Metadata-only admission retains its existing explicit policy.
            check_extent(root, &claimed, false)?;
            Ok(())
        })?;
        Ok(())
    }

    /// Persisted image locations still resolve against this physical pool and select the current row.
    #[test]
    fn record_decode_and_native_validation_share_one_checked_range() -> Result<()> {
        let (temporary, claimed) = fragment()?;
        let root = temporary.path();
        let mut record = serde_json::to_value(&claimed)?;
        record["segment_blob"] = json!("/installed/logical/pool/000001.blob");
        record["locations"] = json!([
            {"status":"retired", "segment_id":"999999", "segment_offset":0, "size":8, "sha256":"0".repeat(64)},
            {"status":"current", "segment_id":claimed.segment_id, "segment_blob":"/installed/logical/pool/000001.blob",
                "segment_offset":claimed.segment_offset, "size":claimed.size, "sha256":claimed.sha256},
        ]);
        assert_eq!(
            resolve_extent(root, &History::decode(&record)?, true)?,
            claimed
        );
        Ok(())
    }

    /// Invalid arithmetic and unsafe backing paths cannot proceed even with payload hashing disabled.
    #[test]
    fn typed_extent_rejects_invalid_ranges_and_backing_files() -> Result<()> {
        let (temporary, claimed) = fragment()?;
        let root = temporary.path();
        for defect in ["zero", "past-end", "overflow", "digest", "segment", "path"] {
            let mut invalid = claimed.clone();
            match defect {
                "zero" => invalid.size = 0,
                "past-end" => invalid.segment_offset = 20,
                "overflow" => invalid.segment_offset = u64::MAX,
                "digest" => invalid.sha256 = "z".repeat(64),
                "segment" => invalid.segment_id = "../000001".into(),
                "path" => invalid.segment_blob = root.join("other.blob"),
                _ => unreachable!(),
            }
            assert!(
                check_extent(root, &invalid, false).is_err(),
                "accepted {defect}"
            );
        }
        let saved = root.join("original.blob");
        fs::rename(&claimed.segment_blob, &saved)?;
        std::os::unix::fs::symlink(&saved, &claimed.segment_blob)?;
        assert!(check_extent(root, &claimed, false).is_err());
        fs::remove_file(&claimed.segment_blob)?;
        fs::create_dir(&claimed.segment_blob)?;
        assert!(check_extent(root, &claimed, false).is_err());
        Ok(())
    }

    /// Image reuse preserves object metadata while still rejecting changed source trees and backing bytes.
    #[test]
    fn image_reuse_rechecks_objects_without_republishing_them() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("pool");
        let physical = temporary.path().join("source");
        let logical = format!("/nix/store/{hash}-package", hash = "a".repeat(32));
        let source = physical.join(entry(&logical)?);
        fs::create_dir_all(&source)?;
        fs::write(source.join("payload"), b"immutable package")?;

        with_image_build(&root, || {
            ensure_pool(&root)?;
            let first = admit(&root, &logical, &physical, "first", SEGMENT_TARGET)?;
            let object = root
                .join("objects/metadata")
                .join(format!("{name}.json", name = entry(&logical)?));
            let inode = fs::metadata(&object)?.ino();
            let second = admit(&root, &logical, &physical, "second", SEGMENT_TARGET)?;
            assert!(!second.admitted);
            assert_eq!(fs::metadata(&object)?.ino(), inode);
            assert_eq!(
                first.object.tar_fragment.document,
                second.object.tar_fragment.document
            );

            fs::write(source.join("payload"), b"changed package")?;
            assert!(admit(&root, &logical, &physical, "changed", SEGMENT_TARGET).is_err());
            fs::write(source.join("payload"), b"immutable package")?;

            let extent = resolve_extent(&root, &second.object.tar_fragment.history, false)?;
            let mut backing = OpenOptions::new().write(true).open(extent.segment_blob)?;
            backing.seek(SeekFrom::Start(extent.segment_offset))?;
            backing.write_all(&[0xff])?;
            backing.sync_all()?;
            assert!(admit(&root, &logical, &physical, "corrupt", SEGMENT_TARGET).is_err());
            Ok(())
        })?;
        Ok(())
    }
}
