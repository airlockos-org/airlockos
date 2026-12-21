//! Durable pool files and canonical object identities shared by store operations.
//! Runtime publication syncs each replacement. A new image output can commit its JSON records
//! together because failed builds discard the entire directory.

use airlock_fs::ParentSymlinks;
use airlock_nix_core::identity::FileHash;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

pub(super) const GENERATION_SCHEMA: &str = "airlock.closure-store.generation.v1";

pub(super) use airlock_store_segment::ALIGNMENT;

pub(super) const SEGMENT_TARGET: u64 = 2 * 1024 * 1024 * 1024;

/// Exact bytes of one checked file in a prepared pool or retained EFI descriptor.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Fingerprint {
    /// File length checked separately from its digest.
    pub(super) size: u64,
    /// SHA-256 of the original file bytes.
    pub(super) sha256: FileHash,
}

pub(super) fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_reader(BufReader::new(
        File::open(path).with_context(|| format!("open {}", path.display()))?,
    ))
    .with_context(|| format!("read {}", path.display()))
}

pub(super) fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Persist newly created ancestors as well as the directory's own contents.
pub fn mkdir_all(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let mut missing = Vec::new();
    let mut current = path;
    while !current.as_os_str().is_empty() && !current.try_exists()? {
        missing.push(current.to_path_buf());
        current = current.parent().context("directory has no ancestor")?;
    }
    fs::create_dir_all(path)?;

    // Sync from the leaves outward: a committed child needs a durable name in
    // its parent, even if a later file publication syncs that child directory.
    for directory in missing {
        sync_dir(&directory)?;
        let parent = directory.parent().context("directory has no parent")?;
        sync_dir(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
    }
    Ok(())
}

/// Reserve a fresh directory without permitting an existing generation to be reused.
pub(super) fn mkdir(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    fs::create_dir(path)?;
    sync_dir(path)?;
    let parent = path.parent().context("directory has no parent")?;
    sync_dir(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
}

pub(super) fn atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    replace_record(path, data, mode)
}

/// Replace a record with its exact bytes and distinguish a failed directory sync after publication.
pub fn replace_record(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    publish_record(path, mode, |file| file.write_all(data))
}

/// Durably replace the destination with a complete snapshot of the source file and its permissions.
pub fn copy_record(source: &Path, destination: &Path) -> Result<()> {
    let mut source = File::open(source)?;
    let mode = source.metadata()?.permissions().mode() & 0o777;
    publish_record(destination, mode, |destination| {
        io::copy(&mut source, destination)?;
        Ok(())
    })
}

fn publish_record(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<()> {
    let parent = path.parent().context("file has no parent")?;
    mkdir_all(parent)?;
    airlock_fs::replace(
        path,
        ParentSymlinks::Follow,
        fs::Permissions::from_mode(mode),
        write,
        || Ok(()),
    )?;
    Ok(())
}

pub(super) fn write<T: Serialize>(path: &Path, value: &T, mode: u32) -> Result<()> {
    let mut data = serde_json::to_vec_pretty(value)?;
    data.push(b'\n');

    IMAGE_OUTPUT.with_borrow(|output| {
        let Some(root) = output.as_ref().filter(|root| path.starts_with(root)) else {
            return atomic(path, &data, mode);
        };

        // Retain atomic replacement for read-only seed files and for readers during assembly.
        // Only the enclosing image command can publish this private output.
        pool_path(root, path)?;
        let parent = path.parent().context("image record has no parent")?;
        mkdir_all(parent)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(&data)?;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        temporary.persist(path)?;
        Ok(())
    })
}

pub(super) use airlock_nix_core::artifact::{component, entry, hex};

pub(super) fn hash(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 1024 * 1024];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
        super::progress::advance(size as u64);
    }
    Ok(hex(&digest.finalize()))
}

pub(super) fn children(path: &Path) -> Result<Vec<PathBuf>> {
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    ensure!(
        fs::symlink_metadata(path)?.is_dir(),
        "expected real directory: {}",
        path.display()
    );
    let mut paths = fs::read_dir(path)?
        .map(|item| item.map(|i| i.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

pub(super) fn descendants(path: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for child in children(path)? {
        if fs::symlink_metadata(&child)?.is_dir() {
            paths.extend(descendants(&child)?);
        }
        paths.push(child);
    }
    paths.sort();
    Ok(paths)
}

pub(super) use airlock_nix_core::artifact::tree_hash;

pub(super) fn remove(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !meta.is_symlink() {
        super::mounts::ensure_unmounted(&fs::canonicalize(path)?)?;
    }
    remove_tree(path, &meta)
}

fn remove_tree(path: &Path, meta: &fs::Metadata) -> Result<()> {
    if meta.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(meta.mode() | 0o700))?;
        for child in children(path)? {
            remove_tree(&child, &fs::symlink_metadata(&child)?)?;
        }
        fs::remove_dir(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Allow long Nix and image operations the same hour as a bulk storage transfer.
pub(super) fn command(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<String> {
    timed_command(program, args, input, Duration::from_secs(3600))
}

/// Mapper and loop operations run inside Qubes volume callbacks under pool exclusion.
/// A timeout leaves the effect uncertain. The next observation must reconcile the device.
pub(super) fn device_command(program: &str, args: &[&str], input: Option<&[u8]>) -> Result<String> {
    timed_command(program, args, input, Duration::from_secs(60))
}

fn timed_command(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<String> {
    super::progress::command(program, || {
        let output = airlock_nix_core::runtime::process::run(
            Command::new(program).args(args),
            input.map(Vec::from),
            Some(timeout),
        )
        .with_context(|| format!("run {program}"))?;
        Ok(String::from_utf8(output.checked(program)?)?)
    })
}

pub(super) fn tool(name: &str, override_name: &str) -> String {
    std::env::var(override_name).unwrap_or_else(|_| name.to_owned())
}

pub(super) fn failpoint(name: &str) -> Result<()> {
    ensure!(
        std::env::var("AIRLOCK_CLOSURE_STORE_FAILPOINT").as_deref() != Ok(name),
        "simulated failure at {name}"
    );
    Ok(())
}

pub(super) fn now() -> String {
    if image_build() {
        return "1970-01-01T00:00:01Z".to_owned();
    }
    // The same UTC representation is used in existing pool manifests.
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = seconds / 86400;
    let z = days as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

thread_local! {
    static IMAGE_OUTPUT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn image_build() -> bool {
    IMAGE_OUTPUT.with_borrow(Option::is_some)
}

/// Reserve a fresh image directory, then flush staged metadata before reporting success.
/// Keep the directory open throughout assembly so syncfs can report writeback failures.
pub(super) fn with_image_build<T>(
    output: &Path,
    operation: impl FnOnce() -> Result<T>,
) -> Result<super::segments::VerifiedOperation<T>> {
    struct Reset(
        // Restore the previous image output even when assembly fails or unwinds.
        Option<PathBuf>,
    );

    impl Drop for Reset {
        fn drop(&mut self) {
            IMAGE_OUTPUT.set(self.0.take());
        }
    }

    if let Some(parent) = output.parent().filter(|path| !path.as_os_str().is_empty()) {
        mkdir_all(parent)?;
    }
    mkdir(output)?;
    let directory = File::open(output)?;
    let _reset = Reset(IMAGE_OUTPUT.replace(Some(output.to_owned())));
    super::views::with_image_indexes(|| {
        super::segments::with_verification(|| {
            let result = operation()?;
            rustix::fs::syncfs(&directory).context("flush image output")?;
            Ok(result)
        })
    })
}

pub(super) fn transaction(identity: &str) -> Result<String> {
    if image_build() {
        let mut digest = sha1::Sha1::new();
        digest.update([
            0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4,
            0x30, 0xc8,
        ]);
        digest.update(format!("airlock-image-seed:{identity}"));
        let digest = digest.finalize();
        let mut bytes: [u8; 16] = digest[..16].try_into()?;
        bytes[6] = (bytes[6] & 0x0f) | 0x50;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        return Ok(hex(&bytes));
    }
    Ok(fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .replace('-', ""))
}

pub(super) fn closure_hash(paths: &[String], system: &str, root: &str, kernel: &str) -> String {
    let mut hash = Sha256::new();
    for item in [
        GENERATION_SCHEMA.to_owned(),
        format!("system={system}"),
        format!("root={root}"),
        format!("kernel={kernel}"),
    ]
    .iter()
    .chain(paths)
    {
        hash.update(item.as_bytes());
        hash.update(b"\0");
    }
    hex(&hash.finalize())
}

pub(super) fn store_paths(source: &Path, system: &str) -> Result<Vec<String>> {
    let source = if source.is_dir() {
        let direct = source.join("store-paths");
        if direct.is_file() {
            direct
        } else {
            source.join("closure/store-paths")
        }
    } else {
        source.to_path_buf()
    };
    let mut paths = if source.is_file() {
        fs::read_to_string(source)?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    if !system.is_empty() {
        paths.push(system.to_owned());
    }
    paths.sort();
    paths.dedup();
    ensure!(!paths.is_empty(), "closure source has no store paths");
    for path in &paths {
        entry(path)?;
    }
    Ok(paths)
}

/// Kernel-held exclusion; dropping the descriptor releases the lock on every exit path.
pub(super) struct PoolLock {
    // Open descriptor owns flock for the duration of a store transaction.
    _file: File,
}

impl PoolLock {
    pub(super) fn acquire(path: &Path) -> Result<Self> {
        mkdir_all(path.parent().context("lock has no parent")?)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .mode(0o600)
            .open(path)?;
        ensure!(
            file.metadata()?.is_file(),
            "pool lock is not a regular file"
        );
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(Self { _file: file })
    }
}

pub(super) fn ensure_pool(root: &Path) -> Result<()> {
    const DIRECTORIES: &[&str] = &[
        "objects/metadata",
        "objects/blob-metadata",
        "objects/file-indexes",
        "objects/segments",
        "domains",
        super::views::BY_CLOSURE,
        "runtime",
        "running",
        "transactions",
        "tmp",
    ];
    // Validate every structural parent before creating any missing directory.
    // A corrupt pool must not redirect privileged writes outside its root.
    for part in ["MANIFEST.json"]
        .into_iter()
        .chain(DIRECTORIES.iter().copied())
        .chain(["root-artifacts", "builders", "host"])
    {
        pool_path(root, &root.join(part))?;
    }
    ensure!(
        !root.join("objects/data.blob").try_exists()?,
        "unsupported single-blob closure pool"
    );
    #[derive(Deserialize, Serialize)]
    struct PoolManifest {
        // Pool manifest wire version.
        schema: String,
        // Timestamp written when the pool was created.
        created_at: Option<String>,
        // Identity used to look up pool objects.
        object_key: String,
        // Layout of the objects directory.
        object_store: ObjectStore,
    }

    #[derive(Deserialize, Serialize)]
    struct ObjectStore {
        // Object directory layout version.
        schema: String,
        // Directory holding tar segments, relative to the pool.
        segments: String,
        // Directory holding fragment records, relative to the pool.
        metadata: String,
        // Identity used to look up object metadata.
        object_key: String,
        // Encoding of stored tar fragments.
        format: String,
        // Desired segment rotation size in bytes.
        segment_target_bytes: Option<u64>,
        // Extension keys, including any obsolete single-blob data declaration.
        #[serde(flatten, skip_serializing)]
        extensions: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
    }

    let expected = PoolManifest {
        schema: "airlock.closure-store.v1".into(),
        created_at: Some(now()),
        object_key: "nix-store-basename".into(),
        object_store: ObjectStore {
            schema: "airlock.closure-store.object-store.v1".into(),
            segments: "objects/segments".into(),
            metadata: "objects/blob-metadata".into(),
            object_key: "nix-store-basename".into(),
            format: "posix-tar-fragment-v1".into(),
            segment_target_bytes: Some(SEGMENT_TARGET),
            extensions: Default::default(),
        },
    };
    let manifest = root.join("MANIFEST.json");
    if manifest.try_exists()? {
        let actual: PoolManifest = read(&manifest)?;
        ensure!(
            actual.schema == expected.schema && actual.object_key == expected.object_key,
            "unsupported closure pool"
        );
        let store = actual.object_store;
        let layout = &expected.object_store;
        ensure!(
            store.schema == layout.schema
                && store.segments == layout.segments
                && store.metadata == layout.metadata
                && store.object_key == layout.object_key
                && store.format == layout.format,
            "unsupported pool object store"
        );
        ensure!(
            !store.extensions.contains_key("data"),
            "unsupported pool data layout"
        );
    }
    for part in DIRECTORIES {
        mkdir_all(root.join(part))?;
    }
    if !manifest.try_exists()? {
        write(&manifest, &expected, 0o644)?;
    }
    Ok(())
}

pub(super) fn pool_path(root: &Path, path: &Path) -> Result<()> {
    ensure!(
        path.starts_with(root)
            && !root
                .components()
                .chain(path.components())
                .any(|c| c == std::path::Component::ParentDir),
        "metadata escapes pool"
    );
    let mut parent = path.to_path_buf();
    loop {
        ensure!(
            !parent.is_symlink(),
            "pool metadata is a symlink: {}",
            parent.display()
        );
        if parent == root {
            break;
        }
        ensure!(parent.pop(), "metadata has no pool ancestor");
    }
    Ok(())
}

pub(super) fn relative_path(source: &Path, directory: &Path) -> Result<PathBuf> {
    let source: Vec<_> = source.components().collect();
    let directory: Vec<_> = directory.components().collect();
    ensure!(
        source.first() == directory.first(),
        "relative link roots differ"
    );
    let common = source
        .iter()
        .zip(&directory)
        .take_while(|(a, b)| a == b)
        .count();
    let mut path = PathBuf::new();
    for _ in common..directory.len() {
        path.push("..");
    }
    for part in &source[common..] {
        path.push(part.as_os_str());
    }
    Ok(path)
}

#[test]
fn pool_validates_late_parents_before_creating_any_directories() -> Result<()> {
    let pool = tempfile::tempdir()?;
    let root = pool.path();
    std::os::unix::fs::symlink("/", root.join("tmp"))?;
    assert!(ensure_pool(root).is_err());
    assert!(!root.join("objects").try_exists()?);
    Ok(())
}

/// A stalled helper cannot keep a completed callback's pool lock or report success.
#[test]
fn stalled_helper_releases_admission_lock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let lock = root.path().join("admission.lock");
    let run = || -> Result<String> {
        let _guard = PoolLock::acquire(&lock)?;
        timed_command(
            std::env::current_exe()?
                .to_str()
                .context("test binary path")?,
            &["--exact", "--ignored", "fs::stalled_device"],
            Some(b"mapper table"),
            Duration::from_millis(100),
        )
    };
    let error = run().unwrap_err();
    assert!(format!("{error:#}").contains("timed out"), "{error:#}");
    let file = File::open(lock)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(())
}

/// Simulate a mapper that accepts input but never acknowledges it within the deadline.
#[test]
#[ignore = "subprocess fixture for stalled_helper_releases_admission_lock"]
fn stalled_device() {
    std::thread::sleep(Duration::from_secs(3));
}
