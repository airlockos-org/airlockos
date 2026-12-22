//! Guarded collection of the external workstation's private Airlock store, retaining structured artifact roots.

mod roots;
use roots::*;

use crate::{environment::Environment, support};
use airlock_nix_core::runtime::process;
use airlock_nix_core::store_path::StorePath;
use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Retain recently built fragments across automatic GC without keeping stale packer generations forever.
const FRAGMENT_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Existing guarded store-maintenance entry modes.
#[derive(Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Mode {
    /// Refresh roots, list dead paths, and collect only above the configured size threshold.
    Auto,
    /// Refresh roots and list dead paths without requesting deletion.
    DryRun,
    /// Refresh roots and request collection of all unreachable objects in the private store.
    Run,
    /// Refresh managed roots without invoking Nix garbage collection.
    Roots,
}

/// Resolve existing symlinks and lexical parents even when the final path does not exist.
pub(crate) fn canonical(path: &Path) -> Result<PathBuf> {
    fn resolve(path: &Path, links: &mut usize) -> Result<PathBuf> {
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        let mut output = PathBuf::from("/");
        for component in absolute.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => {
                    output.pop();
                }
                Component::Normal(name) => {
                    output.push(name);
                    match fs::symlink_metadata(&output) {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            *links += 1;
                            ensure!(*links <= 40, "too many symlinks in maintenance path");
                            let target = fs::read_link(&output)?;
                            output.pop();
                            output = resolve(&output.join(target), links)?;
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                _ => anyhow::bail!("unsupported maintenance path"),
            }
        }
        Ok(output)
    }
    resolve(path, &mut 0)
}

/// Match the existing opt-in override spelling exactly.
fn enabled(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

/// Detect a QEMU process using the selected VM directory without executing a process-name regex.
pub(crate) fn vm_running(vm: &Path) -> Result<bool> {
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let Ok(command) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args = command.split(|byte| *byte == 0).collect::<Vec<_>>();
        let qemu = args.first().is_some_and(|program| {
            program
                .windows(b"qemu-system".len())
                .any(|window| window == b"qemu-system")
        });
        if qemu
            && args.iter().any(|argument| {
                argument
                    .windows(vm.as_os_str().as_encoded_bytes().len().max(1))
                    .any(|window| window == vm.as_os_str().as_encoded_bytes())
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Measure allocated storage using the existing system utility rather than traversing Nix objects in Rust.
fn size(root: &Path) -> Result<u64> {
    support::text(Command::new("du").args(["-s", "-B1"]).arg(root))?
        .split_whitespace()
        .next()
        .context("du did not report private-store size")?
        .parse()
        .map_err(Into::into)
}

/// Recorded result of guarded private-store maintenance.
#[derive(Serialize)]
struct CollectionReport<'a> {
    /// Version of the maintenance protocol.
    schema: &'static str,
    /// Maintenance operation requested by the caller.
    mode: Mode,
    /// Canonical disposable data directory.
    data_root: &'a Path,
    /// Private Nix root targeted by the operation.
    nix_root: &'a Path,
    /// Physical store directory within that root.
    store_dir: &'a Path,
    /// Managed GC root directory.
    gcroots_dir: &'a Path,
    /// List of managed roots published by this run.
    root_manifest: PathBuf,
    /// Managed root count after publishing.
    root_count: usize,
    /// Recent cached fragments protected by this run.
    fragment_cache_roots: usize,
    /// Referenced base images absent from the private store.
    missing_backing_images: Vec<MissingBacking>,
    /// Configured automatic threshold in GiB.
    auto_threshold_gib: u64,
    /// Equivalent threshold in bytes.
    threshold_bytes: u64,
    /// Allocated store bytes before collection.
    store_bytes_before: u64,
    /// Allocated store bytes after collection.
    store_bytes_after: u64,
    /// Queried dead paths and collection diagnostics.
    #[serde(flatten)]
    collection: Collection,
    /// Path of this JSON report.
    result_json: &'a Path,
}

impl Mode {
    /// Only explicit collection bypasses the automatic size and liveness thresholds.
    fn collect(self, size: u64, threshold: u64, dead: usize) -> bool {
        match self {
            Self::Run => true,
            Self::Auto => dead > 0 && size >= threshold,
            Self::DryRun | Self::Roots => false,
        }
    }
}

#[derive(Serialize)]
struct Collection {
    /// Count reported by the dead-path query, when requested.
    dead_count: usize,
    /// Whether a deletion command actually ran.
    gc_ran: bool,
    /// Output from the dead-path query.
    dead_log: PathBuf,
    /// Standard error from the dead-path query.
    dead_stderr_log: PathBuf,
    /// Combined garbage collection output.
    gc_log: PathBuf,
}

fn collect(
    env: &Environment,
    mode: Mode,
    nix: &Path,
    logs: &Path,
    before: u64,
    threshold_bytes: u64,
) -> Result<Collection> {
    let program = std::env::var_os("AIRLOCK_NIX_STORE_BIN").unwrap_or_else(|| "nix-store".into());
    let dead_log = logs.join("airlock-store-gc-dead-paths.log");
    let dead_errors = logs.join("airlock-store-gc-dead-paths.stderr.log");
    let gc_log = logs.join("airlock-store-gc.log");
    let mut dead = 0;
    let invoke = |args: &[&str]| {
        process::run(
            Command::new(&program)
                .args(args)
                .envs(&env.values)
                .env("NIX_CONFIG", format!("store = {nix}", nix = nix.display())),
            None,
            Some(Duration::from_secs(3600)),
        )
    };
    if matches!(mode, Mode::Auto | Mode::DryRun) {
        let output = invoke(&["--gc", "--print-dead"])?;
        fs::write(&dead_log, &output.stdout)?;
        fs::write(&dead_errors, &output.stderr)?;
        let paths = output.checked("private-store dead-path query")?;
        dead = std::str::from_utf8(&paths)?
            .lines()
            .filter(|line| line.starts_with("/nix/store/"))
            .count();
    }
    let collected = mode.collect(before, threshold_bytes, dead);
    if collected {
        let output = invoke(&["--gc"])?;
        let mut bytes = output.stdout.clone();
        bytes.extend_from_slice(&output.stderr);
        fs::write(&gc_log, bytes)?;
        output.checked("private-store garbage collection")?;
    }
    Ok(Collection {
        dead_count: dead,
        gc_ran: collected,
        dead_log,
        dead_stderr_log: dead_errors,
        gc_log,
    })
}

/// Refresh guarded roots and invoke Nix only against the selected private root.
pub(crate) fn execute(root: &Path, mode: Mode) -> Result<()> {
    ensure!(
        !enabled("AIRLOCK_USE_HOST_NIX_STORE"),
        "refusing to GC while AIRLOCK_USE_HOST_NIX_STORE=1"
    );
    let env = Environment::load()?;
    let data = canonical(&env.path("AIRLOCK_DATA_ROOT", ""))?;
    let nix = canonical(&env.path("AIRLOCK_NIX_ROOT", ""))?;
    ensure!(
        data.starts_with("/run/media/user/data/airlock")
            || enabled("AIRLOCK_GC_ALLOW_NONSTANDARD_DATA_ROOT"),
        "refusing nonstandard data root: {data}",
        data = data.display()
    );
    ensure!(
        nix == data.join("nix-root")
            && ![Path::new("/"), Path::new("/nix"), Path::new("/nix/store")]
                .contains(&nix.as_path()),
        "refusing AIRLOCK_NIX_ROOT outside the expected Airlock store: {nix}",
        nix = nix.display()
    );
    let store = nix.join("nix/store");
    let managed = nix.join("nix/var/nix/gcroots/airlock");
    ensure!(
        canonical(&store)?.starts_with(&nix) && canonical(&managed)?.starts_with(&nix),
        "private store or managed roots escape the selected Nix root"
    );
    if !store.is_dir() && matches!(mode, Mode::Auto) {
        println!(
            "Airlock store directory is missing; auto GC skipped: {store}",
            store = store.display()
        );
        return Ok(());
    }
    ensure!(
        store.is_dir(),
        "Airlock store directory is missing: {store}",
        store = store.display()
    );
    let logs = airlock_dev_paths::path("AIRLOCK_LOG_DIR", "logs")?;
    let vm = env.path("AIRLOCK_VM_DIR", data.join("vm"));
    let links = env.path("AIRLOCK_RESULT_LINK_DIR", data.join("result-links"));
    let _maintenance = if enabled("AIRLOCK_GC_ALLOW_RUNNING_VM") {
        None
    } else {
        let guard = crate::vm_lifecycle::maintenance(&data)?;
        ensure!(
            !vm_running(&vm)?,
            "refusing to GC while an Airlock QEMU VM appears to be running"
        );
        Some(guard)
    };
    let threshold: u64 = std::env::var("AIRLOCK_GC_AUTO_THRESHOLD_GIB")
        .unwrap_or_else(|_| "150".into())
        .parse()
        .context("AIRLOCK_GC_AUTO_THRESHOLD_GIB must be a non-negative integer")?;
    let threshold_bytes = threshold
        .checked_mul(1024 * 1024 * 1024)
        .context("GC threshold overflow")?;
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(&managed)?;
    let lock = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(data.join("gc.lock"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .context("another Airlock GC operation is running")?;
    let mut missing = Vec::new();
    let mut roots = roots(root, &vm, &links, &logs, &store, &mut missing)?;
    let fragment_cache_roots = if matches!(mode, Mode::Run) {
        0
    } else {
        retain_recent_fragments(&store, &mut roots, SystemTime::now())?
    };
    if !missing.is_empty() {
        retain_previous(&managed, &store, &mut roots)?;
        for gap in &missing {
            eprintln!(
                "Warning: {image} references absent backing object {object}; retaining previous managed roots and collecting only unrelated outputs.",
                image = gap.image.display(),
                object = gap.missing_store_object.display()
            );
        }
    }
    publish(&managed, &roots)?;
    let before = size(&nix)?;
    let collection = collect(&env, mode, &nix, &logs, before, threshold_bytes)?;
    let dead = collection.dead_count;
    let result = logs.join("airlock-store-gc.json");
    support::record(
        &result,
        &serde_json::to_value(CollectionReport {
            schema: "airlock.store-gc.v1",
            mode,
            data_root: &data,
            nix_root: &nix,
            store_dir: &store,
            gcroots_dir: &managed,
            root_manifest: managed.join("manifest.tsv"),
            root_count: roots.len(),
            fragment_cache_roots,
            missing_backing_images: missing,
            auto_threshold_gib: threshold,
            threshold_bytes,
            store_bytes_before: before,
            store_bytes_after: size(&nix)?,
            collection,
            result_json: &result,
        })?,
    )?;
    println!(
        "Airlock data root: {data}\nAirlock Nix root:  {nix}\nRooted paths:     {count}\nFragment cache:   {fragment_cache_roots} roots\nDead path count:  {dead}\nResult JSON:      {result}",
        data = data.display(),
        nix = nix.display(),
        count = roots.len(),
        result = result.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Never delete during observation, even above the automatic threshold.
    #[test]
    fn collection_depends_on_mode_and_observed_dead_objects() {
        assert!(!Mode::DryRun.collect(20, 10, 2));
        assert!(!Mode::Roots.collect(20, 10, 2));
        assert!(!Mode::Auto.collect(20, 10, 0));
        assert!(!Mode::Auto.collect(9, 10, 2));
        assert!(Mode::Auto.collect(10, 10, 1));
        assert!(Mode::Run.collect(0, 10, 0));
    }

    /// A later publication failure must leave the earlier root complete and skip pruning.
    #[test]
    fn partial_root_refresh_keeps_unprocessed_roots() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path();
        let first = PathBuf::from("/nix/store/a");
        let mut roots = BTreeMap::from([(first.clone(), ("first".into(), "test".into()))]);
        publish(directory, &roots)?;
        let link = entries(directory)?
            .into_iter()
            .find(|entry| entry.path().is_symlink())
            .unwrap()
            .path();
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink("previous", &link)?;
        let old = directory.join("old");
        std::os::unix::fs::symlink("retained", &old)?;
        roots.insert("/nix/store/b".into(), ("b".repeat(256), "test".into()));
        assert!(publish(directory, &roots).is_err());
        assert_eq!(fs::read_link(link)?, first);
        assert_eq!(fs::read_link(old)?, Path::new("retained"));
        Ok(())
    }

    /// Routine GC retains complete recent fragments and lets an aged packer cache expire.
    #[test]
    fn fragment_cache_roots_expire_without_accepting_incomplete_outputs() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let store = temporary.path();
        let complete = "11111111111111111111111111111111-airlock-store-fragment-package";
        let incomplete = "22222222222222222222222222222222-airlock-store-fragment-incomplete";
        fs::create_dir(store.join(complete))?;
        fs::write(store.join(complete).join("metadata.json"), "{}")?;
        fs::write(store.join(complete).join("object.tar"), "tar")?;
        fs::create_dir(store.join(incomplete))?;
        let mut roots = BTreeMap::new();

        let now = SystemTime::now();
        assert_eq!(retain_recent_fragments(store, &mut roots, now)?, 1);
        assert!(roots.contains_key(&PathBuf::from(format!("/nix/store/{complete}"))));
        roots.clear();
        assert_eq!(
            retain_recent_fragments(
                store,
                &mut roots,
                now + FRAGMENT_CACHE_MAX_AGE + Duration::from_secs(2)
            )?,
            0
        );
        assert!(roots.is_empty());
        Ok(())
    }

    /// Existing symlink parents are resolved before a missing path's lexical parent components.
    #[test]
    fn canonical_paths_preserve_symlink_parent_semantics() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let nested = temporary.path().join("actual/nested");
        fs::create_dir_all(&nested)?;
        std::os::unix::fs::symlink(&nested, temporary.path().join("alias"))?;
        assert_eq!(
            canonical(&temporary.path().join("alias/../missing"))?,
            temporary.path().join("actual/missing")
        );
        Ok(())
    }

    /// Only selected structured fields retain objects; free-form diagnostic text does not create roots.
    #[test]
    fn structured_gc_roots_ignore_unclassified_strings() {
        let mut paths = Vec::new();
        json_paths(
            &json!({"source":"/nix/store/a-source","nested":[{"output_path":"/nix/store/b-output","log":"/nix/store/c-noise"}]}),
            &mut paths,
        );
        assert_eq!(
            paths.into_iter().collect::<BTreeSet<_>>(),
            [
                "/nix/store/a-source".to_owned(),
                "/nix/store/b-output".to_owned()
            ]
            .into_iter()
            .collect()
        );
    }
}
