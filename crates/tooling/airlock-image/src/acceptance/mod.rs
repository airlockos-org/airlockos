//! Prove that pinned builder inputs can build small VM changes without networking.

mod change;

pub(crate) mod trial;

mod usb_manifest;

use change::TrialChange;

use crate::support::{atomic_json, digest, file_digest, json, output, read};
use airlock_nix_core::{
    configuration::{AttemptStatus, OfflineInputs},
    flake_lock::FlakeLock,
    identity::{GitRevision, LockHash},
    path_info::{NarMetadata, PathInfo},
    store_path::{StoreArtifact, StorePath},
};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};

const RECEIPT_SCHEMA: &str = "airlock.offline-builder-receipt.v1";

const REPORT_SCHEMA: &str = "airlock.offline-builder-gate.v2";

/// Generated personal VM module modified only inside isolated acceptance checkouts.
pub(crate) const MODULE: &str = "generated/machine/usr-home.nix";

/// Exercise both filesystem contents and an upstream service setting without networking.
pub(crate) const SCENARIOS: [(&str, TrialChange); 2] = [
    ("etc-marker", TrialChange::EtcMarker),
    ("service-setting", TrialChange::ServiceSetting),
];

#[derive(Parser)]
#[command(
    about = "Cached offline acceptance trials using only the image's pinned inputs",
    version
)]
pub(crate) struct Args {
    // Logical closure directory containing store-paths and Nix registration.
    #[arg(long)]
    closure: PathBuf,
    // Clean committed configuration repository to exercise in temporary copies.
    #[arg(long)]
    machine: PathBuf,
    // Complete emitted machine tree, kept outside the committed source checkout.
    #[arg(long)]
    prepared_machine: PathBuf,
    // Exact pinned flake-source manifest used by the image.
    #[arg(long)]
    manifest: PathBuf,
    // Exact committed source archive supplied to the image.
    #[arg(long)]
    seed_archive: PathBuf,
    // Physical root holding the isolated Nix store, or / for the host store.
    #[arg(long)]
    source_store_root: PathBuf,
    // Logical Nix executable from the builder closure.
    #[arg(long)]
    nix_bin: PathBuf,
    // Persistent acceptance diagnostics and final machine-readable report.
    #[arg(long)]
    log_dir: PathBuf,
    // Passing receipts and immutable snapshots keyed by their input fingerprint.
    #[arg(long)]
    cache_dir: PathBuf,
    // Location for temporary, independently registered trial stores.
    #[arg(long)]
    temporary_root: PathBuf,
    // Maximum wall-clock seconds for each isolated build trial.
    #[arg(long, default_value = "1800", value_parser = clap::value_parser!(u64).range(1..))]
    timeout: u64,
    // Discard a previous receipt and prove both trials again.
    #[arg(long)]
    force: bool,
    // Persistent USB build record, independent of the installer's private output link.
    #[arg(long, requires = "image_command")]
    usb_workspace: Option<PathBuf>,
    // Optional image builder and arguments, invoked only after acceptance.
    #[arg(long, num_args = 1.., allow_hyphen_values = true)]
    image_command: Vec<OsString>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct TrialResult {
    // New NixOS system built without preseeded final outputs or substituters.
    system: StorePath,
    // Trial duration for diagnostics; cache validation requires a finite value.
    elapsed_seconds: f64,
}

struct TrialSource {
    // Admitted source directory within the immutable store.
    path: StoreArtifact,
    // The Git revision paired with the archived bytes by the machine lock.
    revision: Option<GitRevision>,
}

struct Inputs {
    // Keep the closure metadata and every builder input rooted until checks and publication finish.
    _roots: tempfile::TempDir,
    // Committed machine revision, checked again before publishing evidence.
    revision: String,
    // Digest of the machine lock file used by both trials and the image.
    lock_hash: String,
    // Exact admitted object roots; no other host store objects are mounted.
    paths: BTreeSet<String>,
    // Registered Nix metadata for the admitted closure.
    registration: String,
    // Pinned flake input spellings, preserving subdirectory identities.
    sources: BTreeMap<String, TrialSource>,
    // Manifest bytes parsed above; later hashes must describe that same snapshot.
    manifest_hash: String,
    // Path-list bytes used to create the trial store, including their ordering.
    paths_hash: String,
}

pub(crate) fn physical(root: &Path, logical: &str) -> Result<PathBuf> {
    store_root(logical)?;
    ensure!(
        Path::new(logical)
            .components()
            .skip(1)
            .all(|c| matches!(c, std::path::Component::Normal(_))),
        "invalid logical store path"
    );
    Ok(root.join(logical.trim_start_matches('/')))
}

pub(crate) fn store_root(path: &str) -> Result<String> {
    Ok(path.parse::<StoreArtifact>()?.object().to_string())
}

/// Select the source directory and preserve any verified Git revision for Nix evaluation.
/// A `dir` query changes flake lookup but leaves a raw input's source at the repository root.
pub(crate) fn input_reference(path: &str, revision: Option<&GitRevision>) -> Result<String> {
    store_root(path)?;
    let mut encoded = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }

    if let Some(revision) = revision {
        encoded.push_str("?rev=");
        encoded.push_str(revision.as_str());
    }
    Ok(format!("path:{encoded}"))
}

pub(crate) fn store_file(root: &Path, logical: &str) -> Result<PathBuf> {
    store_root(logical)?;
    let mut resolved = PathBuf::from("nix/store");
    let mut pending = std::collections::VecDeque::from(
        Path::new(logical)
            .strip_prefix("/nix/store")?
            .components()
            .map(|part| part.as_os_str().to_owned())
            .collect::<Vec<_>>(),
    );
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            ensure!(
                resolved.pop() && resolved.starts_with("nix/store"),
                "Nix tool link escapes its store"
            );
            continue;
        }
        let candidate = root.join(&resolved).join(&part);
        let info = fs::symlink_metadata(&candidate)?;
        if info.is_symlink() {
            links += 1;
            ensure!(
                links <= 40,
                "Nix tool has too many symbolic links: {logical}"
            );
            let target = fs::read_link(&candidate)?;
            let target = if target.is_absolute() {
                store_root(target.to_str().context("non-UTF-8 tool link")?)?;
                resolved = PathBuf::from("nix/store");
                target.strip_prefix("/nix/store")?.to_owned()
            } else {
                target
            };
            for component in target.components().rev() {
                pending.push_front(component.as_os_str().to_owned());
            }
        } else {
            resolved.push(part);
        }
    }
    ensure!(
        resolved != Path::new("nix/store"),
        "Nix tool is not a store object"
    );
    Ok(root.join(resolved))
}

fn git(args: &Args, arguments: &[&str]) -> Result<String> {
    output(
        Command::new("git")
            .arg("-C")
            .arg(&args.machine)
            .args(arguments),
    )
}

/// Bind offline trials to a clean source revision and every byte in its prepared machine tree.
fn prepared_identity(args: &Args, inputs: &Inputs) -> Result<String> {
    let source: airlock_nix_core::configuration::CapturedSource = serde_json::from_reader(
        fs::File::open(args.prepared_machine.join("airlock-source.json"))?,
    )?;
    ensure!(
        source.revision.as_str() == inputs.revision && source.dirty == Some(false),
        "prepared machine does not match the committed source"
    );
    ensure!(
        file_digest(&args.prepared_machine.join("flake.lock"))? == inputs.lock_hash,
        "prepared machine lock differs from committed source"
    );
    let mut files = BTreeMap::new();
    prepared_files(&args.prepared_machine, &args.prepared_machine, &mut files)?;

    Ok(digest(&serde_json::to_vec(&files)?))
}

/// Inventory prepared files without following links or capturing workstation build output.
fn prepared_files(
    root: &Path,
    directory: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<()> {
    ensure!(
        !directory.join(".git").exists(),
        "offline trials require prepared source without Git metadata"
    );
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            prepared_files(root, &path, files)?;
        } else {
            let content = if metadata.file_type().is_symlink() {
                digest(fs::read_link(&path)?.as_os_str().as_encoded_bytes())
            } else {
                file_digest(&path)?
            };
            files.insert(
                path.strip_prefix(root)?.to_string_lossy().into_owned(),
                format!("{mode:o}:{content}", mode = metadata.mode()),
            );
        }
    }

    Ok(())
}

fn source_unchanged(args: &Args, inputs: &Inputs) -> Result<()> {
    ensure!(
        git(args, &["status", "--porcelain"])?.is_empty()
            && git(args, &["rev-parse", "HEAD"])? == inputs.revision
            && file_digest(&args.machine.join("flake.lock"))? == inputs.lock_hash,
        "machine source changed during offline acceptance"
    );
    Ok(())
}

fn trial_sources(
    args: &Args,
    lock: &FlakeLock,
    archived: BTreeMap<String, StoreArtifact>,
) -> Result<BTreeMap<String, TrialSource>> {
    let mut sources = BTreeMap::new();
    let mut git_hashes = BTreeMap::new();
    let root_node = lock
        .nodes
        .get(&lock.root)
        .context("missing flake lock root")?;
    for (name, path) in archived {
        let mut node_id = lock.root.as_str();
        let mut node = root_node;
        for input in name.split('/') {
            (node_id, node) = lock.direct_input(node_id, input)?;
        }
        let locked = node.locked.as_ref().context("unlocked trial input")?;
        let revision = if locked.kind.as_deref() == Some("git") {
            let root = path.object();
            let directory = Path::new(path.as_str()).strip_prefix(root.as_str())?;
            ensure!(
                directory == Path::new(locked.dir.as_deref().unwrap_or_default()),
                "archived source directory differs from the locked input: {name}"
            );
            let hash = locked
                .nar_hash
                .clone()
                .context("Git input lacks a NAR hash")?;
            if let Some(previous) = git_hashes.insert(root, hash.clone()) {
                ensure!(previous == hash, "conflicting Git source hashes: {name}");
            }
            Some(locked.git_revision()?)
        } else {
            None
        };
        sources.insert(name, TrialSource { path, revision });
    }
    if !git_hashes.is_empty() {
        let listing = output(
            Command::new("nix")
                .args(["--extra-experimental-features", "nix-command", "path-info"])
                .arg("--store")
                .arg(&args.source_store_root)
                .args(["--offline", "--json"])
                .args(git_hashes.keys().map(StorePath::as_str)),
        )?;
        let paths = serde_json::from_str::<PathInfo<NarMetadata>>(&listing)?.into_paths()?;
        for (root, expected) in git_hashes {
            ensure!(
                paths
                    .get(&root)
                    .is_some_and(|info| info.nar_hash == expected),
                "archived Git source hash differs from the machine lock: {root}"
            );
        }
    }
    Ok(sources)
}

fn inputs(args: &Args) -> Result<Inputs> {
    ensure!(
        git(args, &["status", "--porcelain"])?.is_empty(),
        "machine source must be committed before the offline gate"
    );
    let revision = git(args, &["rev-parse", "HEAD"])?;
    let lock_path = args.machine.join("flake.lock");
    let lock_bytes = read(&lock_path, 32 * 1024 * 1024)?;
    let lock_hash = digest(&lock_bytes);
    let lock: FlakeLock = airlock_nix_core::state::parse_json(&lock_bytes, &lock_path)?;
    let manifest_bytes = read(&args.manifest, 32 * 1024 * 1024)?;
    let manifest: OfflineInputs =
        airlock_nix_core::state::parse_json(&manifest_bytes, &args.manifest)?;
    ensure!(
        manifest
            .revision
            .as_ref()
            .is_some_and(|source| source.as_str() == revision),
        "offline input manifest differs from machine revision"
    );
    ensure!(
        manifest.lock_hash.as_str() == lock_hash,
        "offline input manifest differs from machine lock"
    );
    ensure!(
        !manifest.inputs.is_empty(),
        "offline input manifest has no inputs"
    );

    let closure = physical(
        &args.source_store_root,
        args.closure.to_str().context("closure path is not UTF-8")?,
    )?;
    let path_bytes = read(&closure.join("store-paths"), 32 * 1024 * 1024)?;
    let paths: BTreeSet<_> = std::str::from_utf8(&path_bytes)?
        .lines()
        .map(str::to_owned)
        .collect();
    ensure!(!paths.is_empty(), "invalid builder input closure");
    for path in &paths {
        let _: StorePath = path.parse()?;
    }

    let roots = tempfile::Builder::new()
        .prefix("airlock-builder-roots-")
        .tempdir_in(&args.temporary_root)?;
    output(
        Command::new("nix-store")
            .arg("--store")
            .arg(&args.source_store_root)
            .arg("--add-root")
            .arg(roots.path().join("input"))
            .arg("--indirect")
            .arg("--realise")
            .arg(&args.closure)
            .args(&paths),
    )?;
    for path in &paths {
        ensure!(
            physical(&args.source_store_root, path)?.exists(),
            "builder input closure is incomplete after realization"
        );
    }
    for path in manifest.inputs.values() {
        ensure!(
            paths.contains(path.object().as_str()),
            "flake source is absent from builder input closure"
        );
    }
    let nix_path = args.nix_bin.to_str().context("Nix path is not UTF-8")?;
    ensure!(
        paths.contains(&store_root(nix_path)?) && nix_path.ends_with("/bin/nix"),
        "builder Nix is absent from builder input closure"
    );

    let registration = String::from_utf8(read(&closure.join("registration"), 32 * 1024 * 1024)?)?;
    Ok(Inputs {
        _roots: roots,
        revision,
        lock_hash,
        paths,
        registration,
        sources: trial_sources(args, &lock, manifest.inputs)?,
        manifest_hash: digest(&manifest_bytes),
        paths_hash: digest(&path_bytes),
    })
}

fn executable(name: &str) -> Result<PathBuf> {
    let paths = std::env::var_os("PATH").context("PATH unavailable")?;
    std::env::split_paths(&paths)
        .map(|directory| directory.join(name))
        .find(|p| p.is_file())
        .with_context(|| format!("{name} is unavailable"))
}

/// Digests of the original bytes used by the trial and assembly operations.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct AcceptanceHashes {
    /// Digest of the committed prepared machine source tree inventory.
    prepared_machine: String,
    /// Exact seed archive handed to image assembly.
    seed_archive: String,
    /// Exact original offline input manifest bytes.
    manifest: String,
    /// Exact closure inventory bytes, including input order.
    closure_paths: String,
    /// Registration bytes loaded by the trial store.
    registration: String,
    /// Executable that runs the trial and verifies the cached results.
    runner: String,
    /// Resolved Nix executable from the admitted store.
    nix_binary: String,
    /// Bubblewrap executable used to isolate each trial.
    bwrap_binary: String,
    /// Image authoring source consumed by the enclosing operation.
    image_authoring: String,
    /// Prepared image-store source consumed by the enclosing operation.
    prepared_store: String,
}

/// Fixed fingerprint input for the offline acceptance cache.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
struct AcceptanceIdentity {
    /// Cache input protocol version.
    schema: String,
    /// Exact reviewed machine revision.
    revision: GitRevision,
    /// Digest of the reviewed flake lock.
    lock_hash: LockHash,
    /// Selected builder closure path.
    closure: PathBuf,
    /// Nix executable requested through the admitted store.
    nix_bin: PathBuf,
    /// Host Nix version used for transport and store setup.
    host_nix_version: String,
    /// Architecture used for offline guest trials.
    target_system: String,
    /// Per-trial execution limit in seconds.
    trial_timeout_seconds: u64,
    /// Canonical store root used to read the admitted closure.
    source_store_root: PathBuf,
    /// Isolation contract used for the trial build.
    isolation: String,
    /// Number of admitted store paths available to the trial.
    paths: usize,
    /// Byte-level identities of the original trial inputs.
    hashes: AcceptanceHashes,
}

impl AcceptanceIdentity {
    /// Preserve the digest of the original sorted JSON representation.
    fn fingerprint(&self) -> Result<String> {
        let document = serde_json::to_value(self)?;
        Ok(digest(&serde_json::to_vec(&document)?))
    }
}

fn identity(args: &Args, inputs: &Inputs) -> Result<AcceptanceIdentity> {
    let closure = physical(
        &args.source_store_root,
        args.closure.to_str().context("closure UTF-8")?,
    )?;
    ensure!(
        file_digest(&closure.join("registration"))? == digest(inputs.registration.as_bytes()),
        "builder registration changed during offline acceptance"
    );

    ensure!(
        file_digest(&args.manifest)? == inputs.manifest_hash,
        "builder manifest changed during offline acceptance"
    );
    ensure!(
        file_digest(&closure.join("store-paths"))? == inputs.paths_hash,
        "builder path list changed during offline acceptance"
    );

    let prepared = prepared_identity(args, inputs)?;
    let hashes = AcceptanceHashes {
        prepared_machine: prepared,
        seed_archive: file_digest(&args.seed_archive)?,
        manifest: inputs.manifest_hash.clone(),
        closure_paths: inputs.paths_hash.clone(),
        registration: digest(inputs.registration.as_bytes()),
        runner: file_digest(&std::env::current_exe()?)?,
        nix_binary: file_digest(&store_file(
            &args.source_store_root,
            args.nix_bin.to_str().context("Nix UTF-8")?,
        )?)?,
        bwrap_binary: file_digest(&executable("bwrap")?)?,
        image_authoring: file_digest(Path::new("crates/airlock-config/src/flakes/development.rs"))?,
        prepared_store: file_digest(Path::new("crates/airlock-config/src/image/store.rs"))?,
    };
    Ok(AcceptanceIdentity {
        schema: RECEIPT_SCHEMA.into(),
        revision: inputs.revision.parse()?,
        lock_hash: inputs.lock_hash.parse()?,
        closure: args.closure.clone(),
        nix_bin: args.nix_bin.clone(),
        host_nix_version: output(Command::new("nix").arg("--version"))?,
        target_system: "x86_64-linux".into(),
        trial_timeout_seconds: args.timeout,
        source_store_root: fs::canonicalize(&args.source_store_root)?,
        isolation: "bwrap-unshare-net-empty-store-no-substitutes-sandbox-v2".into(),
        paths: inputs.paths.len(),
        hashes,
    })
}

#[derive(Deserialize, Serialize)]
struct AcceptanceReceipt {
    // Cache receipt version.
    schema: String,
    // Digest of the exact trial inputs.
    fingerprint: String,
    // Outcome recorded after all trials.
    status: AttemptStatus,
    // Exact input identity retained for equality and diagnosis.
    identity: AcceptanceIdentity,
    // Outcome and timing for each required scenario.
    scenarios: BTreeMap<String, TrialResult>,
    // Evidence retained for each required scenario.
    evidence: BTreeMap<String, TrialEvidence>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrialEvidence {
    // Path to the captured scenario output.
    stdout: PathBuf,
    // Path to the captured scenario diagnostics.
    stderr: PathBuf,
}

fn valid_receipt(
    path: &Path,
    fingerprint: &str,
    identity: &AcceptanceIdentity,
) -> Option<AcceptanceReceipt> {
    let receipt: AcceptanceReceipt = json(path).ok()?;
    if receipt.schema != RECEIPT_SCHEMA
        || receipt.fingerprint != fingerprint
        || receipt.status != AttemptStatus::Passed
        || receipt.identity != *identity
        || receipt.scenarios.len() != SCENARIOS.len()
        || receipt.evidence.len() != SCENARIOS.len()
    {
        return None;
    }
    for (name, _) in SCENARIOS {
        let result = receipt.scenarios.get(name)?;
        if !result.elapsed_seconds.is_finite() || result.elapsed_seconds < 0.0 {
            return None;
        }
        let files = receipt.evidence.get(name)?;
        if !files.stdout.is_file() || !files.stderr.is_file() {
            return None;
        }
    }
    Some(receipt)
}

fn lock(path: &Path, reason: &str) -> Result<File> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    ensure!(
        file.metadata()?.is_file()
            && file.metadata()?.nlink() == 1
            && file.metadata()?.uid() == rustix::process::geteuid().as_raw(),
        "acceptance lock must be a single-link regular file owned by this user"
    );
    if let Err(error) =
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
    {
        if error != rustix::io::Errno::WOULDBLOCK {
            return Err(error.into());
        }
        let mut owner = String::new();
        file.seek(SeekFrom::Start(0))?;
        (&file).take(4096).read_to_string(&mut owner)?;
        eprintln!("Offline acceptance is locked: {owner}");
        anyhow::bail!(
            "another offline acceptance operation owns {}",
            path.display()
        );
    }

    #[derive(Serialize)]
    struct LockOwner<'a> {
        /// Process that acquired the offline acceptance lock.
        pid: u32,
        /// Tool that published the owner metadata.
        entity: &'static str,
        /// Operator-facing purpose of the acceptance run.
        reason: &'a str,
    }

    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    serde_json::to_writer(
        &mut file,
        &LockOwner {
            pid: std::process::id(),
            entity: "airlock-image-check",
            reason,
        },
    )?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(file)
}

#[derive(Default, Serialize)]
#[serde(rename_all = "snake_case")]
enum GateStatus {
    /// Evidence may be partial while the gate is running.
    #[default]
    Running,
    /// All requested trials and assembly completed.
    Passed,
    /// The gate stopped before completing its requested work.
    Failed,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum CacheUse {
    /// Verified previous trial evidence was reused.
    Hit,
    /// No valid evidence was cached.
    Miss,
    /// The caller requested a new trial despite any cached result.
    Forced,
}

#[derive(Default, Serialize)]
struct GateReport {
    /// Wire version of the operator report.
    schema: &'static str,
    /// Current gate outcome.
    status: GateStatus,
    /// Completed trial results, including partial progress after failure.
    scenarios: BTreeMap<String, TrialResult>,
    /// Digest covering the captured inputs.
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    /// Candidate source revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<String>,
    /// Candidate lock digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    lock_hash: Option<String>,
    /// Count of admitted baseline store paths.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_paths: Option<usize>,
    /// Whether this invocation reused cached trials.
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<CacheUse>,
    /// Files captured for each completed scenario.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<BTreeMap<String, TrialEvidence>>,
    /// Cache receipt selected after verifying every trial.
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<PathBuf>,
    /// Outcome of image assembly and publication, when attempted.
    #[serde(skip_serializing_if = "Option::is_none")]
    image_status: Option<AttemptStatus>,
    /// Operator diagnostic from the first failing gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_gate(args: &Args, report: &mut GateReport, output: Option<&Path>) -> Result<()> {
    let acceptance = airlock_nix_core::runtime::progress::Span::start("offline-acceptance");
    let inputs = inputs(args)?;
    let captured = identity(args, &inputs)?;
    let fingerprint = captured.fingerprint()?;
    report.fingerprint = Some(fingerprint.clone());
    report.revision = Some(inputs.revision.clone());
    report.lock_hash = Some(inputs.lock_hash.clone());
    report.baseline_paths = Some(inputs.paths.len());

    let receipt_path = args.cache_dir.join(format!("{fingerprint}.json"));
    let _lock = lock(
        &args.cache_dir.join(format!("{fingerprint}.lock")),
        "verify pinned builder inputs",
    )?;
    if let Some(cached) =
        valid_receipt(&receipt_path, &fingerprint, &captured).filter(|_| !args.force)
    {
        report.cache = Some(CacheUse::Hit);
        report.scenarios = cached.scenarios;
        report.evidence = Some(cached.evidence);
        println!("offline builder acceptance: cache hit {fingerprint}");
    } else {
        let cache = if args.force { "forced" } else { "miss" };
        report.cache = Some(if args.force {
            CacheUse::Forced
        } else {
            CacheUse::Miss
        });
        println!("offline builder acceptance: {cache} {fingerprint}");
        if receipt_path.try_exists()? {
            fs::remove_file(&receipt_path)?;
        }

        let parent = args.log_dir.join(&fingerprint);
        fs::create_dir_all(&parent)?;
        let logs = tempfile::Builder::new()
            .prefix("trial-")
            .tempdir_in(&parent)?
            .keep();

        let temporary = tempfile::Builder::new()
            .prefix("offline-builder-gate-")
            .tempdir_in(&args.temporary_root)?;
        let trials = (|| -> Result<()> {
            let staged = trial::stage(args, &inputs, &temporary)?;
            for (name, change) in SCENARIOS {
                let result = trial::run(args, name, change, &staged, &logs)?;
                report.scenarios.insert(name.to_owned(), result);
            }

            Ok(())
        })();

        // Archive copies retain read-only store permissions. Restore owner write
        // permission after the child exits, including failed trials, so cleanup
        // removes the selected inputs rather than silently leaving extra copies.
        crate::support::output(
            Command::new("chmod")
                .args(["--recursive", "u+rwX", "--"])
                .arg(temporary.path()),
        )?;
        temporary
            .close()
            .context("remove temporary offline build stores")?;
        trials?;

        let evidence = SCENARIOS
            .iter()
            .map(|(name, _)| {
                let files = TrialEvidence {
                    stdout: fs::canonicalize(logs.join(format!("{name}.stdout")))?,
                    stderr: fs::canonicalize(logs.join(format!("{name}.stderr")))?,
                };
                Ok(((*name).to_owned(), files))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        report.evidence = Some(evidence.clone());

        source_unchanged(args, &inputs)?;
        ensure!(
            identity(args, &inputs)?.fingerprint()? == fingerprint,
            "builder inputs changed during offline trials"
        );
        atomic_json(
            &receipt_path,
            &AcceptanceReceipt {
                schema: RECEIPT_SCHEMA.into(),
                status: AttemptStatus::Passed,
                fingerprint: fingerprint.clone(),
                identity: captured.clone(),
                scenarios: report.scenarios.clone(),
                evidence,
            },
        )?;
    }

    source_unchanged(args, &inputs)?;
    ensure!(
        identity(args, &inputs)?.fingerprint()? == fingerprint,
        "builder inputs changed before image assembly"
    );
    report.receipt = Some(receipt_path);
    acceptance.complete();
    if let Some(output) = output {
        let result = airlock_nix_core::runtime::progress::phase("image-assembly", || {
            assemble(args, &inputs, &captured, &fingerprint, output)
        });
        report.image_status = Some(if result.is_ok() {
            AttemptStatus::Passed
        } else {
            AttemptStatus::Failed
        });
        result?;
    }
    report.status = GateStatus::Passed;
    Ok(())
}

fn output_link(command: &[OsString]) -> Result<Option<PathBuf>> {
    if command.is_empty() {
        return Ok(None);
    }
    ensure!(
        !command
            .iter()
            .any(|arg| arg.as_encoded_bytes().starts_with(b"--out-link=")),
        "image command requires one separate --out-link argument"
    );
    let positions: Vec<_> = command
        .iter()
        .enumerate()
        .filter(|(_, word)| *word == "--out-link")
        .map(|(i, _)| i)
        .collect();
    ensure!(
        positions.len() == 1,
        "image command requires exactly one --out-link"
    );
    let target = PathBuf::from(
        command
            .get(positions[0] + 1)
            .context("image command needs --out-link value")?,
    );
    let name = target
        .file_name()
        .context("image output must name a file")?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    Ok(Some(fs::canonicalize(parent)?.join(name)))
}

fn assemble(
    args: &Args,
    inputs: &Inputs,
    captured: &AcceptanceIdentity,
    fingerprint: &str,
    final_link: &Path,
) -> Result<()> {
    let _workspace_lock = args
        .usb_workspace
        .as_ref()
        .map(|path| -> Result<File> {
            fs::create_dir_all(path)?;
            lock(&path.join("build.lock"), "assemble USB image")
        })
        .transpose()?;
    let parent = args.cache_dir.join("snapshots");
    fs::create_dir_all(&parent)?;
    let snapshot = tempfile::Builder::new()
        .prefix(&format!("{fingerprint}-"))
        .tempdir_in(&parent)?;
    for (name, source) in [
        ("seed.tar.gz", &args.seed_archive),
        ("inputs.json", &args.manifest),
    ] {
        fs::copy(source, snapshot.path().join(name))?;
    }
    let matches = || -> Result<bool> {
        Ok(
            file_digest(&snapshot.path().join("seed.tar.gz"))? == captured.hashes.seed_archive
                && file_digest(&snapshot.path().join("inputs.json"))? == captured.hashes.manifest,
        )
    };
    ensure!(matches()?, "image input snapshot changed before assembly");

    let mut command = args.image_command.clone();
    if command.first().is_some_and(|s| s == "--") {
        command.remove(0);
    }
    let index = command
        .iter()
        .position(|word| word == "--out-link")
        .context("image command needs --out-link")?
        + 1;
    let link_parent = final_link.parent().context("image output parent")?;
    let staging = tempfile::Builder::new()
        .prefix(".airlock-image-")
        .tempdir_in(link_parent)?;
    let temporary_link = staging.path().join("result");
    command[index] = temporary_link.as_os_str().into();
    println!("offline builder acceptance: assembling image");

    let status = Command::new(&command[0])
        .args(&command[1..])
        .env(
            "AIRLOCK_MACHINE_SEED_ARCHIVE",
            fs::canonicalize(snapshot.path().join("seed.tar.gz"))?,
        )
        .env(
            "AIRLOCK_MACHINE_OFFLINE_INPUTS",
            fs::canonicalize(snapshot.path().join("inputs.json"))?,
        )
        .status()?;
    ensure!(status.success(), "image assembly failed with {status}");
    source_unchanged(args, inputs)?;
    ensure!(
        identity(args, inputs)?.fingerprint()? == fingerprint,
        "builder inputs changed during image assembly"
    );
    ensure!(matches()?, "image input snapshot changed during assembly");
    ensure!(
        temporary_link.is_symlink(),
        "image builder returned no result link"
    );

    let result = fs::read_link(&temporary_link)?;
    let result: StorePath = result.to_str().context("non-UTF-8 image result")?.parse()?;
    let manifest = args
        .usb_workspace
        .as_ref()
        .map(|workspace| {
            usb_manifest::capture(args, captured, fingerprint, &result)
                .map(|record| (workspace.join("manifest.json"), record))
        })
        .transpose()?;

    // Register the final link through Nix itself. Renaming its temporary link
    // would leave the indirect GC root pointing at a now-absent pathname.
    output(
        Command::new("nix-store")
            .arg("--store")
            .arg(&args.source_store_root)
            .arg("--add-root")
            .arg(final_link)
            .arg("--indirect")
            .arg("--realise")
            .arg(result.as_str()),
    )?;
    airlock_fs::sync_published_parent(final_link)?;
    ensure!(
        fs::read_link(final_link)? == Path::new(result.as_str()),
        "Nix published an unexpected image result"
    );

    if let Some((path, record)) = manifest {
        atomic_json(&path, &record)?;
    }
    Ok(())
}

pub(crate) fn main() -> Result<()> {
    let mut args = Args::parse();
    for path in [
        &mut args.machine,
        &mut args.prepared_machine,
        &mut args.manifest,
        &mut args.seed_archive,
        &mut args.source_store_root,
    ] {
        *path = fs::canonicalize(&path)?;
    }
    for path in [
        &mut args.log_dir,
        &mut args.cache_dir,
        &mut args.temporary_root,
    ] {
        fs::create_dir_all(&path)?;
        *path = fs::canonicalize(&path)?;
    }

    let _report_lock = lock(
        &args.log_dir.join("report.lock"),
        "record offline acceptance progress",
    )?;
    let output = output_link(&args.image_command)?;
    let _output_lock = output
        .as_ref()
        .map(|output| {
            let parent = output.parent().context("image output parent")?;
            let key = digest(output.as_os_str().as_encoded_bytes());
            lock(
                &parent.join(format!(".airlock-image-{key}.lock")),
                &format!("publish checked image at {}", output.display()),
            )
        })
        .transpose()?;

    let mut report = GateReport {
        schema: REPORT_SCHEMA,
        ..GateReport::default()
    };
    let outcome = run_gate(&args, &mut report, output.as_deref());
    if let Err(error) = &outcome {
        report.status = GateStatus::Failed;
        report.error = Some(format!("{error:#}"));
    }

    atomic_json(&args.log_dir.join("report.json"), &report)?;
    println!("{}", serde_json::to_string(&report)?);
    outcome.with_context(|| {
        let report_path = args.log_dir.join("report.json");
        if report.image_status == Some(AttemptStatus::Failed) {
            format!(
                "Image assembly failed after offline checks passed. The Nix store is at {store}. See {path}",
                store = args.source_store_root.join("nix/store").display(),
                path = report_path.display(),
            )
        } else {
            format!("Offline acceptance failed. See {path}", path = report_path.display())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The typed fingerprint input has the same bytes as the original fixed JSON document.
    #[test]
    fn acceptance_identity_preserves_previous_fingerprint_bytes() -> Result<()> {
        let original = json!({
            "schema": RECEIPT_SCHEMA,
            "revision": "a".repeat(40),
            "lock_hash": "b".repeat(64),
            "closure": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure",
            "nix_bin": "/nix/store/cccccccccccccccccccccccccccccccc-nix/bin/nix",
            "host_nix_version": "nix test version",
            "target_system": "x86_64-linux",
            "trial_timeout_seconds": 360,
            "source_store_root": "/store with spaces",
            "isolation": "bwrap-unshare-net-empty-store-no-substitutes-sandbox-v2",
            "paths": 3,
            "hashes": {
                "prepared_machine": "prepared",
                "seed_archive": "seed",
                "manifest": "manifest",
                "closure_paths": "paths",
                "registration": "registration",
                "runner": "runner",
                "nix_binary": "nix",
                "bwrap_binary": "bwrap",
                "image_authoring": "authoring",
                "prepared_store": "store"
            },
        });
        let capture = AcceptanceIdentity {
            schema: RECEIPT_SCHEMA.into(),
            revision: "a".repeat(40).parse()?,
            lock_hash: "b".repeat(64).parse()?,
            closure: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure".into(),
            nix_bin: "/nix/store/cccccccccccccccccccccccccccccccc-nix/bin/nix".into(),
            host_nix_version: "nix test version".into(),
            target_system: "x86_64-linux".into(),
            trial_timeout_seconds: 360,
            source_store_root: "/store with spaces".into(),
            isolation: "bwrap-unshare-net-empty-store-no-substitutes-sandbox-v2".into(),
            paths: 3,
            hashes: AcceptanceHashes {
                prepared_machine: "prepared".into(),
                seed_archive: "seed".into(),
                manifest: "manifest".into(),
                closure_paths: "paths".into(),
                registration: "registration".into(),
                runner: "runner".into(),
                nix_binary: "nix".into(),
                bwrap_binary: "bwrap".into(),
                image_authoring: "authoring".into(),
                prepared_store: "store".into(),
            },
        };
        let document = serde_json::to_value(&capture)?;
        let fingerprint = capture.fingerprint()?;
        let bytes = serde_json::to_vec(&original)?;
        assert_eq!(serde_json::to_vec(&document)?, bytes);
        assert_eq!(fingerprint, digest(&bytes));
        Ok(())
    }
}
