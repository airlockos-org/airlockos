//! Prove that pinned builder inputs can build small VM changes without networking.

mod assembly;
mod capture;
mod change;

use assembly::ImageCommand;
use capture::Capture;
#[cfg(test)]
pub(crate) use capture::store_file;
pub(crate) use capture::{input_reference, physical};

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

fn run_trials(
    args: &Args,
    capture: &Capture,
    report: &mut GateReport,
) -> Result<BTreeMap<String, TrialEvidence>> {
    let inputs = &capture.inputs;
    let parent = args.log_dir.join(&capture.fingerprint);
    fs::create_dir_all(&parent)?;
    let logs = tempfile::Builder::new()
        .prefix("trial-")
        .tempdir_in(&parent)?
        .keep();

    let temporary = tempfile::Builder::new()
        .prefix("offline-builder-gate-")
        .tempdir_in(&args.temporary_root)?;
    let trials = (|| -> Result<()> {
        let staged = trial::stage(args, inputs, &temporary)?;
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
    Ok(evidence)
}

fn run_gate(args: &Args, report: &mut GateReport, output: Option<&ImageCommand>) -> Result<()> {
    let acceptance = airlock_nix_core::runtime::progress::Span::start("offline-acceptance");
    let capture = Capture::open(args)?;
    let Capture {
        inputs,
        identity: captured,
        fingerprint,
    } = &capture;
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
        valid_receipt(&receipt_path, fingerprint, captured).filter(|_| !args.force)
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

        let evidence = run_trials(args, &capture, report)?;
        report.evidence = Some(evidence.clone());

        capture.recheck(args, "during offline trials")?;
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

    capture.recheck(args, "before image assembly")?;
    report.receipt = Some(receipt_path);
    acceptance.complete();
    if let Some(output) = output {
        let result = airlock_nix_core::runtime::progress::phase("image-assembly", || {
            output.assemble(args, &capture)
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
    let output = ImageCommand::parse(&args.image_command)?;
    let _output_lock = output
        .as_ref()
        .map(|command| {
            let output = &command.target;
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
    let outcome = run_gate(&args, &mut report, output.as_ref());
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
