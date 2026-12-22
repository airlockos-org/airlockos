//! A cached trial must still describe the exact captured inputs and recorded system.
//! Keep the per-input lock and the rooted capture alive through assembly.
use super::*;
use airlock_nix_core::runtime::nix_single_build_output;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct TrialEvidence {
    // Path to the captured scenario output.
    pub(super) stdout: PathBuf,
    // Path to the captured scenario diagnostics.
    pub(super) stderr: PathBuf,
}

impl TrialEvidence {
    fn at(directory: &Path, name: &str) -> Self {
        Self {
            stdout: directory.join(format!("{name}.stdout")),
            stderr: directory.join(format!("{name}.stderr")),
        }
    }

    pub(super) fn system(&self, paths: &BTreeSet<String>) -> Result<StorePath> {
        for path in [&self.stdout, &self.stderr] {
            ensure!(
                path.symlink_metadata()?.is_file(),
                "expected regular trial log: {}",
                path.display()
            );
        }
        let bytes = read(
            &self.stdout,
            airlock_nix_core::runtime::process::LIMIT as u64,
        )?;
        let system = nix_single_build_output(&bytes).context("offline trial system output")?;
        ensure!(
            !paths.contains(system.as_str()),
            "offline trial reused a preseeded final system: {system}"
        );
        Ok(system)
    }
}

fn cached(path: &Path, capture: &Capture) -> Option<AcceptanceReceipt> {
    let receipt: AcceptanceReceipt =
        airlock_nix_core::state::read_json(path, 32 * 1024 * 1024).ok()?;
    if receipt.schema != RECEIPT_SCHEMA
        || receipt.fingerprint != capture.fingerprint
        || receipt.status != AttemptStatus::Passed
        || receipt.identity != capture.identity
        || receipt.scenarios.len() != SCENARIOS.len()
        || receipt.evidence.len() != SCENARIOS.len()
    {
        return None;
    }

    // Evidence may be shared between log roots, but never between attempts.
    let directory = receipt.evidence.values().next()?.stdout.parent()?;
    if !directory.is_absolute()
        || directory.parent()?.file_name()?.to_str()? != capture.fingerprint
        || !directory.file_name()?.to_str()?.starts_with("trial-")
    {
        return None;
    }
    for (name, _) in SCENARIOS {
        let result = receipt.scenarios.get(name)?;
        let files = receipt.evidence.get(name)?;
        if !result.elapsed_seconds.is_finite()
            || result.elapsed_seconds < 0.0
            || *files != TrialEvidence::at(directory, name)
            || files.system(&capture.inputs.paths).ok()? != result.system
        {
            return None;
        }
    }
    Some(receipt)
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
    let mut evidence = BTreeMap::new();
    let trials = (|| -> Result<()> {
        let staged = trial::stage(args, inputs, &temporary)?;
        for (name, change) in SCENARIOS {
            let files = TrialEvidence::at(&logs, name);
            let result = trial::run(args, name, change, &staged, &files)?;
            evidence.insert(name.to_owned(), files);
            report.scenarios.insert(name.to_owned(), result);
        }

        Ok(())
    })();

    // Archive copies retain read-only store permissions. Restore owner write
    // permission after the child exits, including failed trials, so cleanup
    // removes the selected inputs rather than silently leaving extra copies.
    let cleanup = (|| -> Result<()> {
        output(
            Command::new("chmod")
                .args(["--recursive", "u+rwX", "--"])
                .arg(temporary.path()),
        )?;
        temporary
            .close()
            .context("remove temporary offline build stores")
    })();
    if let Err(error) = trials {
        if let Err(cleanup) = cleanup {
            return Err(error.context(format!("offline trial cleanup also failed: {cleanup:#}")));
        }
        return Err(error);
    }
    cleanup?;
    File::open(&logs)?.sync_all()?;
    airlock_fs::sync_published_parent(&logs)?;
    Ok(evidence)
}

/// Only acceptance can create this handle. Assembly borrows its checked inputs.
pub(super) struct Accepted<'a> {
    // Lifetime of the immutable input roots.
    capture: &'a Capture,
    // Excludes forced retests until image publication has finished.
    _lock: lock::Lock,
}

impl Accepted<'_> {
    pub(super) fn capture(&self) -> &Capture {
        self.capture
    }
}

fn revoke(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => (),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    // Retry the barrier even when the previous attempt removed the name.
    airlock_fs::sync_published_parent(path)?;
    Ok(())
}

pub(super) fn accept<'a>(
    args: &Args,
    capture: &'a Capture,
    report: &mut GateReport,
) -> Result<Accepted<'a>> {
    let fingerprint = &capture.fingerprint;
    let path = args.cache_dir.join(format!("{fingerprint}.json"));
    let guard = lock(
        &args.cache_dir.join(format!("{fingerprint}.lock")),
        "verify pinned builder inputs",
    )?;
    let cached = if args.force {
        None
    } else {
        cached(&path, capture)
    };
    if let Some(receipt) = cached {
        report.cache = Some(CacheUse::Hit);
        report.scenarios = receipt.scenarios;
        report.evidence = Some(receipt.evidence);
        println!("offline builder acceptance: cache hit {fingerprint}");
    } else {
        let (kind, label) = if args.force {
            (CacheUse::Forced, "forced")
        } else {
            (CacheUse::Miss, "miss")
        };
        report.cache = Some(kind);
        println!("offline builder acceptance: {label} {fingerprint}");
        revoke(&path)?;
        let evidence = run_trials(args, capture, report)?;
        capture.recheck(args, "during offline trials")?;
        let receipt = AcceptanceReceipt {
            schema: RECEIPT_SCHEMA.into(),
            fingerprint: fingerprint.clone(),
            status: AttemptStatus::Passed,
            identity: capture.identity.clone(),
            scenarios: report.scenarios.clone(),
            evidence,
        };
        atomic_json(&path, &receipt)?;
        report.evidence = Some(receipt.evidence);
    }
    capture.recheck(args, "before image assembly")?;
    report.receipt = Some(path);
    Ok(Accepted {
        capture,
        _lock: guard,
    })
}
