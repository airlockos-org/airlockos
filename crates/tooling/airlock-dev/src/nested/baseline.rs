//! Stable source-image binding for immutable baselines and two-boot activation tests.

mod artifacts;
mod boot;

use artifacts::Files;

use super::*;
use serde_json::value::RawValue;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub(super) fn boot_flow(context: &Context) -> Result<()> {
    boot::execute(context)
}

fn baseline_lock(directory: &Path) -> Result<fs::File> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .mode(0o600)
        .open(directory.join("baseline.lock"))?;
    let meta = lock.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == rustix::process::geteuid().as_raw(),
        "invalid baseline lock"
    );
    Ok(lock)
}

/// Grant one child launch while the parent keeps the directory reserved.
fn launch(context: &Context, lock: &mut File, mut overrides: Vec<(&str, String)>) -> Result<()> {
    let refresh = crate::transport::nonce()?;
    lock.set_len(0)?;
    lock.write_all(refresh.as_bytes())?;
    overrides.push(("AIRLOCK_BASELINE_REFRESH", refresh));
    let result = runner(context, &overrides);
    lock.set_len(0)?;
    result
}

/// Direct launches hold the same lock through QEMU exit. Only the child of
/// the current refresh may launch while its parent owns the baseline lock.
pub(super) fn launch_guard(directory: &Path, refresh: Option<&str>) -> Result<fs::File> {
    let lock = baseline_lock(directory)?;
    match lock.try_lock() {
        Ok(()) => ensure!(refresh.is_none(), "baseline refresh no longer active"),
        Err(std::fs::TryLockError::WouldBlock) => {
            let token = refresh
                .filter(|s| !s.is_empty())
                .context("baseline preparation already running")?;
            ensure!(
                token.len() <= 128 && lock.metadata()?.len() == token.len() as u64 && {
                    use std::os::unix::fs::FileExt;
                    let mut stored = vec![0; token.len()];
                    lock.read_exact_at(&mut stored, 0)?;
                    stored == token.as_bytes()
                },
                "baseline refresh belongs to another invocation"
            );
        }
        Err(error) => return Err(error.into()),
    }
    ensure!(
        !directory.join("baseline.json").try_exists()?,
        "VM directory contains a published baseline; use a separate VM directory or force a baseline refresh"
    );
    Ok(lock)
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Baseline {
    // Version of the saved cache record.
    schema: String,
    // Outcome of the baseline run.
    status: BaselineStatus,
    // Flake output used to build this image.
    image_attr: String,
    // Canonical path of the immutable image output.
    source_image_output: PathBuf,
    // Prepared guest disk.
    disk: PathBuf,
    // Prepared firmware variables.
    ovmf_vars: PathBuf,
    // Local filesystem identity changes invalidate otherwise identical cache records.
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<Files>,
    // Whether this receipt describes a cache hit.
    reused: bool,
    // Setup evidence retained only after successful setup.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_config: Option<SetupEvidence>,
    // Summary of the original run.
    reason: String,
    // Link used to resolve the immutable source image.
    source_image_result_link: PathBuf,
    // UTC start time of setup.
    started_at: String,
    // UTC end time of setup.
    finished_at: String,
    // Whole seconds spent on setup.
    duration_seconds: u64,
    // Failure diagnostics are omitted from successful cache records.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    // Failure exit code.
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<u8>,
}

#[derive(serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum BaselineStatus {
    Passed,
    Failed,
}

/// Complete helper report retained for diagnostics, with a typed outcome projection.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
struct SetupEvidence(
    // Original serialized report, preserved when the baseline is reused.
    Box<RawValue>,
);

impl SetupEvidence {
    fn passed(&self) -> bool {
        #[derive(serde::Deserialize)]
        struct Outcome<'a> {
            /// Wire format of the supplied setup report.
            schema: &'a str,
            /// Outcome of the setup attempt.
            status: &'a str,
        }
        serde_json::from_str::<Outcome<'_>>(self.0.get()).is_ok_and(|outcome| {
            outcome.schema == "airlock.setup-config.v1" && outcome.status == "passed"
        })
    }
}

/// Build a child runner invocation with exact per-phase environment values.
fn runner(context: &Context, overrides: &[(&str, String)]) -> Result<()> {
    let mut command =
        match std::env::var_os("AIRLOCK_NESTED_SMOKE_COMMAND").filter(|value| !value.is_empty()) {
            Some(program) => Command::new(program),
            None => context.native(&["nested", "smoke"])?,
        };
    let status = command
        .envs(overrides.iter().map(|(key, value)| (*key, value)))
        .status()?;
    ensure!(
        status.success(),
        "nested baseline/boot scenario failed ({status}); see retained evidence"
    );
    Ok(())
}

/// Common explicit switches keep unrelated live scenarios out of a baseline or boot-only run.
fn quiet() -> Vec<(&'static str, String)> {
    [
        "AIRLOCK_BOOTSTRAP_QUBES",
        "AIRLOCK_RUN_CONFIG_INPUTS_IMPORT",
        "AIRLOCK_RUN_CONFIG_VMS_SMOKE",
        "AIRLOCK_RUN_CONFIG_BOOT_VERIFY",
        "AIRLOCK_RUN_NIX_CLOSURE_SMOKE",
        "AIRLOCK_RUN_QUBES_SMOKE",
        "AIRLOCK_RUN_GUI_SMOKE",
    ]
    .into_iter()
    .map(|key| (key, "0".into()))
    .chain([
        ("AIRLOCK_KEEP_VM", "0".into()),
        ("AIRLOCK_REUSE_WARM_VM", "0".into()),
        ("AIRLOCK_VM_MANAGED", "0".into()),
        ("AIRLOCK_VM_BACKING_IMAGE", String::new()),
        ("AIRLOCK_SHUTDOWN_VM_ON_SUCCESS", "1".into()),
        ("AIRLOCK_VM_SKIP_BASE_BUILD", "1".into()),
        ("AIRLOCK_VM_DISPLAY", setting("AIRLOCK_VM_DISPLAY", "none")),
    ])
    .collect()
}

struct Plan {
    // Selected image attribute.
    attribute: String,
    // Exclusive VM work directory.
    directory: PathBuf,
    // Attempt evidence and Nix roots.
    logs: PathBuf,
    // Build links kept separate from the guest image.
    links: PathBuf,
    // Prebuilt image link.
    shared: PathBuf,
    // Paths agreed with the child launcher.
    disk: PathBuf,
    // Writable UEFI state during setup.
    variables: PathBuf,
    // Published cache entry.
    meta: PathBuf,
}

/// Reuse only a complete baseline whose image, paths and successful setup receipt still match.
pub(super) fn execute(context: &Context) -> Result<()> {
    let plan = Plan::load(context)?;
    let mut lock = baseline_lock(&plan.directory)?;
    lock.try_lock()
        .context("baseline preparation already running")?;
    let source = fs::canonicalize(&plan.shared)
        .context("shared image result is missing; explicitly prebuild the parallel image first")?;
    ensure!(source.is_dir(), "shared image output is not a directory");
    link(
        &source,
        &plan.directory.join(format!("{}-result", plan.attribute)),
    )?;
    invalidate(&plan.logs.join("vm-baseline.json"))?;
    if !toggle("AIRLOCK_VM_BASELINE_FORCE", false)?
        && let Some(mut record) = plan.reusable(&source)
    {
        record.reused = true;
        support::record(&plan.logs.join("vm-baseline.json"), &record)?;
        return Ok(());
    }
    plan.refresh(context, &mut lock, source)
}

impl Plan {
    fn load(context: &Context) -> Result<Self> {
        let attribute = setting("AIRLOCK_VM_IMAGE_ATTR", "airlock-vm-gui-config-dev-image");
        ensure!(!attribute.contains('/'), "invalid baseline image attribute");
        let data = airlock_dev_paths::root()?;
        let directory = path(
            "AIRLOCK_VM_BASELINE_DIR",
            data.join(format!("vm-baselines/{attribute}-setup")),
        );
        let logs = path(
            "AIRLOCK_VM_BASELINE_LOG_DIR",
            context.logs.join("vm-baseline"),
        );
        let links = path(
            "AIRLOCK_VM_BASELINE_RESULT_LINK_DIR",
            directory.join("result-links"),
        );
        let shared = path(
            "AIRLOCK_VM_SHARED_IMAGE_LINK",
            path("AIRLOCK_RESULT_LINK_DIR", data.join("result-links"))
                .join(format!("{attribute}-parallel-shared-result")),
        );
        let disk = path(
            "AIRLOCK_VM_BASELINE_DISK",
            directory.join(format!("{attribute}.qcow2")),
        );
        let variables = path(
            "AIRLOCK_VM_BASELINE_OVMF_VARS",
            directory.join(format!("{attribute}-OVMF_VARS.fd")),
        );
        // The runner's disk names are fixed by its image attribute; an alternate baseline path must not disguise another disk.
        ensure!(
            disk == directory.join(format!("{attribute}.qcow2"))
                && variables == directory.join(format!("{attribute}-OVMF_VARS.fd")),
            "baseline output overrides must match the configured runner paths"
        );
        let meta = directory.join("baseline.json");
        for directory in [&directory, &logs, &links] {
            fs::create_dir_all(directory)?;
        }

        Ok(Self {
            attribute,
            directory,
            logs,
            links,
            shared,
            disk,
            variables,
            meta,
        })
    }

    fn reusable(&self, source: &Path) -> Option<Baseline> {
        let record = support::json::<Baseline>(&self.meta).ok()?;
        (record.schema == "airlock.vm-baseline.v1"
            && record.status == BaselineStatus::Passed
            && record.error.is_none()
            && record.exit_code.is_none()
            && record.image_attr == self.attribute
            && record.source_image_output == source
            && record.disk == self.disk
            && record.ovmf_vars == self.variables
            && record.setup_config.as_ref()?.passed()
            && *record.files.as_ref()? == Files::observe(&self.disk, &self.variables).ok()?)
        .then_some(record)
    }

    fn refresh(self, context: &Context, lock: &mut File, source: PathBuf) -> Result<()> {
        let Self {
            attribute,
            directory,
            logs,
            links,
            shared,
            disk,
            variables,
            meta,
        } = self;
        let started = Instant::now();
        let started_at = support::text(Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%SZ"]))?;
        // Fresh launch can replace both files even if setup fails or is interrupted.
        // Settle any previous unlink before handing those paths to the child.
        invalidate(&meta)?;
        let report = logs.join("vm-gui-setup-config.json");
        invalidate(&report)?;
        let mut overrides = quiet();
        overrides.extend([
            ("AIRLOCK_LOG_DIR", logs.to_string_lossy().into()),
            ("AIRLOCK_VM_DIR", directory.to_string_lossy().into()),
            ("AIRLOCK_RESULT_LINK_DIR", links.to_string_lossy().into()),
            ("AIRLOCK_VM_IMAGE_ATTR", attribute.clone()),
            (
                "AIRLOCK_VM_SSH_PORT",
                setting(
                    "AIRLOCK_VM_BASELINE_SSH_PORT",
                    &setting("AIRLOCK_VM_SSH_PORT", "2299"),
                ),
            ),
            ("AIRLOCK_VM_FRESH", "1".into()),
            ("AIRLOCK_AUTO_GC_AFTER_RUN", "0".into()),
            ("AIRLOCK_REQUIRE_CLEAN_SHUTDOWN", "1".into()),
            ("AIRLOCK_RUN_SETUP_CONFIG", "1".into()),
        ]);
        let result: Result<(SetupEvidence, Files)> = (|| {
            let previous = artifacts::previous(&disk, &variables)?;
            launch(context, lock, overrides)?;
            ensure!(
                fs::canonicalize(directory.join(format!("{attribute}-result")))? == source,
                "baseline source changed"
            );
            let setup: SetupEvidence = support::json(&report)?;
            ensure!(setup.passed(), "baseline setup did not pass");
            Ok((setup, Files::seal(&disk, &variables, previous)?))
        })();
        let finished_at = support::text(Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%SZ"]))?;
        let (completed, failure) = match result {
            Ok(pair) => (Some(pair), None),
            Err(error) => (None, Some(error)),
        };
        let (setup_config, files) = completed.unzip();
        let error = failure.as_ref().map(|e| format!("{e:#}"));
        let (status, reason) = if error.is_some() {
            (BaselineStatus::Failed, "baseline setup run failed")
        } else {
            (BaselineStatus::Passed, "baseline setup completed")
        };
        let record = Baseline {
            schema: "airlock.vm-baseline.v1".into(),
            status,
            image_attr: attribute,
            source_image_output: source,
            disk: disk.clone(),
            ovmf_vars: variables,
            reused: false,
            setup_config,
            files,
            reason: reason.into(),
            source_image_result_link: shared,
            started_at,
            finished_at,
            duration_seconds: started.elapsed().as_secs(),
            exit_code: error.as_ref().map(|_| 1),
            error,
        };
        let bytes = serde_json::to_vec_pretty(&record)?;
        support::atomic(&logs.join("vm-baseline.json"), &bytes)?;
        if let Some(error) = failure {
            return Err(error);
        }
        support::atomic(&meta, &bytes)?;
        println!("VM baseline ready: {disk}", disk = disk.display());
        Ok(())
    }
}

#[test]
fn direct_launch_respects_baseline_ownership() -> Result<()> {
    use crate::vm_lifecycle::assert_lock_released;

    let temp = tempfile::tempdir()?;
    let directory = temp.path();
    let lock_path = directory.join("baseline.lock");
    let mut owner = baseline_lock(directory)?;
    owner.try_lock()?;
    owner.write_all(b"current")?;
    assert!(launch_guard(directory, None).is_err());
    assert!(launch_guard(directory, Some("previous")).is_err());
    drop(launch_guard(directory, Some("current"))?);
    fs::write(directory.join("baseline.json"), b"published")?;
    drop(owner);
    assert_lock_released(&lock_path)?;
    let published = launch_guard(directory, None).unwrap_err();
    assert!(published.to_string().contains("published baseline"));
    assert_lock_released(&lock_path)?;
    let stale = launch_guard(directory, Some("current")).unwrap_err();
    assert_eq!(stale.to_string(), "baseline refresh no longer active");
    assert_lock_released(&lock_path)?;
    fs::remove_file(directory.join("baseline.json"))?;
    let _launch = launch_guard(directory, None)?;
    assert!(baseline_lock(directory)?.try_lock().is_err());
    Ok(())
}
