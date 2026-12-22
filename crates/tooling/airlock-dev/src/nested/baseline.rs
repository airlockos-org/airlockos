//! Stable source-image binding for immutable baselines and two-boot activation tests.

use super::*;
use serde_json::value::RawValue;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

fn baseline_lock(directory: &Path) -> Result<fs::File> {
    Ok(fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join("baseline.lock"))?)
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
                fs::read_to_string(directory.join("baseline.lock"))? == token,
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
    // Whether this receipt describes a cache hit.
    reused: bool,
    // Setup evidence retained only after successful setup.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_config: Option<SetupEvidence>,
    /// Timing, source, and failure observations supplied by the baseline runner.
    #[serde(flatten)]
    evidence: BaselineEvidence,
}

#[derive(Default, serde::Deserialize, serde::Serialize)]
struct BaselineEvidence {
    /// Explanation of the overall run outcome.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    reason: Option<Option<String>>,
    /// Link used to resolve the immutable source image.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    source_image_result_link: Option<Option<PathBuf>>,
    /// UTC start time of setup.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    started_at: Option<Option<String>>,
    /// UTC end time of setup.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    finished_at: Option<Option<String>>,
    /// Whole seconds spent on setup.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    duration_seconds: Option<Option<u64>>,
    /// Error detail if setup failed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    error: Option<Option<String>>,
    /// Exit code reported on setup failure.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    exit_code: Option<Option<u8>>,
}

fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

#[derive(serde::Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum BaselineStatus {
    Passed,
    Failed,
}

/// Complete helper report retained for diagnostics, with a typed outcome projection.
#[derive(Clone, serde::Deserialize, serde::Serialize)]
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
        ("AIRLOCK_SHUTDOWN_VM_ON_SUCCESS", "1".into()),
        ("AIRLOCK_VM_SKIP_BASE_BUILD", "1".into()),
        ("AIRLOCK_VM_DISPLAY", setting("AIRLOCK_VM_DISPLAY", "none")),
    ])
    .collect()
}

/// Reuse only a complete baseline whose image, paths and successful setup receipt still match.
pub(super) fn execute(context: &Context) -> Result<()> {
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
    let meta = directory.join("baseline.json");
    for directory in [&directory, &logs, &links] {
        fs::create_dir_all(directory)?;
    }
    // The child runner takes the VM directory lock itself. Serialize baseline
    // decisions separately, including the interval before that child starts.
    let mut lock = baseline_lock(&directory)?;
    lock.try_lock()
        .context("baseline preparation already running")?;
    let source = fs::canonicalize(&shared)
        .context("shared image result is missing; explicitly prebuild the parallel image first")?;
    ensure!(source.is_dir(), "shared image output is not a directory");
    link(&source, &directory.join(format!("{attribute}-result")))?;
    if !toggle("AIRLOCK_VM_BASELINE_FORCE", false)?
        && disk.is_file()
        && variables.is_file()
        && let Some(mut record) = fs::File::open(&meta)
            .ok()
            .and_then(|file| serde_json::from_reader::<_, Baseline>(file).ok())
        && record.schema == "airlock.vm-baseline.v1"
        && record.status == BaselineStatus::Passed
        && record.image_attr == attribute
        && record.source_image_output == source
        && record.disk == disk
        && record.ovmf_vars == variables
        && record
            .setup_config
            .as_ref()
            .is_some_and(SetupEvidence::passed)
    {
        record.reused = true;
        support::atomic(
            &logs.join("vm-baseline.json"),
            &serde_json::to_vec_pretty(&record)?,
        )?;
        return Ok(());
    }
    // The runner's disk names are fixed by its image attribute; an alternate baseline path must not disguise another disk.
    ensure!(
        disk == directory.join(format!("{attribute}.qcow2"))
            && variables == directory.join(format!("{attribute}-OVMF_VARS.fd")),
        "baseline output overrides must match the configured runner paths"
    );
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let started_at = support::text(Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%SZ"]))?;
    // Fresh launch can replace both files even if setup fails or is interrupted.
    // Settle any previous unlink before handing those paths to the child.
    match fs::remove_file(&meta) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    airlock_fs::sync_published_parent(&meta)?;
    let refresh = crate::transport::nonce()?;
    lock.set_len(0)?;
    lock.write_all(refresh.as_bytes())?;
    let mut overrides = quiet();
    overrides.extend([
        ("AIRLOCK_BASELINE_REFRESH", refresh),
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
    let result: Result<SetupEvidence> = (|| {
        let outcome = runner(context, &overrides);
        lock.set_len(0)?;
        outcome?;
        ensure!(
            disk.is_file() && variables.is_file(),
            "baseline disk/firmware variables were not created"
        );
        let setup: SetupEvidence =
            serde_json::from_reader(fs::File::open(logs.join("vm-gui-setup-config.json"))?)?;
        ensure!(setup.passed(), "baseline setup did not pass");
        for file in [&disk, &variables] {
            let mut mode = fs::metadata(file)?.permissions();
            mode.set_mode(mode.mode() & !0o222);
            fs::set_permissions(file, mode)?;
        }
        Ok(setup)
    })();
    let finished = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let finished_at = support::text(Command::new("date").args(["-u", "+%Y-%m-%dT%H:%M:%SZ"]))?;
    let mut record = Baseline {
        schema: "airlock.vm-baseline.v1".into(),
        status: if result.is_ok() {
            BaselineStatus::Passed
        } else {
            BaselineStatus::Failed
        },
        image_attr: attribute,
        source_image_output: source,
        disk: disk.clone(),
        ovmf_vars: variables,
        reused: false,
        setup_config: None,
        evidence: BaselineEvidence {
            reason: Some(Some(if result.is_ok() {
                "baseline setup completed".into()
            } else {
                "baseline setup run failed".into()
            })),
            source_image_result_link: Some(Some(shared)),
            started_at: Some(Some(started_at)),
            finished_at: Some(Some(finished_at)),
            duration_seconds: Some(Some(finished.saturating_sub(started))),
            ..BaselineEvidence::default()
        },
    };
    match &result {
        Ok(setup) => record.setup_config = Some(setup.clone()),
        Err(error) => {
            record.evidence.error = Some(Some(format!("{error:#}")));
            record.evidence.exit_code = Some(Some(1));
        }
    }
    support::atomic(
        &logs.join("vm-baseline.json"),
        &serde_json::to_vec_pretty(&record)?,
    )?;
    result?;
    support::atomic(&meta, &serde_json::to_vec_pretty(&record)?)?;
    println!("VM baseline ready: {disk}", disk = disk.display());
    Ok(())
}

#[derive(serde::Deserialize)]
struct BootStage {
    // Configuration smoke report version.
    schema: String,
    // Outcome of the disposable configuration run.
    status: BaselineStatus,
    // Host activation requested during the first boot.
    dom0_system_apply: HostApply,
    // Machine observation taken before reboot.
    config_status: BootStatus,
}

#[derive(serde::Deserialize)]
struct HostApply {
    // Activation outcome.
    status: BaselineStatus,
    // Selected candidate system.
    host_system_source: String,
    // NixOS activation operation requested by the scenario.
    host_system_switch_action: String,
    // Whether activation requires a reboot.
    reboot_required: bool,
}

#[derive(serde::Deserialize)]
struct Reboot {
    // Whether outstanding actions require rebooting.
    required: bool,
}

#[derive(serde::Deserialize)]
struct HostGeneration {
    // Whether the selected host generation is running.
    active: bool,
    // Source selected for next boot, when reported.
    staged_source: Option<String>,
    // Source currently running, when reported.
    current_source: Option<String>,
    // Pending reboot observed for the selected generation.
    pending_reboot: Reboot,
}

#[derive(serde::Deserialize)]
struct BootStatus {
    // Configuration-wide pending reboot evidence when supplied by the stage.
    pending_reboot: Option<Reboot>,
    // Selected and running generation evidence.
    host_generation: HostGeneration,
}

#[derive(serde::Deserialize)]
struct BootVerification {
    // Boot verification report version.
    schema: String,
    // Outcome of comparing selected and running systems.
    status: BaselineStatus,
    // Candidate system expected to run.
    expected_host_system_source: String,
    // System selected in the persistent profile.
    host_system_profile_resolved_target: String,
    // System running after reboot.
    run_current_system_resolved_target: String,
    // Pending reboot evidence after the second boot.
    pending_reboot: Reboot,
    // Complete configuration observation after reboot.
    status_json: BootStatus,
}

/// Stage and boot the exact same overlay; a rebuilt base cannot erase the staged profile.
pub(super) fn boot_flow(context: &Context) -> Result<()> {
    let attribute = setting("AIRLOCK_VM_IMAGE_ATTR", "airlock-vm-gui-config-dev-image");
    let directory = path("AIRLOCK_VM_DIR", airlock_dev_paths::root()?.join("vm"));
    fs::create_dir_all(&directory)?;
    let mut stage: Option<Box<RawValue>> = None;
    let mut verify: Option<Box<RawValue>> = None;
    let mut expected = String::new();
    let result: Result<()> = (|| {
        let source = super::image::resolve(
            context,
            Some(&attribute),
            Some(&directory.join(format!("{attribute}-result"))),
        )?;
        fs::write(
            context.logs.join("vm-config-boot-activate-image-path.txt"),
            format!("{source}\n", source = source.display()),
        )?;
        let mut common = quiet();
        common.extend([
            ("AIRLOCK_VM_IMAGE_ATTR", attribute.clone()),
            ("AIRLOCK_VM_DIR", directory.to_string_lossy().into()),
            ("AIRLOCK_REQUIRE_CLEAN_SHUTDOWN", "1".into()),
        ]);
        let mut first = common.clone();
        first.extend([
            ("AIRLOCK_AUTO_GC_AFTER_RUN", "0".into()),
            ("AIRLOCK_VM_FRESH", "1".into()),
            ("AIRLOCK_RUN_SETUP_CONFIG", "1".into()),
            ("AIRLOCK_RUN_CONFIG_VMS_SMOKE", "1".into()),
            ("AIRLOCK_CONFIG_DOM0_SYSTEM_SWITCH_ACTION", "boot".into()),
        ]);
        runner(context, &first)?;
        let document = stage.insert(support::json(
            &context.logs.join("vm-gui-config-vms-smoke.json"),
        )?);
        context.save("vm-config-boot-activate-stage.json", &*document)?;
        let evidence: BootStage = serde_json::from_str(document.get())?;
        let apply = evidence.dom0_system_apply;
        expected = apply.host_system_source;
        ensure!(!expected.is_empty(), "stage omitted host system source");
        let status = evidence.config_status;
        let host = status.host_generation;
        ensure!(
            evidence.schema == "airlock.config-vms-smoke.v1"
                && evidence.status == BaselineStatus::Passed
                && apply.status == BaselineStatus::Passed
                && apply.host_system_switch_action == "boot"
                && apply.reboot_required
                && status.pending_reboot.is_some_and(|reboot| reboot.required)
                && !host.active
                && host.staged_source.as_deref() == Some(expected.as_str())
                && host.pending_reboot.required,
            "stage did not leave the expected pending boot generation"
        );
        let mut second = common;
        second.extend([
            ("AIRLOCK_AUTO_GC_AFTER_RUN", "1".into()),
            ("AIRLOCK_VM_FRESH", "0".into()),
            ("AIRLOCK_RUN_SETUP_CONFIG", "0".into()),
            ("AIRLOCK_RUN_CONFIG_BOOT_VERIFY", "1".into()),
            ("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", expected.clone()),
        ]);
        runner(context, &second)?;
        let document = verify.insert(support::json(
            &context.logs.join("vm-gui-config-boot-verify.json"),
        )?);
        context.save("vm-config-boot-activate-verify.json", &*document)?;
        let evidence: BootVerification = serde_json::from_str(document.get())?;
        let host = evidence.status_json.host_generation;
        ensure!(
            evidence.schema == "airlock.config-boot-verify.v1"
                && evidence.status == BaselineStatus::Passed
                && evidence.expected_host_system_source == expected
                && evidence.host_system_profile_resolved_target == expected
                && evidence.run_current_system_resolved_target == expected
                && !evidence.pending_reboot.required
                && host.active
                && host.current_source.as_deref() == Some(expected.as_str())
                && !host.pending_reboot.required,
            "verify did not boot the staged generation"
        );
        Ok(())
    })();
    #[derive(serde::Serialize)]
    struct ActivationReport {
        /// Two-boot activation report format.
        schema: &'static str,
        /// Overall outcome of staging and verifying the expected system.
        status: BaselineStatus,
        /// Human-readable outcome of the complete flow.
        reason: String,
        /// Staged NixOS generation expected to boot.
        expected_host_system_source: String,
        /// Full first-boot report, retained for failure diagnosis.
        stage: Option<Box<RawValue>>,
        /// Full second-boot report, retained for failure diagnosis.
        verify: Option<Box<RawValue>>,
    }

    let record = ActivationReport {
        schema: "airlock.config-boot-activate-flow.v1",
        status: if result.is_ok() {
            BaselineStatus::Passed
        } else {
            BaselineStatus::Failed
        },
        reason: result
            .as_ref()
            .map(|()| "staged dom0 generation became the running boot generation".to_owned())
            .unwrap_or_else(|error| format!("{error:#}")),
        expected_host_system_source: expected,
        stage,
        verify,
    };
    context.save("vm-config-boot-activate-flow.json", &record)?;
    println!("{record}", record = serde_json::to_string(&record)?);
    result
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
