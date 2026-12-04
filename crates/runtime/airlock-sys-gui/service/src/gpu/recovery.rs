//! Recovery records distinguish a returned reset from a display that a person verified.
//! A reset helper owns its kernel lock through a blocked read, even after caller timeout.

use super::Action;
use airlock_nix_core::state::{OperationKind, OperationLock, OperationOwner, StateStore};
use airlock_vm_service::{
    gpu::{Observation, observe},
    support,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
    process::Command,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Outcome recorded durably within a boot-scoped recovery attempt.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RecoveryStatus {
    /// Diagnostics are still being captured.
    Capturing,
    /// Capture finished without requesting a reset.
    Captured,
    /// Recovery is claimed and its one reset may be consumed.
    ResetRequested,
    /// The reset helper returned a result that still needs inspection.
    ResetReturned,
    /// The recovery helper exceeded its deadline and may still own its lock.
    Unknown,
    /// The display-manager restart command returned.
    DesktopRestartReturned,
    /// The requested operation failed.
    Failed,
}

/// Operator-visible action of a top-level recovery command.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RecoveryAction {
    /// Evidence was requested without changing the GPU.
    Capture,
    /// An explicit recovery was requested.
    Recover,
    /// A display-manager restart was requested after the GPU reset.
    RestartDesktop,
}

/// Record shared by capture, the one-shot reset helper and desktop restart.
#[derive(Deserialize, Serialize)]
struct RecoveryReport {
    /// A command exit does not establish physical recovery of graphics output.
    physical_recovery_verified: bool,
    /// Exact Linux boot in which the event was recorded.
    boot_id: Uuid,
    /// PCI function owned by sys-gui during inspection.
    gpu: String,
    /// Command under which the report was produced.
    action: RecoveryAction,
    /// Unix epoch time when the top-level attempt began.
    started_at: f64,
    /// Current status carried through capture and subsequent helpers.
    status: RecoveryStatus,
    /// Bounded kernel journal result checked before requesting a reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    recent_kernel: Option<RecentKernel>,
    /// Per-connector panel self-refresh observations or an evidence-budget error.
    #[serde(skip_serializing_if = "Option::is_none")]
    psr: Option<PsrCapture>,
    /// Actual reset helper result checked before allowing a desktop restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    reset: Option<Observation>,
    /// Linux release recorded during capture.
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel_release: Option<String>,
    /// Kernel arguments recorded during capture.
    #[serde(skip_serializing_if = "Option::is_none")]
    cmdline: Option<String>,
    /// Failure of the requested recovery operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Kernel journal collected before reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    kernel: Option<RecentKernel>,
    /// Display manager journal collected before reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    desktop: Option<RecentKernel>,
    /// GPU fence state collected before reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    fences: Option<RecentKernel>,
    /// GPU firmware data collected before reset.
    #[serde(skip_serializing_if = "Option::is_none")]
    firmware: Option<RecentKernel>,
    /// Kernel journal collected after the reset helper returns.
    #[serde(skip_serializing_if = "Option::is_none")]
    after_kernel: Option<Observation>,
    /// Result of the separately authorized display manager restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    restart: Option<Observation>,
}

#[derive(Serialize)]
struct RecoveryReply<'a> {
    /// Durable report file containing diagnostic evidence.
    report: &'a Path,
    /// Outcome of the requested action.
    status: RecoveryStatus,
    /// Whether physical graphics output was verified.
    physical_recovery_verified: bool,
}

/// Keep a capture failure distinct from an observed command exit.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum RecentKernel {
    /// Captured output from running journalctl.
    Captured(Observation),
    /// Result omitted after reaching the evidence budget.
    Omitted {
        /// Reason the capture could not be retained.
        error: String,
    },
}

/// Panel self-refresh observations are keyed by the inspected debugfs paths.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum PsrCapture {
    /// Output omitted when the evidence budget was exceeded.
    Omitted {
        /// Reason the capture was omitted.
        error: String,
    },
    /// Bounded command results for each available panel attribute.
    Captured(BTreeMap<String, Observation>),
}

#[derive(Serialize)]
struct ResetClaim<'a> {
    /// Boot in which this one-use claim was written.
    boot_id: Uuid,
    /// Process that owns the reset attempt.
    pid: u32,
    /// Durable recovery report associated with the reset.
    report: &'a Path,
}

#[derive(Serialize)]
struct DesktopRestartClaim<'a> {
    /// Boot in which desktop restart was claimed.
    boot_id: Uuid,
    /// Durable report for the restart attempt.
    report: &'a Path,
}

fn path(key: &str, default: &str) -> PathBuf {
    std::env::var_os(key)
        .map(PathBuf::from)
        .unwrap_or_else(|| default.into())
}

fn root(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "GPU state path must be absolute");
    let mut current = PathBuf::from("/");
    for part in path.components().skip(1) {
        ensure!(
            matches!(part, Component::Normal(_)),
            "invalid GPU state path"
        );
        current.push(part);
        match fs::symlink_metadata(&current) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&current)?
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let metadata = fs::symlink_metadata(&current)?;
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.mode() & 0o022 == 0,
            "unsafe GPU state directory {}",
            current.display()
        );
    }
    Ok(())
}

fn runtime() -> PathBuf {
    path("AIRLOCK_GPU_RECOVERY_RUNTIME", "/run/airlock/gpu-recovery")
}

fn logs() -> PathBuf {
    path("AIRLOCK_GPU_RECOVERY_LOGS", "/var/log/airlock/gpu-recovery")
}

fn boot() -> Result<Uuid> {
    let value = fs::read_to_string(path(
        "AIRLOCK_GPU_BOOT_ID",
        "/proc/sys/kernel/random/boot_id",
    ))?;
    let value = value.trim();
    ensure!(value.len() == 36, "invalid GPU recovery boot identity");
    Uuid::parse_str(value).context("invalid GPU recovery boot identity")
}

fn lock(key: &str, reason: &str) -> Result<OperationLock> {
    let directory = runtime();
    root(&directory)?;
    let store = StateStore::initialize(&directory)?;
    Ok(store.try_operation(
        &key.parse()?,
        OperationOwner::new(
            "airlock-sys-gui-service GPU recovery".into(),
            reason.into(),
            OperationKind::Recovery,
        )?,
    )?)
}

fn device() -> Result<PathBuf> {
    let sysfs = path("AIRLOCK_GPU_SYSFS", "/sys");
    let mut matches = Vec::new();
    for entry in fs::read_dir(sysfs.join("bus/pci/devices"))? {
        let gpu = entry?.path();
        if fs::read_to_string(gpu.join("vendor"))?.trim() == "0x1002"
            && fs::read_to_string(gpu.join("device"))?.trim() == "0x1681"
            && fs::canonicalize(gpu.join("driver"))?
                .file_name()
                .is_some_and(|n| n == "amdgpu")
        {
            matches.push(gpu);
        }
    }
    ensure!(
        matches.len() == 1,
        "require exactly one amdgpu-owned lab Radeon 680M"
    );
    let name = matches[0].file_name().context("GPU address missing")?;
    let directory = path("AIRLOCK_GPU_DEBUG", "/sys/kernel/debug/dri").join(name);
    ensure!(
        directory.join("amdgpu_gpu_recover").try_exists()?,
        "exact GPU recovery interface is unavailable"
    );
    Ok(directory)
}

fn command(program: &str, args: &[&str], timeout: Duration) -> Result<Observation> {
    let executable = match program {
        "journalctl" => support::tool("AIRLOCK_GPU_JOURNALCTL", "journalctl"),
        "systemctl" => support::tool("AIRLOCK_GPU_SYSTEMCTL", "systemctl"),
        "cat" => support::tool("AIRLOCK_GPU_CAT", "cat"),
        _ => anyhow::bail!("unsupported GPU diagnostic helper"),
    };
    observe(Command::new(executable).args(args), timeout)
}

/// Identify the capture which may need replacing when the combined evidence is too large.
enum Capture {
    /// Full bounded kernel history.
    Kernel,
    /// Recent kernel history used by recovery checks.
    RecentKernel,
    /// Recent display manager history.
    Desktop,
    /// Active GPU fence state.
    Fences,
    /// Loaded GPU firmware state.
    Firmware,
    /// Panel self-refresh evidence.
    Psr,
}

fn capture_record(record: &Path, report: &mut RecoveryReport, field: Capture) -> Result<()> {
    if serde_json::to_vec(report)?.len() > 8 * 1024 * 1024 {
        // Keep earlier evidence. A partial capture cannot authorize recovery.
        let omitted = || {
            Some(RecentKernel::Omitted {
                error: "total GPU evidence limit exceeded".into(),
            })
        };
        match field {
            Capture::Kernel => report.kernel = omitted(),
            Capture::RecentKernel => report.recent_kernel = omitted(),
            Capture::Desktop => report.desktop = omitted(),
            Capture::Fences => report.fences = omitted(),
            Capture::Firmware => report.firmware = omitted(),
            Capture::Psr => {
                report.psr = Some(PsrCapture::Omitted {
                    error: "total GPU evidence limit exceeded".into(),
                })
            }
        }
        support::save(record, report)?;
        anyhow::bail!("total GPU evidence limit exceeded");
    }
    support::save(record, report)
}

fn capture(directory: &Path, report: &mut RecoveryReport, record: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    report.kernel_release = Some(
        fs::read_to_string("/proc/sys/kernel/osrelease")?
            .trim()
            .into(),
    );
    report.cmdline = Some(fs::read_to_string("/proc/cmdline")?.trim().into());

    fn diagnostic(program: &str, args: &[&str], deadline: Instant) -> Result<Observation> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("GPU diagnostic capture deadline exceeded")?;
        command(program, args, remaining.min(Duration::from_secs(10)))
    }
    report.kernel = Some(RecentKernel::Captured(diagnostic(
        "journalctl",
        &["-k", "-b", "-n", "200", "--no-pager"],
        deadline,
    )?));
    capture_record(record, report, Capture::Kernel)?;
    report.recent_kernel = Some(RecentKernel::Captured(diagnostic(
        "journalctl",
        &[
            "-k",
            "-b",
            "--since",
            "5 minutes ago",
            "-n",
            "200",
            "--no-pager",
        ],
        deadline,
    )?));
    capture_record(record, report, Capture::RecentKernel)?;
    report.desktop = Some(RecentKernel::Captured(diagnostic(
        "journalctl",
        &["-b", "-u", "display-manager", "-n", "80", "--no-pager"],
        deadline,
    )?));
    capture_record(record, report, Capture::Desktop)?;
    let debugfs = |name: &str| -> Result<RecentKernel> {
        let path = directory.join(name);
        let path = path.to_str().context("non-UTF-8 GPU path")?;
        Ok(RecentKernel::Captured(diagnostic(
            "cat",
            &[path],
            deadline,
        )?))
    };
    report.fences = Some(debugfs("amdgpu_fence_info")?);
    capture_record(record, report, Capture::Fences)?;
    report.firmware = Some(debugfs("amdgpu_firmware_info")?);
    capture_record(record, report, Capture::Firmware)?;
    report.psr = Some(PsrCapture::Captured(BTreeMap::new()));
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("eDP-") {
            continue;
        }
        for name in ["psr_capability", "psr_state", "disallow_edp_enter_psr"] {
            let file = entry.path().join(name);
            if file.try_exists()? {
                let key = file.to_str().context("non-UTF-8 PSR path")?;
                let result = diagnostic("cat", &[key], deadline)?;
                let Some(PsrCapture::Captured(observations)) = &mut report.psr else {
                    anyhow::bail!("missing PSR diagnostics");
                };
                observations.insert(key.into(), result);
                capture_record(record, report, Capture::Psr)?;
            }
        }
    }
    capture_record(record, report, Capture::Psr)?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    // Durable evidence record that must show success before desktop restart.
    report: PathBuf,
    // Runtime records from a different boot cannot authorize hardware operations.
    boot_id: Uuid,
    // PCI identity captured before diagnostics; a different GPU cannot reuse the claim.
    gpu: String,
}

fn marker() -> Result<Marker> {
    let value: Marker = support::read(&runtime().join("reset-attempted.json"))?
        .context("capture and attempt GPU recovery before desktop restart")?;
    ensure!(
        value.boot_id == boot()?,
        "GPU recovery marker belongs to another boot"
    );
    ensure!(
        value.report.parent() == Some(logs().as_path()),
        "GPU recovery report is outside the evidence directory"
    );
    Ok(value)
}

pub(super) fn reset() -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "GPU recovery requires root in sys-gui"
    );
    let _lock = lock(
        "reset",
        "perform the single prepared GPU reset; a blocked kernel read retains this lock",
    )?;
    let marker = marker()?;
    let report: RecoveryReport =
        support::read(&marker.report)?.context("GPU reset report missing")?;
    ensure!(
        report.status == RecoveryStatus::ResetRequested,
        "no prepared GPU recovery attempt"
    );
    let consumed = runtime().join("reset-started.json");
    ensure!(
        fs::symlink_metadata(&consumed).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        "GPU reset already consumed this boot"
    );
    let directory = device()?;
    ensure!(
        report.boot_id == marker.boot_id
            && report.gpu == marker.gpu
            && directory.file_name().and_then(|s| s.to_str()) == Some(marker.gpu.as_str())
            && !report.physical_recovery_verified,
        "GPU recovery identity changed after evidence capture"
    );
    let mut file = File::from(rustix::fs::open(
        directory.join("amdgpu_gpu_recover"),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    ensure!(
        file.metadata()?.is_file(),
        "GPU reset interface must be an existing regular debugfs file"
    );
    support::save(
        &consumed,
        &ResetClaim {
            boot_id: boot()?,
            pid: std::process::id(),
            report: &marker.report,
        },
    )?;
    let mut byte = [0u8; 1];
    let _ = file.read(&mut byte)?;
    Ok(())
}

pub(super) fn execute(action: Action, confirmed: bool) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "run as root in sys-gui using the existing administrative route"
    );
    ensure!(
        matches!(action, Action::Capture) || confirmed,
        "recovery requires --confirm-display-stall"
    );
    let _lock = lock(
        "recovery",
        "capture display evidence or perform an explicitly confirmed recovery",
    )?;
    let reset_guard = lock(
        "reset",
        "refuse further operations while a GPU reset is still pending",
    )?;
    drop(reset_guard);
    root(&logs())?;
    let directory = device()?;
    let started = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let file = logs().join(format!(
        "{}-{}.json",
        started.as_nanos(),
        std::process::id()
    ));
    let mut report = RecoveryReport {
        physical_recovery_verified: false,
        boot_id: boot()?,
        gpu: directory
            .file_name()
            .and_then(|s| s.to_str())
            .context("non-UTF-8 GPU identity")?
            .into(),
        action: match action {
            Action::Capture => RecoveryAction::Capture,
            Action::Recover => RecoveryAction::Recover,
            Action::RestartDesktop => RecoveryAction::RestartDesktop,
            Action::Reset => unreachable!(),
        },
        started_at: started.as_secs_f64(),
        status: RecoveryStatus::Capturing,
        recent_kernel: None,
        reset: None,
        psr: None,
        kernel_release: None,
        cmdline: None,
        error: None,
        kernel: None,
        desktop: None,
        fences: None,
        firmware: None,
        after_kernel: None,
        restart: None,
    };
    support::save(&file, &report)?;

    let result = (|| -> Result<()> {
        capture(&directory, &mut report, &file)?;
        ensure!(
            device()? == directory,
            "GPU recovery identity changed after evidence capture"
        );

        match action {
            Action::Capture => report.status = RecoveryStatus::Captured,
            Action::Recover => {
                ensure!(
                    matches!(&report.recent_kernel, Some(RecentKernel::Captured(recent))
                        if recent.returncode == Some(0) && [
                            "flip_done timed out",
                            "flip_done or hw_done timed out",
                            "hw_done or flip_done timed out"
                        ]
                        .iter()
                        .any(|needle| recent.stdout.contains(needle))),
                    "no recent display flip timeout; reset refused"
                );
                let claim = runtime().join("reset-attempted.json");
                ensure!(
                    fs::symlink_metadata(&claim)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "GPU reset already attempted this boot"
                );
                support::save(
                    &claim,
                    &Marker {
                        report: file.clone(),
                        boot_id: report.boot_id,
                        gpu: report.gpu.clone(),
                    },
                )?;
                report.status = RecoveryStatus::ResetRequested;
                support::save(&file, &report)?;
                let reset = observe(
                    Command::new(std::env::current_exe()?).args(["gpu", "reset"]),
                    Duration::from_secs(25),
                )?;
                let success = reset.returncode == Some(0) && !reset.timeout;
                report.status = if reset.timeout {
                    RecoveryStatus::Unknown
                } else {
                    RecoveryStatus::ResetReturned
                };
                report.reset = Some(reset);
                support::save(&file, &report)?;
                report.after_kernel = Some(command(
                    "journalctl",
                    &["-k", "-b", "-n", "80", "--no-pager"],
                    Duration::from_secs(10),
                )?);
                ensure!(
                    success,
                    "reset failed or timed out; inspect {}",
                    file.display()
                );
            }
            Action::RestartDesktop => {
                let previous: RecoveryReport = support::read(&marker()?.report)?
                    .context("previous GPU reset report missing")?;
                ensure!(
                    previous.boot_id == report.boot_id && previous.gpu == report.gpu,
                    "GPU recovery identity changed before desktop restart"
                );
                ensure!(
                    previous
                        .reset
                        .as_ref()
                        .is_some_and(|reset| reset.returncode == Some(0)
                            && !reset.timeout
                            && reset.error.is_none()),
                    "previous reset did not finish successfully; desktop restart refused"
                );
                let claim = runtime().join("desktop-restart-attempted.json");
                ensure!(
                    fs::symlink_metadata(&claim)
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "desktop restart already attempted this boot"
                );
                support::save(
                    &claim,
                    &DesktopRestartClaim {
                        boot_id: boot()?,
                        report: &file,
                    },
                )?;
                let restart = command(
                    "systemctl",
                    &["restart", "display-manager"],
                    Duration::from_secs(30),
                )?;
                let success = restart.returncode == Some(0) && !restart.timeout;
                report.restart = Some(restart);
                report.status = RecoveryStatus::DesktopRestartReturned;
                ensure!(
                    success,
                    "desktop restart failed or timed out; inspect {}",
                    file.display()
                );
            }
            Action::Reset => unreachable!(),
        }
        Ok(())
    })();
    if let Err(error) = &result {
        report.error = Some(format!("{error:#}"));
        if report.status != RecoveryStatus::Unknown {
            report.status = RecoveryStatus::Failed;
        }
    }
    support::save(&file, &report)?;
    println!(
        "{}",
        serde_json::to_string(&RecoveryReply {
            report: &file,
            status: report.status,
            physical_recovery_verified: report.physical_recovery_verified,
        })?
    );
    result
}
