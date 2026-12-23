//! Recovery records distinguish a returned reset from a display that a person verified.
//! A reset helper owns its kernel lock through a blocked read, even after caller timeout.

mod evidence;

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
    time::{Duration, SystemTime, UNIX_EPOCH},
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
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum RecoveryAction {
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

pub(super) fn execute(action: RecoveryAction, confirmed: bool) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "run as root in sys-gui using the existing administrative route"
    );
    ensure!(
        matches!(action, RecoveryAction::Capture) || confirmed,
        "recovery requires --confirm-display-stall"
    );
    let _lock = lock(
        "recovery",
        "capture display evidence or perform an explicitly confirmed recovery",
    )?;
    // The helper takes this lock independently and may outlive its caller.
    drop(lock(
        "reset",
        "refuse further operations while a GPU reset is still pending",
    )?);
    let mut attempt = Attempt::begin(action)?;
    let result = attempt.run();
    attempt.finish(result)
}

/// Only complete helper observations can justify another operation.
fn succeeded(observation: &Observation) -> bool {
    observation.returncode == Some(0) && !observation.timeout && observation.error.is_none()
}

fn recent_flip_timeout(evidence: Option<&RecentKernel>) -> bool {
    let Some(RecentKernel::Captured(recent)) = evidence else {
        return false;
    };
    succeeded(recent)
        && [
            "flip_done timed out",
            "flip_done or hw_done timed out",
            "hw_done or flip_done timed out",
        ]
        .iter()
        .any(|needle| recent.stdout.contains(needle))
}

/// One boot and device identity shared by capture, action and final reporting.
struct Attempt {
    // Verified debugfs directory, rechecked after the potentially slow capture.
    directory: PathBuf,
    // All stages publish to this one durable record.
    file: PathBuf,
    // Evidence, including partial observations on failure.
    report: RecoveryReport,
}

impl Attempt {
    fn begin(action: RecoveryAction) -> Result<Self> {
        root(&logs())?;
        let directory = device()?;
        let started = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let file = logs().join(format!(
            "{time}-{pid}.json",
            time = started.as_nanos(),
            pid = std::process::id()
        ));
        let report = RecoveryReport {
            physical_recovery_verified: false,
            boot_id: boot()?,
            gpu: directory
                .file_name()
                .and_then(|s| s.to_str())
                .context("non-UTF-8 GPU identity")?
                .into(),
            action,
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

        Ok(Self {
            directory,
            file,
            report,
        })
    }

    fn run(&mut self) -> Result<()> {
        evidence::capture(&self.directory, &mut self.report, &self.file)?;
        ensure!(
            device()? == self.directory,
            "GPU recovery identity changed after evidence capture"
        );

        match self.report.action {
            RecoveryAction::Capture => {
                self.report.status = RecoveryStatus::Captured;
                Ok(())
            }
            RecoveryAction::Recover => self.request_reset(),
            RecoveryAction::RestartDesktop => self.restart_desktop(),
        }
    }

    fn request_reset(&mut self) -> Result<()> {
        let Self { report, file, .. } = self;
        ensure!(
            recent_flip_timeout(report.recent_kernel.as_ref()),
            "no recent display flip timeout; reset refused"
        );

        let claim = runtime().join("reset-attempted.json");
        ensure!(
            fs::symlink_metadata(&claim).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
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
        support::save(file, report)?;
        let reset = observe(
            Command::new(std::env::current_exe()?).args(["gpu", "reset"]),
            Duration::from_secs(25),
        )?;
        let success = succeeded(&reset);
        report.status = if reset.timeout {
            RecoveryStatus::Unknown
        } else {
            RecoveryStatus::ResetReturned
        };
        report.reset = Some(reset);
        support::save(file, report)?;
        report.after_kernel = Some(command(
            "journalctl",
            &["-k", "-b", "-n", "80", "--no-pager"],
            Duration::from_secs(10),
        )?);
        ensure!(
            success,
            "reset failed or timed out; inspect {path}",
            path = file.display()
        );
        Ok(())
    }

    fn restart_desktop(&mut self) -> Result<()> {
        let Self { report, file, .. } = self;
        let marker = marker()?;
        let previous: RecoveryReport =
            support::read(&marker.report)?.context("previous GPU reset report missing")?;
        ensure!(
            previous.boot_id == report.boot_id
                && previous.gpu == report.gpu
                && marker.gpu == report.gpu,
            "GPU recovery identity changed before desktop restart"
        );
        ensure!(
            previous.reset.as_ref().is_some_and(succeeded),
            "previous reset did not finish successfully; desktop restart refused"
        );
        let claim = runtime().join("desktop-restart-attempted.json");
        ensure!(
            fs::symlink_metadata(&claim).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "desktop restart already attempted this boot"
        );
        support::save(
            &claim,
            &DesktopRestartClaim {
                boot_id: boot()?,
                report: file,
            },
        )?;
        let restart = command(
            "systemctl",
            &["restart", "display-manager"],
            Duration::from_secs(30),
        )?;
        let success = succeeded(&restart);
        report.restart = Some(restart);
        report.status = RecoveryStatus::DesktopRestartReturned;
        ensure!(
            success,
            "desktop restart failed or timed out; inspect {path}",
            path = file.display()
        );
        Ok(())
    }

    fn finish(self, result: Result<()>) -> Result<()> {
        let Self {
            file, mut report, ..
        } = self;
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
}
