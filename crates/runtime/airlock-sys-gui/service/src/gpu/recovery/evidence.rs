//! Capture each diagnostic under a shared deadline and save progress before the next probe.

use super::{PsrCapture, RecentKernel, RecoveryReport, command};
use airlock_vm_service::{gpu::Observation, support};
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    time::{Duration, Instant},
};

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

pub(super) fn capture(directory: &Path, report: &mut RecoveryReport, record: &Path) -> Result<()> {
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
