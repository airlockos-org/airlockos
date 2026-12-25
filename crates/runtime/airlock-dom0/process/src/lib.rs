//! Supervise helper groups in a dedicated Linux executable that exclusively owns
//! its child processes. Cleanup also stops orphaned descendants that changed groups.
//! Embedded plugins must use the direct-child runner in airlock-nix-core instead.
//! The service authorizes each command and records the returned evidence.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

mod command;
mod group;

pub use command::helper;

#[cfg(test)]
mod tests;

use airlock_nix_core::runtime::progress;
use anyhow::{Context, Result, ensure};
use group::{OwnedChild, supervise};
use std::{
    fs::File,
    io::Read,
    os::unix::fs::FileExt,
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Per-stream capture budget, also used for file-backed diagnostics.
pub const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;

const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Output from a helper whose exit, deadline and descendants have all been handled.
pub struct Captured {
    /// Bounded standard output retained as bytes, including non-UTF-8 diagnostics.
    pub stdout: Vec<u8>,
    /// Bounded standard error, including evidence from unsuccessful helpers.
    pub stderr: Vec<u8>,
    /// Reaped exit status; a killed helper may have no numeric exit code.
    pub status: ExitStatus,
    /// Whether execution was cancelled for exceeding its deadline or output budget.
    pub limited: bool,
}

impl Captured {
    /// Accept bounded UTF-8 output only after normal success. A protocol may
    /// supply its own diagnostic from stdout when the command failed.
    pub fn checked_text(
        self,
        program: &std::ffi::OsStr,
        failure_detail: impl FnOnce(&str) -> Option<String>,
    ) -> Result<String> {
        let stdout = String::from_utf8(self.stdout)?;
        let stderr = String::from_utf8(self.stderr)?;
        if self.limited {
            let reason =
                if stdout.len() as u64 >= OUTPUT_LIMIT || stderr.len() as u64 >= OUTPUT_LIMIT {
                    "exceeded its output limit"
                } else {
                    "exceeded its deadline"
                };
            anyhow::bail!("{program} {reason}", program = program.to_string_lossy());
        }
        if !self.status.success() {
            let detail = failure_detail(&stdout).unwrap_or_else(|| stderr.trim().to_owned());
            anyhow::bail!(
                "{program} failed ({status}): {detail}",
                program = program.to_string_lossy(),
                status = self.status
            );
        }

        Ok(stdout.trim().to_owned())
    }
}

/// File-backed protocol streams with an explicit payload budget, independent of small text capture.
pub struct Files<'a> {
    /// Optional regular input file; absence supplies an immediate EOF.
    pub input: Option<&'a std::path::Path>,
    /// Payload or command output retained without buffering it all in memory.
    pub output: &'a std::path::Path,
    /// Separate diagnostics retained on success, failure and timeout.
    pub errors: &'a std::path::Path,
    /// Maximum bytes allowed in the payload output; diagnostics retain the text capture budget.
    pub limit: u64,
}

/// Read a bounded capture file after its process group has stopped writing.
fn contents(mut file: File) -> Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(OUTPUT_LIMIT).read_to_end(&mut bytes)?;

    Ok(bytes)
}

/// Observe appended stderr without seeking the file shared with its writer.
/// The existing frame decoder bounds partial lines; capture limits bound this drain.
fn drain_progress(file: &File, offset: &mut u64, frames: &mut progress::Frames) -> Result<()> {
    let mut buffer = [0; 16384];
    while *offset <= OUTPUT_LIMIT {
        let count = file.read_at(&mut buffer, *offset)?;
        if count == 0 {
            break;
        }
        frames.push(&buffer[..count], false);
        *offset += count as u64;
    }
    Ok(())
}

/// Separate files let a noisy helper write stderr without blocking stdout or a sibling.
struct OutputFiles {
    // Captured text or transfer payload, retained until the last writer has stopped.
    output: File,
    // Independently bounded diagnostics.
    errors: File,
    // File-backed transfers can have a larger payload budget than text commands.
    limit: u64,
}

impl OutputFiles {
    fn temporary() -> Result<Self> {
        Ok(Self {
            output: tempfile::tempfile()?,
            errors: tempfile::tempfile()?,
            limit: OUTPUT_LIMIT,
        })
    }

    fn spawn(&self, command: &mut Command) -> Result<OwnedChild> {
        command
            .stdout(self.output.try_clone()?)
            .stderr(self.errors.try_clone()?);
        OwnedChild::spawn(command)
    }

    fn oversized(&self) -> Result<bool> {
        Ok(self.output.metadata()?.len() > self.limit
            || self.errors.metadata()?.len() > OUTPUT_LIMIT)
    }

    fn check_transfer(&self, program: &str) -> Result<()> {
        ensure!(
            !self.oversized()?,
            "{program}: transfer output limit exceeded"
        );
        Ok(())
    }

    fn capture(self, status: ExitStatus, limited: bool) -> Result<Captured> {
        // A fast helper may finish writing between the last poll and group cleanup.
        let limited = limited || self.oversized()?;
        Ok(Captured {
            status,
            limited,
            stdout: contents(self.output)?,
            stderr: contents(self.errors)?,
        })
    }
}

fn deadline(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .context("command timeout too large")
}

/// Capture a single helper, preserving its configured stdin and forwarding progress.
/// The caller must check both the exit status and the limit flag before accepting output.
pub fn capture(mut command: Command, timeout: Duration) -> Result<Captured> {
    let files = OutputFiles::temporary()?;
    let mut frames = progress::Frames::default();
    let mut offset = 0;
    let (status, limited) = supervise(|| {
        let mut child = files.spawn(&mut command)?;
        let end = deadline(timeout)?;
        loop {
            drain_progress(&files.errors, &mut offset, &mut frames)?;
            progress::heartbeat();
            if child.exited()? {
                return Ok((child.finish()?, false));
            }
            if Instant::now() >= end || files.oversized()? {
                return Ok((child.finish()?, true));
            }
            thread::sleep(POLL_INTERVAL);
        }
    })?;
    drain_progress(&files.errors, &mut offset, &mut frames)?;
    files.capture(status, limited)
}

/// One parallel helper. Results stay in launch order even when leaders exit out of order.
struct Worker {
    // Own the group until it has been stopped and reaped.
    child: OwnedChild,
    // Separate output budgets for this worker.
    files: OutputFiles,
    // Exit evidence and limit decision, filled exactly once.
    outcome: Option<(ExitStatus, bool)>,
}

/// Launch independent helpers under one deadline and return evidence in request order.
/// Check every result for success and limits. A launch error stops all earlier siblings.
pub fn batch(
    commands: impl IntoIterator<Item = Command>,
    timeout: Duration,
) -> Result<Vec<Captured>> {
    let end = deadline(timeout)?;
    let workers = supervise(|| {
        let mut workers = Vec::new();
        for mut command in commands {
            let files = OutputFiles::temporary()?;
            let child = files.spawn(&mut command)?;
            workers.push(Worker {
                child,
                files,
                outcome: None,
            });
        }

        loop {
            let mut waiting = false;
            for worker in &mut workers {
                if worker.outcome.is_some() {
                    continue;
                }
                let limited = Instant::now() >= end || worker.files.oversized()?;
                if limited || worker.child.exited()? {
                    worker.outcome = Some((worker.child.finish()?, limited));
                } else {
                    waiting = true;
                }
            }
            if !waiting {
                return Ok(workers);
            }
            thread::sleep(POLL_INTERVAL);
        }
    })?;

    workers
        .into_iter()
        .map(|worker| {
            let (status, limited) = worker.outcome.context("missing worker status")?;
            worker.files.capture(status, limited)
        })
        .collect()
}

/// Run a file-backed transfer and retain its files for the caller, including on failure.
/// Reject time and size overruns even if the child would otherwise report success.
pub fn files(mut command: Command, timeout: Duration, files: Files<'_>) -> Result<ExitStatus> {
    let (output, status) = supervise(|| {
        let output = OutputFiles {
            output: File::create(files.output)?,
            errors: File::create(files.errors)?,
            limit: files.limit,
        };
        command.stdin(match files.input {
            Some(path) => Stdio::from(File::open(path)?),
            None => Stdio::null(),
        });
        let child = output.spawn(&mut command)?;
        let program = command.get_program().to_string_lossy();
        let status = wait(child, timeout, &program, "transfer", || {
            output.check_transfer(&program)
        })?;
        Ok((output, status))
    })?;
    output.check_transfer(&command.get_program().to_string_lossy())?;
    Ok(status)
}

/// Inherit stdin and stdout for a duplex protocol owned by the child.
/// Stderr is inherited by default. The caller can redirect it for untrusted peers.
/// The caller interprets its exit status without writing a second protocol response.
pub fn stream(mut command: Command, timeout: Duration) -> Result<ExitStatus> {
    command.stdin(Stdio::inherit()).stdout(Stdio::inherit());
    supervise(|| {
        let child = OwnedChild::spawn(&mut command)?;
        wait(
            child,
            timeout,
            &command.get_program().to_string_lossy(),
            "protocol",
            || Ok(()),
        )
    })
}

fn wait(
    mut child: OwnedChild,
    timeout: Duration,
    program: &str,
    operation: &str,
    check: impl Fn() -> Result<()>,
) -> Result<ExitStatus> {
    let end = deadline(timeout)?;
    while !child.exited()? {
        ensure!(Instant::now() < end, "{program}: {operation} timed out");
        check()?;
        thread::sleep(POLL_INTERVAL);
    }
    child.finish()
}
