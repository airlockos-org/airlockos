//! Local helpers have opaque diagnostics and a private process group. The Nix
//! runner handles progress events and only owns the direct child.

use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use std::{
    fs::File,
    io::{Cursor, Read, Seek, Take},
    os::unix::process::CommandExt,
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const LIMIT: u64 = airlock_nix_core::runtime::process::LIMIT as u64;

/// Bounded output retained after the helper and its process group have been stopped.
pub struct Output {
    /// Reaped leader status, including unsuccessful exit or cancellation.
    pub status: ExitStatus,
    /// Standard output, bounded independently from diagnostics.
    pub stdout: Vec<u8>,
    /// Standard error, bounded independently from the protocol reply.
    pub stderr: Vec<u8>,
}

impl Output {
    /// Return stdout only after successful exit, retaining helper diagnostics on failure.
    pub fn checked(self) -> Result<Vec<u8>> {
        ensure!(
            self.status.success(),
            "helper failed ({status}): {diagnostics}",
            status = self.status,
            diagnostics = String::from_utf8_lossy(&self.stderr)
        );
        Ok(self.stdout)
    }
}

struct Group {
    // Leader remains unreaped until group cleanup, preventing PID reuse.
    child: Child,
    // True only after wait has released the process identity.
    reaped: bool,
}

impl Group {
    fn kill(&mut self) {
        let _ = rustix::process::kill_process_group(Pid::from_child(&self.child), Signal::KILL);
        // A helper may move into another existing group. Its unreaped PID still
        // identifies the direct child, so it must also be cancelled individually.
        let _ = self.child.kill();
    }
    // Observe exit without releasing the identity used to cancel descendants.
    fn exited(&self) -> Result<bool> {
        match rustix::process::waitid(
            WaitId::Pid(Pid::from_child(&self.child)),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => Ok(status.is_some()),
            Err(rustix::io::Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn finish(mut self) -> Result<ExitStatus> {
        self.kill();
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(status)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if !self.reaped {
            self.kill();
            let _ = self.child.wait();
        }
    }
}

/// A helper request held in memory, optionally followed by bytes from a regular file.
/// Restricting sources avoids an arbitrary blocking reader defeating process cancellation.
pub struct Input {
    // Protocol header or complete small request, sent before any file bytes.
    prefix: Cursor<Vec<u8>>,
    // Optional bounded payload; the descriptor remains pinned throughout the transfer.
    file: Option<Take<File>>,
}

impl Input {
    /// Send a complete in-memory request without a payload file.
    pub fn bytes(bytes: Vec<u8>) -> Self {
        Self {
            prefix: Cursor::new(bytes),
            file: None,
        }
    }

    /// Send a prefix followed by exactly `length` bytes from the file's current position.
    /// Reject non-regular descriptors; premature EOF is an error during transmission.
    pub fn file(prefix: Vec<u8>, file: File, length: u64) -> Result<Self> {
        ensure!(
            file.metadata()?.is_file(),
            "helper input must be a regular file"
        );
        Ok(Self {
            prefix: Cursor::new(prefix),
            file: Some(file.take(length)),
        })
    }

    fn complete(&self) -> bool {
        self.prefix.position() == self.prefix.get_ref().len() as u64
            && self.file.as_ref().is_none_or(|f| f.limit() == 0)
    }

    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let count = self.prefix.read(buffer)?;
        if count != 0 {
            return Ok(count);
        }
        match &mut self.file {
            Some(file) if file.limit() != 0 => {
                let count = file.read(buffer)?;
                ensure!(
                    count != 0,
                    "helper input file ended before its declared length"
                );
                Ok(count)
            }
            _ => Ok(0),
        }
    }
}

// A request owns its pipe until every buffered byte has been accepted.
// Dropping it delivers the EOF expected by the receiver.
struct Transfer {
    // Nonblocking pipe to the group's leader.
    writer: ChildStdin,
    // Unread header and payload.
    input: Input,
    // One bounded chunk retained across short writes.
    buffer: Vec<u8>,
    // Portion of the current chunk still owed to the receiver.
    pending: std::ops::Range<usize>,
}

impl Transfer {
    fn new(writer: ChildStdin, input: Input) -> Result<Self> {
        let flags = rustix::fs::fcntl_getfl(&writer)?;
        rustix::fs::fcntl_setfl(&writer, flags | rustix::fs::OFlags::NONBLOCK)?;
        Ok(Self {
            writer,
            input,
            buffer: vec![0; 64 * 1024],
            pending: 0..0,
        })
    }

    fn complete(&self) -> bool {
        self.pending.is_empty() && self.input.complete()
    }

    // At most one write per turn so backpressure cannot starve deadline checks.
    fn advance(&mut self) -> Result<bool> {
        if self.pending.is_empty() {
            self.pending = 0..self.input.read(&mut self.buffer)?;
        }
        if self.pending.is_empty() {
            return Ok(false);
        }
        match rustix::io::write(&self.writer, &self.buffer[self.pending.clone()]) {
            Ok(0) => anyhow::bail!("helper stopped accepting input"),
            Ok(count) => {
                self.pending.start += count;
                Ok(true)
            }
            Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

fn capture(mut file: File) -> Result<Vec<u8>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "helper exceeded output limit");
    Ok(bytes)
}

/// Execute a fixed command with bounded output and an optional streamed request.
/// Nonblocking pipe writes keep helper backpressure within the deadline, without a
/// writer thread that could outlive cancellation. Local regular-file I/O still
/// depends on the filesystem; this is process control rather than a filesystem timeout.
pub fn run(command: &mut Command, input: Option<Input>, timeout: Duration) -> Result<Output> {
    let stdout = tempfile::tempfile()?;
    let stderr = tempfile::tempfile()?;
    command.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let status = supervise(
        command,
        input,
        &stdout,
        &stderr,
        timeout,
        Duration::from_millis(1),
    )?;
    Ok(Output {
        status,
        stdout: capture(stdout)?,
        stderr: capture(stderr)?,
    })
}

/// Route an already opened file directly to a helper, preserving its diagnostics on failure.
/// The caller supplies private, empty output files and checks the exit status before use.
pub fn run_files(
    command: &mut Command,
    input: File,
    stdout: &File,
    stderr: &File,
    timeout: Duration,
) -> Result<ExitStatus> {
    command.stdin(input);
    supervise(
        command,
        None,
        stdout,
        stderr,
        timeout,
        Duration::from_millis(20),
    )
}

fn check_size(stdout: &File, stderr: &File) -> Result<()> {
    ensure!(
        stdout.metadata()?.len() <= LIMIT && stderr.metadata()?.len() <= LIMIT,
        "helper exceeded output limit"
    );
    Ok(())
}

fn supervise(
    command: &mut Command,
    input: Option<Input>,
    stdout: &File,
    stderr: &File,
    timeout: Duration,
    idle: Duration,
) -> Result<ExitStatus> {
    let child = command
        .process_group(0)
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()
        .with_context(|| {
            format!(
                "start {program}",
                program = command.get_program().to_string_lossy()
            )
        })?;
    let mut group = Group {
        child,
        reaped: false,
    };

    let mut transfer = input
        .map(|input| {
            Transfer::new(
                group.child.stdin.take().context("missing helper stdin")?,
                input,
            )
        })
        .transpose()?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("helper timeout is too large")?;
    loop {
        check_size(stdout, stderr)?;
        ensure!(Instant::now() < deadline, "helper timed out");

        let mut progressed = false;
        if let Some(pending) = &mut transfer {
            progressed = pending.advance()?;
            if pending.complete() {
                transfer = None;
            }
        }
        if group.exited()? {
            ensure!(
                transfer.is_none(),
                "helper exited before receiving the complete request"
            );
            break;
        }
        if !progressed {
            thread::sleep(idle);
        }
    }

    let status = group.finish()?;
    check_size(stdout, stderr)?;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn file_backed_helper_preserves_the_selected_range_and_failure_diagnostics() -> Result<()> {
        let mut input = tempfile::tempfile()?;
        input.write_all(b"headerpayload")?;
        input.seek(std::io::SeekFrom::Start(6))?;
        let mut output = tempfile::tempfile()?;
        let mut diagnostics = tempfile::tempfile()?;
        let root = tempfile::tempdir()?;
        let status = run_files(
            Command::new("cat").arg("-").arg(root.path().join("absent")),
            input,
            &output,
            &diagnostics,
            Duration::from_secs(5),
        )?;
        assert!(!status.success());
        output.rewind()?;
        let mut bytes = Vec::new();
        output.read_to_end(&mut bytes)?;
        assert_eq!(bytes, b"payload");
        assert!(diagnostics.stream_position()? > 0);
        Ok(())
    }

    #[test]
    fn late_output_cannot_be_silently_truncated() -> Result<()> {
        let mut capture_file = tempfile::tempfile()?;
        capture_file.set_len(LIMIT)?;
        capture_file.seek(std::io::SeekFrom::End(0))?;
        capture_file.write_all(b"!")?;
        let empty = tempfile::tempfile()?;
        assert!(check_size(&capture_file, &empty).is_err());
        assert!(check_size(&empty, &capture_file).is_err());
        Ok(())
    }
}
