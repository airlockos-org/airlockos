//! Bounded interactive JSON peers let tests observe a handshake before supplying the next request bytes.

use airlock_nix_core::runtime::process::ProcessGroup;
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde_json::Value;
use std::{
    io::{Read, Write},
    process::{ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

/// Own one interactive process and cancel its process group if a scenario fails mid-handshake.
pub struct Dialogue {
    // Leader stays owned until completion or cancellation.
    child: Option<ProcessGroup>,
    // Closed explicitly to signal request EOF while keeping the reply stream readable.
    input: Option<ChildStdin>,
    // Unbuffered reply bytes are polled before every read, including between JSON frames.
    output: ChildStdout,
    // Keep stderr on a regular file so diagnostic output cannot block the protocol.
    errors: tempfile::NamedTempFile,
}

impl Dialogue {
    /// Spawn an explicitly prepared process with independent request and reply pipes.
    pub fn spawn(command: &mut Command) -> Result<Self> {
        let errors = tempfile::NamedTempFile::new()?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(errors.reopen()?));
        let mut child = ProcessGroup::spawn(command)?;
        Ok(Self {
            input: child.take_stdin(),
            output: child.take_stdout().context("interactive output")?,
            child: Some(child),
            errors,
        })
    }

    /// Write and flush the next bounded protocol segment without closing the request stream.
    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .context("request stream already closed")?;
        input.write_all(bytes)?;
        input.flush()?;
        Ok(())
    }

    /// Read exactly one JSON line under a deadline, independent of whether the sender has closed stdin.
    pub fn reply(&mut self, timeout: Duration) -> Result<Value> {
        Ok(serde_json::from_slice(&self.line(timeout)?)?)
    }

    /// Read one bounded newline-terminated protocol frame, including non-JSON tool readiness replies.
    pub fn line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        self.until(b"\n", timeout)
    }

    /// Read a bounded terminal or protocol prompt under a deadline, excluding its terminating marker.
    pub fn until(&mut self, marker: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        ensure!(!marker.is_empty(), "an interactive marker cannot be empty");
        let deadline = Instant::now() + timeout;
        let mut bytes = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .with_context(|| {
                    format!(
                        "interactive reply timed out after {length} bytes",
                        length = bytes.len()
                    )
                })?;
            let mut fds = [PollFd::new(&self.output, PollFlags::IN)];
            match poll(&mut fds, Some(&Timespec::try_from(remaining)?)) {
                Ok(0) => anyhow::bail!(
                    "interactive reply timed out after {length} bytes",
                    length = bytes.len()
                ),
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
            }
            let mut byte = [0];
            ensure!(
                self.output.read(&mut byte)? == 1,
                "interactive peer closed its reply: {errors}",
                errors = self.errors()?
            );
            bytes.push(byte[0]);
            if bytes.ends_with(marker) {
                bytes.truncate(bytes.len() - marker.len());
                return Ok(bytes);
            }
            ensure!(
                bytes.len() <= 1024 * 1024,
                "interactive reply exceeds limit"
            );
        }
    }

    /// Observe whether the owned process is still running without relinquishing cleanup ownership.
    pub fn running(&mut self) -> Result<bool> {
        Ok(match &self.child {
            Some(group) => !group.exited()?,
            None => false,
        })
    }

    /// Close requests and wait only for the owned process's bounded shutdown.
    pub fn finish(&mut self) -> Result<std::process::ExitStatus> {
        drop(self.input.take());
        let group = self
            .child
            .take()
            .context("interactive peer already finished")?;
        crate::process::finish(group, Duration::from_secs(5)).with_context(|| {
            format!(
                "interactive peer failed to stop: {errors}",
                errors = self.errors().unwrap_or_default()
            )
        })
    }

    /// Retain original helper diagnostics for failed protocol assertions.
    pub fn errors(&self) -> Result<String> {
        Ok(std::fs::read_to_string(self.errors.path())?)
    }
}
