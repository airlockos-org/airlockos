//! A waiting privileged helper receives a single completion or cancellation by EOF.
//! Sudo and the USB tool use the terminal and stderr for credentials and progress.

use super::{CompletedBuild, READY};
use airlock_nix_core::runtime::process::OwnedChild;
use anyhow::{Context, Result, ensure};
use std::{
    io::{BufRead, BufReader, Read},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Waiting {
    // Keep the only request pipe on the original child until authorization.
    child: OwnedChild,
}

impl Waiting {
    pub(super) fn start(command: &mut Command) -> Result<Self> {
        let mut waiting = Self {
            child: OwnedChild(
                command
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()?,
            ),
        };
        let output = waiting.child.0.stdout.take().context("USB helper output")?;
        let mut message = Vec::new();
        BufReader::new(output)
            .take(READY.len() as u64)
            .read_until(b'\n', &mut message)?;
        ensure!(
            message == READY,
            "USB preparation did not confirm readiness; image build was not started."
        );
        Ok(waiting)
    }

    pub(super) fn authorize(mut self, completed: &CompletedBuild) -> Result<()> {
        let mut request = self.child.0.stdin.take().context("USB helper input")?;
        completed.write(&mut request)?;
        drop(request);
        // No timeout may interrupt an authorized disk write.
        let status = self.child.0.wait()?;
        ensure!(status.success(), "USB provisioning failed: {status}");
        Ok(())
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        // On cancellation, allow credential cleanup before the child guard
        // terminates and reaps an unresponsive helper.
        drop(self.child.0.stdin.take());
        let started = Instant::now();
        while self.child.0.try_wait().is_ok_and(|status| status.is_none())
            && started.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(20));
        }
    }
}
