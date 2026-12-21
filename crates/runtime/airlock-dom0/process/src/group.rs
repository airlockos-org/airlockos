//! Keep each leader unreaped until its group is stopped. Reap adopted descendants
//! only after every sibling has finished, including during unwinding.

use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, WaitOptions};
use std::{
    fs::File,
    io::Read,
    os::unix::process::CommandExt,
    process::{Child, Command, ExitStatus},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// The dedicated service owns the whole child tree. A second supervision loop
/// must never reap children that the first loop is still waiting on.
static OWNER: Mutex<()> = Mutex::new(());

/// Best-effort cleanup when an early return or panic interrupts the normal drain.
struct Orphans {
    // Keep the fallback armed until the last adopted child has been reaped.
    pending: bool,
}

impl Drop for Orphans {
    fn drop(&mut self) {
        if self.pending {
            let _ = reap_descendants(Instant::now() + CLEANUP_TIMEOUT);
        }
    }
}

/// The operation must stop every owned group before returning its result. On failure,
/// the group guards drop before process-wide cleanup runs.
pub(super) fn supervise<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
    let _owner = OWNER
        .try_lock()
        .map_err(|_| anyhow::anyhow!("dom0 helper supervision already active or interrupted"))?;
    // Reject a caller that already owns other children before enabling adoption.
    ensure!(
        children()?.trim().is_empty(),
        "dom0 supervision requires exclusive child ownership"
    );
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
    let mut orphans = Orphans { pending: true };
    let result = operation()?;
    reap_descendants(Instant::now() + CLEANUP_TIMEOUT)?;
    orphans.pending = false;
    Ok(result)
}

pub(super) struct OwnedChild {
    /// Child handle retained until the group has been signalled and the leader reaped.
    child: Option<Child>,
    /// The leader's PID is also its process group ID.
    group: Pid,
}

fn exited(pid: Pid) -> Result<bool> {
    loop {
        match rustix::process::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => return Ok(status.is_some()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

/// The service runs helpers from its main thread. A subreaper also adopts
/// grandchildren that changed session and escaped their original process group.
fn children() -> Result<String> {
    let path = format!("/proc/self/task/{pid}/children", pid = std::process::id());
    let mut bytes = String::new();
    File::open(&path)?
        .take(128 * 1024 + 1)
        .read_to_string(&mut bytes)?;
    ensure!(bytes.len() <= 128 * 1024, "too many helper descendants");
    Ok(bytes)
}

fn reap_descendants(deadline: Instant) -> Result<()> {
    loop {
        let bytes = children()?;
        if bytes.trim().is_empty() {
            return Ok(());
        }

        for child in bytes.split_whitespace() {
            let pid = Pid::from_raw(child.parse()?).context("invalid helper PID")?;
            // A child PID remains ours, even after exit, until we reap it.
            match rustix::process::kill_process(pid, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => return Err(error.into()),
            }
            match rustix::process::waitpid(Some(pid), WaitOptions::NOHANG) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }

        ensure!(
            Instant::now() < deadline,
            "helper descendant cleanup timed out"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

impl OwnedChild {
    pub(super) fn spawn(command: &mut Command) -> Result<Self> {
        let child = command.process_group(0).spawn().with_context(|| {
            format!(
                "start {program}",
                program = command.get_program().to_string_lossy()
            )
        })?;
        Ok(Self {
            group: Pid::from_child(&child),
            child: Some(child),
        })
    }

    pub(super) fn exited(&self) -> Result<bool> {
        exited(self.group)
    }

    pub(super) fn finish(&mut self) -> Result<ExitStatus> {
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        let child = self.child.as_mut().context("helper already reaped")?;
        // Keep the leader unreaped until signalling its group. Otherwise its
        // PID could be reused and a late cleanup could kill an unrelated group.
        match rustix::process::kill_process_group(self.group, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(error) => return Err(error.into()),
        }
        let _ = child.kill();
        while !exited(self.group)? {
            ensure!(Instant::now() < deadline, "helper cleanup timed out");
            thread::sleep(Duration::from_millis(10));
        }

        let status = child.wait()?;
        self.child = None;

        Ok(status)
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.finish();
        }
    }
}
