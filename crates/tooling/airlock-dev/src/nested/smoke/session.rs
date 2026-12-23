//! Bound nested VM launch, readiness, shutdown and signal handling to the same child.

use super::*;

use process::ProcessGroup;
use std::process::ExitStatus;

type ChildState = std::sync::Arc<std::sync::Mutex<Option<ProcessGroup>>>;

fn release(child: &ChildState, keep: bool) {
    let mut slot = child.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(group) = slot.take()
        && keep
    {
        group.detach();
    }
}

fn poll(child: &ChildState) -> Result<Option<ExitStatus>> {
    let mut slot = child
        .lock()
        .map_err(|_| anyhow::anyhow!("VM owner lock poisoned"))?;
    if !slot
        .as_ref()
        .context("VM child no longer owned")?
        .exited()?
    {
        return Ok(None);
    }
    Ok(Some(
        slot.take().context("VM child no longer owned")?.finish()?,
    ))
}

fn running(child: &ChildState) -> Result<()> {
    if let Some(status) = poll(child)? {
        anyhow::bail!("VM launcher exited early ({status}); see QEMU log");
    }
    Ok(())
}

fn wait_for_shutdown(child: &ChildState, timeout: Duration, required: bool) -> Result<()> {
    let started = Instant::now();
    loop {
        if let Some(status) = poll(child)? {
            ensure!(
                status.success(),
                "VM launcher failed during shutdown ({status})"
            );
            return Ok(());
        }
        if started.elapsed() >= timeout {
            ensure!(!required, "VM did not shut down cleanly");
            return Ok(());
        }
        thread::sleep(Duration::from_secs(2));
    }
}

/// An owned signal listener; closing it prevents a lingering thread after ordinary completion.
struct Cancellation {
    /// Registration handle used to wake and close the listener on normal return.
    handle: signal_hook::iterator::Handle,
    /// Joined before returning from the runner, keeping registrations local to this invocation.
    worker: Option<thread::JoinHandle<()>>,
}

impl Cancellation {
    /// Preserve the shell runner's INT/TERM cleanup even during a blocking SSH or build command.
    fn new(child: ChildState, keep: bool) -> Result<Self> {
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
        ])?;
        let handle = signals.handle();
        let worker = thread::spawn(move || {
            if let Some(signal) = signals.forever().next() {
                release(&child, keep);
                std::process::exit(128 + signal);
            }
        });
        Ok(Self {
            handle,
            worker: Some(worker),
        })
    }
}

impl Drop for Cancellation {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Own the signal listener even when reusing a VM. Only a fresh launch
/// gives this session permission to power off or terminate the guest.
pub(super) struct Session {
    /// Reusing an SSH endpoint grants no shutdown authority.
    reused: bool,
    /// Child slot visible to signal handling even while launching.
    child: ChildState,
    /// Preserve a newly launched VM for manual diagnostics.
    keep: bool,
    /// Listen until after diagnostics and optional collection.
    _cancellation: Cancellation,
}

impl Session {
    pub(super) fn new(keep: bool) -> Result<Self> {
        let child = ChildState::default();
        let listener = Cancellation::new(child.clone(), keep)?;
        Ok(Self {
            reused: false,
            child,
            keep,
            _cancellation: listener,
        })
    }

    pub(super) fn start(&mut self, context: &Context) -> Result<()> {
        self.reused =
            toggle("AIRLOCK_REUSE_WARM_VM", false)? && ssh_ready(context, Duration::from_secs(10));
        if !self.reused {
            let log = context.logs.join("vm-gui-smoke-qemu.log");
            let output = File::create(&log)?;
            let timeout = number("AIRLOCK_VM_RUN_TIMEOUT", 14400)?;
            let start_wait = Duration::from_secs(number("AIRLOCK_VM_START_WAIT_SECONDS", timeout)?);
            let mut command = Command::new("timeout");
            command
                .args(["-k", "20s", &timeout.to_string()])
                .arg(format!("/proc/{}/exe", std::process::id()))
                .arg("--repository-root")
                .arg(&context.root)
                .args(["nested", "run"])
                .env(
                    "AIRLOCK_VM_IMAGE_ATTR",
                    setting("AIRLOCK_VM_IMAGE_ATTR", "airlock-vm-gui-dev-image"),
                )
                .env("AIRLOCK_VM_DISPLAY", setting("AIRLOCK_VM_DISPLAY", "gtk"))
                .stdin(Stdio::null())
                .stdout(output.try_clone()?)
                .stderr(output);
            {
                let mut state = self
                    .child
                    .lock()
                    .map_err(|_| anyhow::anyhow!("VM owner lock poisoned"))?;
                *state = Some(ProcessGroup::spawn(&mut command)?);
            }
            wait_for_start(&self.child, &log, start_wait)?;
        }

        ready(context, (!self.reused).then_some(&self.child))
    }

    pub(super) fn shutdown(&self, context: &Context) -> Result<()> {
        if self.reused {
            return Ok(());
        }
        running(&self.child)?;
        if !self.keep && toggle("AIRLOCK_SHUTDOWN_VM_ON_SUCCESS", false)? {
            let timeout = Duration::from_secs(number("AIRLOCK_VM_SHUTDOWN_WAIT_SECONDS", 180)?);
            let required = toggle("AIRLOCK_REQUIRE_CLEAN_SHUTDOWN", false)?;
            // SSH may disconnect before systemctl can reply. Require the launcher's exit.
            let started = Instant::now();
            let _ = process::run(
                context.connection(false)?.arg("sudo -n systemctl poweroff"),
                None,
                Some(timeout),
            );
            wait_for_shutdown(
                &self.child,
                timeout.saturating_sub(started.elapsed()),
                required,
            )?;
        }
        Ok(())
    }

    /// Release our child before automatic collection while keeping signal handling active.
    pub(super) fn release(&mut self) {
        release(&self.child, self.keep);
    }
}

/// Inspect only new log bytes. A marker split across reads is still one line.
fn wait_for_start(child: &ChildState, log: &Path, timeout: Duration) -> Result<()> {
    use std::io::Read;
    let mut stream = File::open(log)?;
    let started = Instant::now();
    let mut bytes = [0; 8192];
    let marker = b"starting VM\n";
    let mut index = 0;
    loop {
        running(child)?;
        let count = stream.read(&mut bytes)?;
        for byte in &bytes[..count] {
            if marker.get(index) == Some(byte) {
                index += 1;
                if index == marker.len() {
                    return Ok(());
                }
            } else {
                index = if *byte == b'\n' { 0 } else { marker.len() };
            }
        }
        ensure!(
            started.elapsed() < timeout,
            "VM did not start before deadline"
        );
        if count == 0 {
            thread::sleep(Duration::from_secs(1));
        }
    }
}

fn ssh_ready(context: &Context, timeout: Duration) -> bool {
    let Ok(mut connection) = context.connection(false) else {
        return false;
    };
    process::run(connection.arg("echo ssh-ready"), None, Some(timeout))
        .is_ok_and(|reply| reply.status.success() && reply.stdout.trim_ascii() == b"ssh-ready")
}

const SERVICES: [&str; 4] = [
    "libvirtd",
    "qubesd",
    "qubes-db-dom0",
    "qubes-qrexec-policy-daemon",
];

/// A multi-unit is-active exits successfully if even one unit is active.
fn all_active(reply: &[u8]) -> bool {
    std::str::from_utf8(reply)
        .is_ok_and(|states| states.lines().eq(SERVICES.iter().map(|_| "active")))
}

fn ready(context: &Context, vm: Option<&ChildState>) -> Result<()> {
    let started = Instant::now();
    let timeout = Duration::from_secs(number("AIRLOCK_VM_SSH_WAIT_SECONDS", 240)?);
    let query = format!(
        "systemctl is-active {units}",
        units = support::join(&SERVICES)
    );
    let log = context.logs.join("vm-gui-services.log");
    loop {
        if let Some(vm) = vm {
            running(vm)?;
        }
        let left = timeout.saturating_sub(started.elapsed());
        ensure!(
            !left.is_zero(),
            "nested SSH and dom0 services did not become ready"
        );
        let mut ssh = context.connection(false)?;
        if let Ok(reply) = process::run(
            ssh.arg(&query),
            None,
            Some(left.min(Duration::from_secs(10))),
        ) {
            if !reply.stdout.is_empty() {
                support::atomic(&log, &reply.stdout)?;
            }
            if reply.status.success() && all_active(&reply.stdout) {
                break;
            }
        }
        thread::sleep(Duration::from_secs(3).min(timeout.saturating_sub(started.elapsed())));
    }
    if let Some(vm) = vm {
        running(vm)?;
    }
    support::atomic(
        &context.logs.join("vm-gui-observe.json"),
        context.remote(&["airlock-observe-dom0"])?.as_bytes(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_requires_an_active_result_for_each_service() {
        assert!(all_active(b"active\nactive\nactive\nactive\n"));
        assert!(!all_active(b"active\nfailed\nactive\nactive\n"));
        assert!(!all_active(b"active\nactive\nactive\n"));
        assert!(!all_active(b"active\nactive\nactive\nactive\nactive\n"));
    }

    #[test]
    fn shutdown_requires_a_successful_exit() -> Result<()> {
        for code in [0, 1, 124] {
            let child =
                ProcessGroup::spawn(Command::new("sh").args(["-c", &format!("exit {code}")]))?;
            let state = ChildState::default();
            let start = Instant::now();
            while !child.exited()? {
                ensure!(start.elapsed() < Duration::from_secs(5), "child stuck");
                thread::yield_now();
            }
            *state.lock().unwrap() = Some(child);
            assert_eq!(
                wait_for_shutdown(&state, Duration::ZERO, true).is_ok(),
                code == 0
            );
        }
        Ok(())
    }

    #[test]
    fn split_launch_marker_and_shutdown_timeout() -> Result<()> {
        let state = ChildState::default();
        *state.lock().unwrap() = Some(ProcessGroup::spawn(Command::new("sleep").arg("60"))?);
        let mut log = tempfile::NamedTempFile::new()?;
        use std::io::Write;
        log.write_all(&vec![b'x'; 8188])?;
        log.write_all(b"\nstarting VM\n")?;
        wait_for_start(&state, log.path(), Duration::from_secs(1))?;
        assert!(wait_for_shutdown(&state, Duration::ZERO, true).is_err());
        release(&state, false);
        assert!(state.lock().unwrap().is_none());
        Ok(())
    }
}
