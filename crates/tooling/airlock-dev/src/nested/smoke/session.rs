//! Bound nested VM launch, readiness, shutdown and signal handling to the same child.

use super::*;

/// Shared ownership serializes signal cleanup and status polling to prevent signalling a reused PID.
type ChildState = std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>;

/// Only the QEMU child started by this invocation is terminated on ordinary scope exit.
struct Vm {
    /// Owned timeout/QEMU child, shared only with the cancellation listener.
    child: ChildState,
    /// Explicit diagnostic choice to leave this invocation's VM running.
    keep: bool,
}

/// Terminate only a still-owned process group before reaping its reserved leader identity.
fn terminate(state: &ChildState) {
    if let Ok(mut state) = state.lock()
        && let Some(mut child) = state.take()
        && child.try_wait().ok().flatten().is_none()
    {
        if let Ok(pid) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(pid)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Vm {
    /// Observe only this invocation's child while holding the cancellation ownership lock.
    fn exited(&self) -> Result<bool> {
        Ok(self
            .child
            .lock()
            .map_err(|_| anyhow::anyhow!("VM owner lock poisoned"))?
            .as_mut()
            .context("VM child no longer owned")?
            .try_wait()?
            .is_some())
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        if !self.keep {
            terminate(&self.child);
        }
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
                if !keep {
                    terminate(&child);
                }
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
    /// A reused VM never acquires an owned process.
    vm: Option<Vm>,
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
            vm: None,
            child,
            keep,
            _cancellation: listener,
        })
    }

    pub(super) fn start(&mut self, context: &Context) -> Result<()> {
        let reuse = toggle("AIRLOCK_REUSE_WARM_VM", false)?
            && context.remote(&["echo", "ssh-ready"]).is_ok();
        if !reuse {
            let log = context.logs.join("vm-gui-smoke-qemu.log");
            let output = File::create(&log)?;
            let mut command = Command::new("timeout");
            command
                .args([
                    "-k",
                    "20s",
                    &number("AIRLOCK_VM_RUN_TIMEOUT", 14400)?.to_string(),
                ])
                .arg(std::env::current_exe()?)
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
                .stderr(output)
                .process_group(0);
            {
                let mut state = self
                    .child
                    .lock()
                    .map_err(|_| anyhow::anyhow!("VM owner lock poisoned"))?;
                *state = Some(command.spawn()?);
            }
            let owned = self.vm.insert(Vm {
                child: self.child.clone(),
                keep: self.keep,
            });
            let deadline = Instant::now()
                + Duration::from_secs(number(
                    "AIRLOCK_VM_START_WAIT_SECONDS",
                    number("AIRLOCK_VM_RUN_TIMEOUT", 14400)?,
                )?);
            while !fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .any(|line| line == "starting VM")
            {
                ensure!(!owned.exited()?, "VM launcher exited; see QEMU log");
                ensure!(
                    Instant::now() < deadline,
                    "VM did not start before deadline"
                );
                thread::sleep(Duration::from_secs(3));
            }
        }

        ready(context, self.vm.as_ref())
    }

    pub(super) fn shutdown(&self, context: &Context) -> Result<()> {
        if toggle("AIRLOCK_SHUTDOWN_VM_ON_SUCCESS", false)?
            && !self.keep
            && let Some(vm) = &self.vm
        {
            let _ = context.remote(&["sudo", "-n", "systemctl", "poweroff"]);
            let deadline = Instant::now()
                + Duration::from_secs(number("AIRLOCK_VM_SHUTDOWN_WAIT_SECONDS", 180)?);
            while !vm.exited()? && Instant::now() < deadline {
                thread::sleep(Duration::from_secs(2));
            }
            ensure!(
                !toggle("AIRLOCK_REQUIRE_CLEAN_SHUTDOWN", false)? || vm.exited()?,
                "VM did not shut down cleanly"
            );
        }
        Ok(())
    }

    /// Release our child before automatic collection while keeping signal handling active.
    pub(super) fn release(&mut self) {
        self.vm.take();
    }
}

fn ready(context: &Context, vm: Option<&Vm>) -> Result<()> {
    let deadline =
        Instant::now() + Duration::from_secs(number("AIRLOCK_VM_SSH_WAIT_SECONDS", 240)?);
    while context.remote(&["echo", "ssh-ready"]).is_err() {
        ensure!(Instant::now() < deadline, "nested SSH did not become ready");
        if let Some(vm) = vm {
            ensure!(!vm.exited()?, "VM exited before SSH readiness");
        }
        thread::sleep(Duration::from_secs(3));
    }
    fs::write(
        context.logs.join("vm-gui-observe.json"),
        context.remote(&["airlock-observe-dom0"])?,
    )?;
    fs::write(
        context.logs.join("vm-gui-services.log"),
        context.remote(&[
            "systemctl",
            "is-active",
            "libvirtd",
            "qubesd",
            "qubes-db-dom0",
            "qubes-qrexec-policy-daemon",
        ])?,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Scope cleanup cancels the process it owns while an explicit keep request leaves it alive.
    #[test]
    fn vm_cleanup_respects_owned_and_kept_processes() -> Result<()> {
        for keep in [false, true] {
            let child = Command::new("sleep").arg("60").process_group(0).spawn()?;
            let pid = rustix::process::Pid::from_child(&child);
            let state: ChildState = std::sync::Arc::new(std::sync::Mutex::new(Some(child)));
            let vm = Vm {
                child: state.clone(),
                keep,
            };
            assert!(!vm.exited()?);
            drop(vm);
            if keep {
                assert!(rustix::process::test_kill_process(pid).is_ok());
                terminate(&state);
            } else {
                assert!(state.lock().unwrap().is_none());
            }
        }
        Ok(())
    }
}
