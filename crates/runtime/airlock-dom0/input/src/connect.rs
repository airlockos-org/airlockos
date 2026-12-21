//! Enable physical forwarding only after the same running GUI VM answers readiness.

use crate::commands;
use airlock_machine_core::{input::Receiver, services::qrexec::Call};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, bail, ensure};
use std::{
    thread,
    time::{Duration, Instant},
};

/// Retry the independently managed connection job; observer cleanup may cancel that job at boot.
pub(super) fn boot_ready(target: &GuestName, timeout: Option<u64>) -> Result<()> {
    let before = instance(target)?;
    let deadline = timeout.map(|seconds| Instant::now() + Duration::from_secs(seconds));
    let mut error = "input forwarding is not ready".to_owned();
    let mut delay = Duration::from_millis(500);
    while deadline.is_none_or(|at| Instant::now() < at) {
        let result = (|| -> Result<()> {
            commands::connect_input(deadline.map_or(Duration::from_secs(240), |at| {
                at.saturating_duration_since(Instant::now())
            }))?;
            check(target)?;
            Ok(())
        })();
        // A changed VM is a real startup failure. Transient transport failures
        // keep retrying without allowing an old instance to release a new login.
        ensure!(
            instance(target)? == before,
            "{target} restarted during boot input readiness"
        );
        match result {
            Ok(()) => return Ok(()),
            Err(failure) => {
                let latest = format!("{failure:#}");
                if latest != error {
                    eprintln!("Waiting for input on {target}: {latest}");
                }
                error = latest;
            }
        }
        thread::sleep(deadline.map_or(delay, |at| {
            delay.min(at.saturating_duration_since(Instant::now()))
        }));
        delay = (delay * 2).min(Duration::from_secs(4));
    }
    bail!("{target}: boot input readiness timed out: {error}")
}

/// Check running state before reading the current Xen identity; neither query starts a VM.
fn instance(target: &GuestName) -> Result<String> {
    let output = commands::input_instance(target)?;
    ensure!(
        !output.limited && output.status.success(),
        "could not read the running {target} instance: {error}",
        error = String::from_utf8_lossy(&output.stderr)
    );
    let xid = String::from_utf8(output.stdout)?
        .trim_end_matches('\n')
        .to_owned();
    ensure!(
        !xid.is_empty()
            && xid.bytes().all(|byte| byte.is_ascii_digit())
            && xid.parse::<u32>().is_ok_and(|xid| xid > 0),
        "could not identify the running {target} instance"
    );
    Ok(xid)
}

/// Recheck both running state and Xen identity after readiness, then enable and verify discovery.
pub(super) fn connect(target: &GuestName) -> Result<()> {
    let before = instance(target)?;
    let result = connect_instance(target, &before);
    if result.is_err() {
        // Reporting progress never authorizes initialization or masks the failure.
        if let Err(error) = commands::notify_input(&before, Call::Retrying) {
            eprintln!("cannot report input retry: {error:#}");
        }
    }
    result
}

/// Complete discovery and attached-device registration before explicitly releasing this VM's login.
fn connect_instance(target: &GuestName, before: &str) -> Result<()> {
    commands::input_receiver(target, true)?;
    let after = instance(target)?;
    ensure!(after == before, "{target} restarted during input readiness");

    commands::restart_input()?;
    commands::input_active()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_error = None;
    loop {
        match check(target) {
            Ok(()) => break,
            Err(error) if Instant::now() >= deadline => {
                return Err(error).context("input forwarding did not become ready");
            }
            Err(error) => {
                let detail = format!("{error:#}");
                if last_error
                    .as_ref()
                    .is_none_or(|(previous, at): &(String, Instant)| {
                        previous != &detail || at.elapsed() >= Duration::from_secs(5)
                    })
                {
                    eprintln!("Waiting for forwarded devices on {target}: {detail}");
                    last_error = Some((detail, Instant::now()));
                }
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    ensure!(
        instance(target)? == before,
        "{target} restarted while connecting input"
    );
    commands::notify_input(before, Call::Ready)?;
    Ok(())
}

/// Observe the daemon and kernel-registered receivers without starting or restarting anything.
pub fn check(target: &GuestName) -> Result<()> {
    commands::input_active()?;
    let physical = super::discovery::physical()?;
    let reply = commands::input_receiver(target, false)?;
    let receiver: Receiver =
        serde_json::from_str(&reply).context("invalid input receiver observation")?;
    receiver.covers(&physical).map_err(anyhow::Error::msg)
}
