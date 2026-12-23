//! Bound guest readiness and distinguish a new kernel from the previous, still responsive boot.

use super::{Session, common};
use airlock_nix_core::identity::BootId;
use anyhow::{Context, Result, ensure};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

fn probe_timeout() -> Result<Duration> {
    let seconds = common::setting("AIRLOCK_NIX_CLOSURE_QREXEC_TIMEOUT_SECONDS", "45").parse()?;
    ensure!(seconds > 0, "qrexec timeout must be positive");
    Ok(Duration::from_secs(seconds))
}

/// All commands in a readiness attempt share the scenario's remaining time.
fn wait<T>(
    guest: &str,
    evidence: &str,
    mut probe: impl FnMut(Instant, Duration) -> Result<Option<T>>,
) -> Result<T> {
    let seconds = common::setting("AIRLOCK_NIX_CLOSURE_WAIT_SECONDS", "240").parse()?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .context("qrexec wait too large")?;
    let limit = probe_timeout()?;
    let left = || deadline.saturating_duration_since(Instant::now());
    while !left().is_zero() {
        if let Some(value) = probe(deadline, limit.min(left()))? {
            return Ok(value);
        }
        thread::sleep(Duration::from_secs(3).min(left()));
    }
    anyhow::bail!("{guest} did not show {evidence} within {seconds}s")
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let time = deadline.saturating_duration_since(Instant::now());
    ensure!(!time.is_zero(), "guest probe deadline expired");
    Ok(time)
}

/// Require a responding Linux guest before running service probes.
pub(super) fn ready(session: &mut Session, guest: &str, output: &str) -> Result<()> {
    wait(guest, "qrexec readiness", |_, timeout| {
        let linux = session
            .remote_for(guest, ("uname", &["-a"]), None, output, timeout)
            .is_ok_and(|reply| reply.contains("Linux"));
        Ok(linux.then_some(()))
    })
}

fn parse_id(reply: &str) -> Result<BootId> {
    Ok(reply.to_ascii_lowercase().parse()?)
}

/// Observe a validated Linux boot identity through the selected guest's own qrexec channel.
pub(super) fn boot_id(session: &mut Session, guest: &str, output: &str) -> Result<BootId> {
    parse_id(&session.remote_for(guest, ("cat", &[BOOT_ID]), None, output, probe_timeout()?)?)
}

fn changed(previous: &BootId, reply: &str) -> Result<Option<BootId>> {
    let observed = parse_id(reply)?;
    Ok((&observed != previous).then_some(observed))
}

/// A guest may reboot directly or end up halted. Start it at most once, only after observing Halted.
pub(super) fn reboot(session: &mut Session, guest: &str, previous: &BootId) -> Result<BootId> {
    session.remote(
        guest,
        "systemctl",
        &["reboot"],
        None,
        "nix-closure-domain-reboot.log",
    )?;
    let mut started = false;
    wait(guest, "a new Linux boot ID", |deadline, timeout| {
        if let Ok(reply) = session.remote_for(
            guest,
            ("cat", &[BOOT_ID]),
            None,
            "nix-closure-domain-boot-id-after-reboot.log",
            timeout,
        ) {
            return changed(previous, &reply);
        }
        if !started && Instant::now() < deadline {
            let states = session.run_for(
                Command::new("qvm-ls").args(["--raw-data", "--fields", "NAME,STATE"]),
                None,
                "nix-closure-domain-reboot-power.log",
                remaining(deadline)?,
            )?;
            if states
                .lines()
                .any(|row| row.split_once('|') == Some((guest, "Halted")))
            {
                session.run_for(
                    Command::new("qvm-start").arg(guest),
                    None,
                    "nix-closure-domain-reboot-start.log",
                    remaining(deadline)?,
                )?;
                started = true;
            }
        }
        Ok(None)
    })
}

#[test]
fn a_reboot_requires_a_distinct_valid_kernel_identity() -> Result<()> {
    let first = "abcdabcd-1234-4567-8901-123456789abc";
    let previous = parse_id(first)?;
    assert!(changed(&previous, &first.to_ascii_uppercase())?.is_none());
    assert!(changed(&previous, "retry later").is_err());
    let second = "12345678-1234-4567-8901-123456789abc";
    assert_eq!(changed(&previous, second)?, Some(parse_id(second)?));
    Ok(())
}
