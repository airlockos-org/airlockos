//! Isolated QEMU lab only. Stage this example as /run/worker-trial/probe
//! and airlock-qemu-worker-image as a root-owned /var/lib/worker-image.
//! Run the probe as root with stdin open while sys-ctrl runs disposable_build.
//! Keep sys-ctrl running and deployments idle. Discard the overlay on interruption.
#![forbid(unsafe_code)]

#[path = "disposable_worker/profile.rs"]
mod profile;

use airlock_dom0_workers as workers;
use airlock_nix_core::identity::BootId;
use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

/// Grant one direct route after startup and revoke it before retirement.
/// Never receive a job, archive or guest diagnostic on the control stream.
fn lease(name: &str, uuid: &BootId) -> Result<()> {
    let path = format!("/var/lib/airlock/qubes-policy.d/00-worker-{name}.policy");
    let grant = publish(
        Path::new(&path),
        &format!("airlock.Worker.Build +{uuid} sys-ctrl {name} allow user=user autostart=no\n"),
        0o644,
    )?;
    let result = wait_for_release(name, uuid);
    grant.close()?;
    result
}

/// A stalled client, EOF or invalid release must also retire the disposable.
fn wait_for_release(name: &str, uuid: &BootId) -> Result<()> {
    writeln!(std::io::stdout(), "{name} {uuid}")?;
    std::io::stdout().flush()?;
    let mut input = std::io::stdin();
    let mut fds = [PollFd::new(&input, PollFlags::IN)];
    let limit = Timespec {
        tv_sec: 360,
        tv_nsec: 0,
    };
    ensure!(poll(&mut fds, Some(&limit))? == 1, "worker lease expired");
    let mut release = [0];
    input.read_exact(&mut release)?;
    ensure!(release == [1], "invalid worker release");
    Ok(())
}

/// Publish lab-only files atomically without replacing any existing endpoint.
fn publish(path: &Path, content: &str, mode: u32) -> Result<tempfile::TempPath> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("missing parent")?)?;
    file.write_all(content.as_bytes())?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    file.persist_noclobber(path)?;
    Ok(tempfile::TempPath::try_from_path(path)?)
}

/// Expose a single fixed profile to sys-ctrl only during the operator's session.
fn listen() -> Result<()> {
    let handler = publish(
        Path::new("/etc/qubes-rpc/airlock.WorkerTrial"),
        r#"#!/bin/sh
set -eu
test "$QREXEC_REMOTE_DOMAIN" = sys-ctrl
test "$QREXEC_SERVICE_ARGUMENT" = offline
exec /run/wrappers/bin/sudo -n /run/worker-trial/probe serve
"#,
        0o755,
    )?;
    let policy = publish(
        Path::new("/var/lib/airlock/qubes-policy.d/01-worker-trial.policy"),
        "airlock.WorkerTrial +offline sys-ctrl dom0 allow
airlock.WorkerTrial * @anyvm * deny
airlock.Worker.Build * @anyvm * deny
",
        0o644,
    )?;
    eprintln!("ready");
    let _ = std::io::stdin().read(&mut [0])?;
    policy.close()?;
    handler.close()?;
    Ok(())
}

/// The operator owns policy installation. The Qubes handler can request one
/// fixed profile and gets no success acknowledgement until retirement.
fn main() -> Result<()> {
    workers::check_lab()?;
    match std::env::args().nth(1).as_deref() {
        None => listen(),
        Some("serve") => {
            workers::run(profile::offline()?, lease)?;
            writeln!(std::io::stdout(), "retired")?;
            Ok(())
        }
        _ => anyhow::bail!("unexpected operation"),
    }
}
