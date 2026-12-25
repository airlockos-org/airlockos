//! Isolated QEMU lab only. Stage this example as /run/worker-trial/probe
//! and airlock-vm-service (worker-trial feature) as /run/worker-trial/guest.
//! Run the probe as root with stdin open while sys-ctrl runs disposable_build.
//! Keep sys-ctrl running and deployments idle. Discard the overlay on interruption.
#![forbid(unsafe_code)]

#[path = "disposable_worker/profile.rs"]
mod profile;

use airlock_dom0_workers as workers;
use airlock_nix_core::{identity::BootId, runtime::process};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::Duration,
};

/// Launch only the image's ordinary user. The controller cannot select a
/// command, destination or executable. qvm-run streams the opaque request
/// and response. Only a successful exit after cleanup counts as completion.
fn relay(name: &str, uuid: &BootId) -> Result<()> {
    let mut bytes = Vec::new();
    fs::File::open("/run/worker-trial/guest")?
        .take(process::LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= process::LIMIT,
        "invalid guest service size"
    );
    let guest = |operation: &str| {
        let mut command = Command::new("/run/current-system/sw/bin/qvm-run");
        command.args(["--pass-io", "--no-gui", "--no-autostart", name, operation]);
        command
    };
    // qubes.VMShell consumes one command line followed by raw stdin.
    let prepare = concat!(
        r#"test "$(ls /sys/class/net)" = lo && "#,
        r#"(qrexec-client-vm dom0 airlock.Ctrl.MachineControl+status </dev/null >/dev/null; test "$?" = 126) && "#,
        r#"mkdir "$HOME/.worker-trial" && "#,
        r#"cat > "$HOME/.worker-trial/service" && chmod 700 "$HOME/.worker-trial/service""#
    );
    process::run(
        &mut guest(prepare),
        Some(bytes),
        Some(Duration::from_secs(30)),
    )?
    .checked("prepare worker")?;
    let dispatch = format!(
        concat!(
            r#"exec "$HOME/.worker-trial/service" worker "#,
            r#"--repo "$HOME/dev/airlockos-machine" --state "$HOME/.worker-trial/state" "#,
            r#"--cache "$HOME/.worker-trial/cache" --store /rw/airlock-builder/merged "#,
            "trial {uuid}"
        ),
        uuid = uuid
    );
    writeln!(std::io::stdout(), "{uuid}")?;
    std::io::stdout().flush()?;
    // Never copy guest diagnostics (including archive contents) into dom0 logs.
    let mut stream = guest(&dispatch);
    stream.stderr(std::process::Stdio::null());
    let status = airlock_dom0_process::stream(stream, Duration::from_secs(360))?;
    ensure!(status.success(), "worker job failed");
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
        Some("serve") => workers::run(profile::offline()?, relay),
        _ => anyhow::bail!("unexpected operation"),
    }
}
