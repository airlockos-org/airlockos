//! Physical input commands. Only the forwarder owns long-lived sender groups.
use super::sender::input_rpc;
use crate::tool;
use airlock_dom0_process::{Captured, helper};
use airlock_machine_core::services::qrexec::Call;
use airlock_nix_core::identity::GuestName;
use anyhow::{Result, ensure};
use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    process::Stdio,
    time::Duration,
};

const CONNECT: &str = "airlock-gui-input-connect.service";

const INPUT: &str = "airlock-gui-input.target";

fn capture(program: &OsStr, args: &[OsString], timeout: Duration) -> Result<Captured> {
    let mut command = helper(program, args, &[]);
    command.stdin(Stdio::null());
    airlock_dom0_process::capture(command, timeout)
}

fn checked(program: impl AsRef<OsStr>, args: &[OsString], timeout: Duration) -> Result<String> {
    let program = program.as_ref();
    capture(program, args, timeout)?.checked_text(program, |_| None)
}

/// Invoke a fixed input helper with bounded output and owned process cleanup.
fn run(key: &str, program: &str, arguments: &[&str], seconds: u64) -> Result<String> {
    checked(
        tool(key, program),
        &arguments.iter().map(OsString::from).collect::<Vec<_>>(),
        Duration::from_secs(seconds),
    )
}

pub(crate) fn input_discovered(notify: PathBuf) -> Result<()> {
    // Forwarder owns live sender children here. Use the direct-child runner;
    // dom0's general runner assumes sole ownership of process descendants.
    airlock_nix_core::runtime::process::run(
        helper(notify.as_os_str(), &[], &[]).arg("--ready"),
        None,
        Some(Duration::from_secs(5)),
    )?
    .checked("publish completed input discovery")?;

    Ok(())
}

pub(crate) fn connect_input(timeout: Duration) -> Result<()> {
    checked(
        tool("AIRLOCK_INPUT_SYSTEMCTL", "systemctl"),
        &["start".into(), CONNECT.into()],
        timeout,
    )
    .map(drop)
}

pub(crate) fn input_instance(target: &GuestName) -> Result<Captured> {
    run(
        "AIRLOCK_INPUT_QVM_CHECK",
        "qvm-check",
        &["--running", target.as_str()],
        10,
    )?;
    capture(
        &tool("AIRLOCK_INPUT_QVM_LS", "qvm-ls"),
        &[
            "--raw-data".into(),
            "--fields".into(),
            "XID".into(),
            target.as_str().into(),
        ],
        Duration::from_secs(10),
    )
}

pub(crate) fn notify_input(instance: &str, status: Call) -> Result<()> {
    ensure!(
        instance.parse::<u32>()? > 0 && matches!(status, Call::Retrying | Call::Ready),
        "invalid input notification"
    );
    let rpc = input_rpc(status);
    run(
        "AIRLOCK_INPUT_QREXEC",
        "qrexec-client",
        &["-d", instance, "-T", "-w", "5", &rpc],
        15,
    )?;

    Ok(())
}

pub(crate) fn input_receiver(target: &GuestName, wait: bool) -> Result<String> {
    run(
        "AIRLOCK_INPUT_QREXEC",
        "qrexec-client",
        &[
            "-d",
            target.as_str(),
            "-T",
            "-w",
            if wait { "60" } else { "5" },
            &input_rpc(Call::Receiver),
        ],
        if wait { 65 } else { 10 },
    )
}

pub(crate) fn restart_input() -> Result<()> {
    run(
        "AIRLOCK_INPUT_SYSTEMCTL",
        "systemctl",
        &["restart", "airlock-gui-input.target"],
        30,
    )?;

    Ok(())
}

pub(crate) fn input_active() -> Result<()> {
    run(
        "AIRLOCK_INPUT_SYSTEMCTL",
        "systemctl",
        &[
            "is-active",
            "--quiet",
            "airlock-gui-input-discovery.service",
        ],
        5,
    )?;

    Ok(())
}

pub(crate) fn input_event(active: bool) -> Result<()> {
    let action = if active { "start" } else { "stop" };
    let mut args = vec!["--no-block".into(), action.into(), CONNECT.into()];
    if !active {
        args.push(INPUT.into());
    }
    checked(
        tool("AIRLOCK_INPUT_SYSTEMCTL", "systemctl"),
        &args,
        Duration::from_secs(10),
    )?;
    Ok(())
}

pub(crate) fn rebind_input() -> Result<()> {
    checked(
        std::env::current_exe()?,
        &["input".into(), "rebind".into()],
        Duration::from_secs(20),
    )?;

    Ok(())
}

pub(crate) fn input_journal(cursor: Option<&str>) -> Result<String> {
    let executable = tool("AIRLOCK_INPUT_JOURNALCTL", "journalctl");

    checked(&executable, &["--sync".into()], Duration::from_secs(10))?;
    let mut args = vec![
        "--boot".into(),
        "--dmesg".into(),
        "--no-pager".into(),
        "--output=json".into(),
    ];
    if let Some(cursor) = cursor {
        args.extend(["--after-cursor".into(), cursor.into()]);
    }
    checked(&executable, &args, Duration::from_secs(10))
}
