//! Service-specific observation over the shared bounded process transport.

use airlock_machine_core::model::MachineStatus;
pub(crate) use airlock_nix_core::runtime::process::{LIMIT, OwnedChild, output, run, text};
use airlock_nix_core::runtime::{Result, decode, protocol::control::STATUS_REQUEST};
use std::{process::Command, time::Duration};

/// A failed deployment phase is a successful status observation. Preserve its
/// diagnostic `error` field rather than treating it as a failed RPC operation.
pub(crate) fn machine_status() -> Result<MachineStatus> {
    let mut bytes = serde_json::to_vec(&STATUS_REQUEST)?;
    bytes.push(b'\n');

    let call = airlock_machine_core::services::qrexec::Call::Controller;
    let route = format!("{}+{}", call.service(), call.argument());
    let result = run(
        Command::new("qrexec-client-vm").args(["dom0", &route]),
        Some(bytes),
        Some(Duration::from_secs(20)),
    )?;

    let raw = result.checked("observe machine status")?;
    decode(&raw)
}

pub(crate) fn user_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    let uid = rustix::process::getuid().as_raw();
    let runtime = format!("/run/user/{uid}");
    cmd.env("XDG_RUNTIME_DIR", &runtime).env(
        "DBUS_SESSION_BUS_ADDRESS",
        format!("unix:path={runtime}/bus"),
    );
    cmd
}
