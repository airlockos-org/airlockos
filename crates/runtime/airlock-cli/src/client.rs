//! Submit source to sys-ctrl and stream observations from dom0 through fixed Qubes services.

use airlock_nix_core::identity::{GuestName, JobId};
use airlock_nix_core::job::JobStatusRequest;
use airlock_nix_core::runtime::{
    Result, decode, emit,
    process::{self, OwnedChild},
    protocol::{
        Action, Header, RequestSchema,
        control::{MachineControlAction, MachineControlRequest},
    },
    require,
};
use serde::Serialize;
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::{ChildStdin, Command, Stdio},
    time::Duration,
};

/// Read one controller job's feedback without contacting dom0 or changing state.
pub(crate) fn review_status(request_id: JobId) -> Result<u8> {
    let mut request = serde_json::to_vec(&JobStatusRequest { request_id })?;
    request.push(b'\n');

    let result = process::run(
        Command::new("qrexec-client-vm").args(["sys-ctrl", "airlock.Ctrl.ReviewStatus"]),
        Some(request),
        Some(Duration::from_secs(30)),
    )?;
    let code = result.status.code().unwrap_or(1) as u8;
    if result.status.success() {
        let status: airlock_machine_core::controller_job::JobStatusReply = decode(&result.stdout)?;
        emit(&status)?;
    } else {
        let failure: airlock_nix_core::runtime::RuntimeFailure = decode(&result.stdout)?;
        emit(&failure)?;
    }
    Ok(code)
}

/// Upload committed source and wait for the human decision; approval is not deployment success.
pub(crate) fn source(
    action: Action,
    target: Option<GuestName>,
    repo: Option<PathBuf>,
) -> Result<u8> {
    let repo = match repo {
        Some(repo) => repo,
        None => airlock_nix_core::runtime::home()?.join("airlockos-machine"),
    };
    let temp = tempfile::Builder::new()
        .prefix("airlock-nix-submit-")
        .tempdir()?;

    let (source, archive) = airlock_nix_core::runtime::source::source_archive(&repo, temp.path())?;
    let header = Header {
        schema: RequestSchema::V1,
        action,
        target,
        revision: source.revision,
        lock_hash: source.lock_hash,
        archive_bytes: archive.metadata()?.len(),
    };
    header.candidate()?;

    stream("sys-ctrl", "airlock.Ctrl.GuestDeploy", |stdin| {
        serde_json::to_writer(&mut *stdin, &header)?;
        stdin.write_all(b"\n")?;
        let sent = io::copy(&mut archive.take(header.archive_bytes), stdin)?;
        require(sent == header.archive_bytes, "incomplete source archive")
    })
}

/// Only observations may cross the guest machine-control route.
pub(super) fn observe<R: Serialize, T: Serialize>(
    action: MachineControlAction<R, T>,
) -> Result<u8> {
    let request = MachineControlRequest::V1(action);
    let mut bytes = serde_json::to_vec(&request)?;
    let MachineControlRequest::V1(action) = request;
    let control = action.guest_control();
    require(
        matches!(
            control,
            airlock_machine_core::services::qrexec::GuestControl::Observe(_)
        ),
        "run this operation locally in dom0 with airlock-dom0-service",
    )?;
    let scope = control.argument();
    let service = airlock_machine_core::services::qrexec::Call::Assistant.service();
    let route = format!("{service}+{scope}");
    bytes.push(b'\n');
    require(
        bytes.len() <= 65536,
        "machine control request exceeds 64 KiB",
    )?;

    stream("dom0", &route, |stdin| Ok(stdin.write_all(&bytes)?))
}

/// Inherit the peer's output so progress and early human decisions remain visible.
/// Close the request before waiting. A peer rejection takes precedence over a broken upload pipe.
fn stream(
    target: &str,
    service: &str,
    send: impl FnOnce(&mut ChildStdin) -> Result<()>,
) -> Result<u8> {
    let mut child = OwnedChild(
        Command::new("qrexec-client-vm")
            .args([target, service])
            .stdin(Stdio::piped())
            .spawn()?,
    );
    let sent = send(&mut child.0.stdin.take().expect("piped stdin"));
    let status = child.0.wait()?;
    if status.success() {
        sent?;
    }
    Ok(status.code().unwrap_or(1) as u8)
}
