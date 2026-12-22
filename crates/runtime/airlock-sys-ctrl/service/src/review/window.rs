//! Present the pending request in the controller user's graphical session.
use crate::{
    Result, decode,
    process::{self, user_command},
    records, repo, require,
};
use airlock_nix_core::{
    review::{ReviewRequest, ReviewResponse},
    state::StateStore,
};
use std::time::Duration;

pub(super) fn prompt(store: &StateStore, request: &ReviewRequest) -> Result<ReviewResponse> {
    let name = format!("review-{}", request.request_id());
    records::save(store, &name, request)?;

    let app = std::env::var("AIRLOCK_CTRL_BIN")
        .unwrap_or_else(|_| "/run/current-system/sw/bin/airlock-sys-ctrl-gui".into());
    let mut command = user_command(&app);
    let exported = process::run(
        user_command("systemctl").args(["--user", "show-environment"]),
        None,
        Some(Duration::from_secs(5)),
    )?
    .checked("read graphical environment")?;
    let mut display = false;
    for line in String::from_utf8_lossy(&exported).lines() {
        if let Some((key, value)) = line.split_once('=')
            && [
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XAUTHORITY",
                "XCURSOR_SIZE",
                "GDK_SCALE",
                "GDK_DPI_SCALE",
            ]
            .contains(&key)
        {
            command.env(key, value);
            if ["DISPLAY", "WAYLAND_DISPLAY"].contains(&key) && !value.is_empty() {
                display = true;
            }
        }
    }
    require(
        display,
        "controller graphical session is unavailable; no build was started",
    )?;

    command
        .arg("--repo")
        .arg(repo())
        .args([
            "--base",
            request.baseline().as_str(),
            "--candidate",
            request.source().revision.as_str(),
            "--approval-request",
        ])
        .arg(records::record_path(&name)?);
    let reply: ReviewResponse =
        decode(&process::run(&mut command, None, None)?.checked("source review window")?)?;

    Ok(reply)
}
