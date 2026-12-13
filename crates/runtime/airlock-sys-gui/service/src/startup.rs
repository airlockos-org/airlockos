//! Read dom0's existing boot-status RPC without starting guests or changing control policy.

use crate::menus::Publication;
use airlock_machine_core::boot::status::{BootStatus, DesktopStatus, GuestState};
use airlock_nix_core::identity::GuestName;
use airlock_vm_service::support;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{collections::BTreeSet, path::Path, process::Command, time::Duration};

/// Phase understood by the GNOME panel, including its local application-publication step.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum PanelPhase {
    /// The supervisor has yet to start the guest.
    Waiting,
    /// The guest or its services are starting.
    Starting,
    /// The guest is ready but its applications are still being published.
    Loading,
    /// Guest and local application evidence are ready.
    Ready,
    /// Startup or application publication requires attention.
    Failed,
}

impl From<GuestState> for PanelPhase {
    fn from(phase: GuestState) -> Self {
        match phase {
            GuestState::Waiting => Self::Waiting,
            GuestState::Starting => Self::Starting,
            GuestState::Ready => Self::Ready,
            GuestState::Failed => Self::Failed,
        }
    }
}

/// Readiness observation displayed for one guest.
#[derive(Serialize)]
struct PanelGuest {
    /// Guest identity from the supervisor.
    name: GuestName,
    /// Readiness including local application evidence.
    phase: PanelPhase,
    /// Bounded message shown below the guest name.
    detail: String,
}

/// Snapshot decoded by startup-progress-extension before updating the panel.
#[derive(Serialize)]
struct PanelSnapshot {
    /// Existing GNOME snapshot version.
    schema: &'static str,
    /// Host boot identity or the empty ID used by older supervisors.
    boot_id: String,
    /// Whether the supervisor and observed application publications are complete.
    complete: bool,
    /// Whether the panel must show a startup or application failure.
    attention: bool,
    /// Bounded summary shown on the panel.
    detail: String,
    /// Individual guests shown in the order supplied by the supervisor.
    guests: Vec<PanelGuest>,
}

/// Fit diagnostic text within the panel's UTF-16 string length limit.
fn panel_text(text: &str) -> String {
    let mut units = 0;
    text.chars()
        .filter(|c| !c.is_control())
        .take_while(|c| {
            units += c.len_utf16();
            units <= 512
        })
        .collect()
}

/// Combine host observations with successful local menu publication for the panel.
pub(crate) fn panel_status() -> Result<()> {
    let status = read(Duration::from_secs(10))?;
    ensure!(
        status.boot_id.encode_utf16().count() <= 255
            && !status.boot_id.chars().any(char::is_control),
        "invalid startup boot identity"
    );
    ensure!(
        status.guests.len() <= 128,
        "too many startup guests for the panel"
    );
    let mut names = BTreeSet::new();
    let mut guests = Vec::new();
    let mut available = true;
    let mut attention = matches!(
        status.status,
        BootStatus::Failed
            | BootStatus::Degraded
            | BootStatus::Interrupted
            | BootStatus::RecoveryRequired
    );
    for guest in status.guests {
        ensure!(
            names.insert(guest.name.clone()),
            "duplicate startup guest {}",
            guest.name
        );
        let mut phase = PanelPhase::from(guest.phase);
        let mut detail = match guest.phase {
            GuestState::Waiting => "Waiting to start",
            GuestState::Starting => "Starting services",
            GuestState::Ready => "Ready",
            GuestState::Failed => "Could not start",
        }
        .to_owned();
        if guest.applications && guest.phase == GuestState::Ready {
            match crate::menus::publication(&guest.name) {
                Publication::Available => (),
                Publication::Loading => {
                    phase = PanelPhase::Loading;
                    detail = "Loading applications".into();
                }
                Publication::Failed(error) => {
                    phase = PanelPhase::Failed;
                    detail = error;
                }
            }
        }
        available &= phase == PanelPhase::Ready;
        attention |= phase == PanelPhase::Failed;
        guests.push(PanelGuest {
            name: guest.name,
            phase,
            detail: panel_text(&detail),
        });
    }

    let complete = status.status == BootStatus::Complete && available;
    let detail = if complete {
        "Ready".to_owned()
    } else if attention {
        "Some applications or services need attention".to_owned()
    } else if status.status == BootStatus::Complete {
        "Loading applications".to_owned()
    } else if let Some(name) = status.stage.strip_prefix("qube:") {
        format!("Starting {name}")
    } else {
        "Preparing applications and services".to_owned()
    };
    let snapshot = PanelSnapshot {
        schema: "airlock.startup-panel.v1",
        boot_id: status.boot_id,
        complete,
        attention,
        detail: panel_text(&detail),
        guests,
    };
    println!("{snapshot}", snapshot = serde_json::to_string(&snapshot)?);
    Ok(())
}

/// Read a bounded status reply; a transport failure remains distinct from a boot outcome.
pub(crate) fn read(timeout: Duration) -> Result<DesktopStatus> {
    let bytes = support::run(
        Command::new(support::tool("AIRLOCK_QVM_RUN", "qvm-run")).args([
            "--pass-io",
            "--no-gui",
            "--service",
            "dom0",
            "airlock.BootStatus",
        ]),
        None,
        timeout,
    )?
    .checked()?;
    Ok(airlock_nix_core::state::parse_json(
        &bytes,
        Path::new("airlock.BootStatus"),
    )?)
}
