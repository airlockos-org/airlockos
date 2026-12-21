//! Reuse applied Qubes configuration without treating a cache receipt as authority.
//! Boot still checks saved storage identities and each started guest's readiness.

use super::*;
use airlock_deployment_core::boot::{DomainState, Handoff, Reuse};
use airlock_machine_core::boot::{BootInputs, startup::ParallelStart};

use crate::{setup_config::report::ExpectedSetup, state::public_save};
use airlock_nix_core::identity::LockHash;
use phase::ReadyPhase;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

mod background;
mod cache;
mod foreground;
mod phase;
mod selection;
mod setup;
#[cfg(test)]
mod tests;

pub(crate) use background::ReadyBatch;
use selection::{Operation, Session};
pub(crate) use setup::SetupLaunch;

struct BootSelection {
    // Setup program from the selected release or current image.
    setup: StoreFile,
    // Complete checked declaration, preserving omitted and explicitly reset settings.
    inputs: BootInputs,
    // Exact staged selections checked against committed generations; not deployment approval.
    handoff: Option<Handoff>,
    // Cache identity for this complete boot selection.
    identity: LockHash,
}

fn configured_path(key: &str, default: &str) -> Result<PathBuf> {
    let value = std::env::var(key).unwrap_or_else(|_| default.into());
    Ok(absolute(&value)?.to_owned())
}

fn runtime() -> Result<PathBuf> {
    configured_path("AIRLOCK_STARTUP_STATE_DIR", "/run/airlock/startup")
}

fn system() -> Result<PathBuf> {
    configured_path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system")
}

/// Boot setup responses retain the original shape for each execution path.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum BootSetupReply {
    /// Explicit partial helper or prediction, without finalized setup evidence.
    Helper(Box<serde_json::value::RawValue>),
    /// Complete unscoped setup result verified against the invocation.
    Complete(Box<crate::setup_config::report::SetupReport>),
    /// Scoped boot configuration report.
    Scoped(crate::setup_config::report::BootConfiguration),
}

/// Foreground guests started under the checked boot scope.
#[derive(serde::Serialize)]
pub(crate) struct ForegroundBoot {
    // Foreground result wire version.
    schema: &'static str,
    // Successful completion of the startup checks.
    status: CheckStatus,
    // Guests in the completed startup phase.
    started: Vec<GuestName>,
}

/// Verified result of starting declared autostart guests.
#[derive(serde::Serialize)]
pub(crate) struct BootStart {
    // Declared autostart guests and required providers.
    autostart: Vec<GuestName>,
    // Guests started during this invocation.
    started: Vec<GuestName>,
    // Checked running generation for each required guest.
    observed: BTreeMap<GuestName, Observation>,
    // Active retirement records retained for diagnostics.
    trash_active: Vec<String>,
}

impl Coordinator {
    /// Configure the selected boot generation under one machine lock, optionally in GUI/background scopes.
    pub(crate) fn boot_setup(
        &self,
        setup: StoreFile,
        args: Vec<OsString>,
        gui: bool,
        background: bool,
    ) -> Result<BootSetupReply> {
        let request = setup::Request::parse(args, gui, background)?;
        Session::open(self, Operation::Setup(setup))?.configure(request)
    }

    /// Start GUI-dependent foreground guests only after the selected configuration and GUI are ready.
    pub(crate) fn boot_foreground(&self, topology: &Path) -> Result<ForegroundBoot> {
        Session::open(self, Operation::Foreground(topology))?.foreground()
    }

    /// Observe the original selected boot inputs and keep machine mutation excluded until publication.
    /// The callback consumes opaque evidence while both machine and supervisor locks are held.
    pub(crate) fn accept_boot<T>(
        &self,
        boot: &str,
        scope: airlock_deployment_core::boot::acceptance::Scope,
        policy: &crate::boot::acceptance::Policy,
        publish: impl FnOnce(airlock_deployment_core::boot::acceptance::AcceptedBoot) -> Result<T>,
    ) -> Result<T> {
        let session = Session::open(self, Operation::Acceptance)?;
        let accepted = crate::boot::acceptance::observe(
            session.selected.inputs.topology(),
            policy,
            boot,
            scope,
        )?;
        publish(accepted)
    }

    /// Start only declared autostart guests and dependencies, then verify their running generations.
    pub(crate) fn boot_start(&self, topology: &Path, required: &[GuestName]) -> Result<BootStart> {
        Session::open(self, Operation::Autostart(topology))?.autostart(required)
    }
}
