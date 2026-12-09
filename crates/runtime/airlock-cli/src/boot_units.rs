//! Build-time entry point for checking an installed machine's boot units offline.

use airlock_machine_core::boot::units::Policy;
use anyhow::Result;
use clap::Parser;
use std::{ffi::OsString, fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
pub(super) struct Request {
    /// Installed systemd-analyze from the target machine's package set.
    analyzer: PathBuf,
    /// Final NixOS systemd unit tree, including overrides and activation links.
    units: PathBuf,
    /// Required boot capabilities selected by the machine configuration.
    policy: PathBuf,
    /// Installed guest profile containing commands dom0 executes during readiness checks.
    #[arg(long)]
    guest_bin: Option<PathBuf>,
}

pub(super) fn main_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = Request::parse_from(args);
    let validate = || -> Result<()> {
        let policy: Policy = serde_json::from_slice(&fs::read(request.policy)?)?;
        if let Some(bin) = &request.guest_bin {
            airlock_machine_core::boot::units::check_probe_programs(&policy, bin)?;
        }
        airlock_machine_core::boot::units::check(&policy, &request.analyzer, &request.units)
    };
    match validate() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("boot unit check failed: {error:#}");
            ExitCode::FAILURE
        }
    }
}
