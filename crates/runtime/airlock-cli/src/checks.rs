//! Translate offline check arguments to installed machine checks.

use airlock_machine_core::installed::{self, network, qrexec};
use airlock_nix_core::{identity::GuestName, store_path::StorePath};
use anyhow::Result;
use clap::Parser;
use std::{ffi::OsString, path::PathBuf, process::ExitCode};

fn report(operation: &str, result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{operation}: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Parser)]
struct BootUnits {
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

pub(super) fn boot_units(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = BootUnits::parse_from(args);
    report(
        "boot unit check failed",
        installed::boot_units(
            &request.analyzer,
            &request.units,
            &request.policy,
            request.guest_bin.as_deref(),
        ),
    )
}

#[derive(Parser)]
struct NetworkRoutes {
    /// The topology installed for dom0's setup service.
    topology: PathBuf,
    /// Authored routes and the provider systems retained by the machine build.
    contract: PathBuf,
}

#[derive(Parser)]
struct NetworkServices {
    /// Final guest /etc tree, after all guest modules have been merged.
    etc: PathBuf,
    /// Network role and upstream selected by the machine author.
    contract: PathBuf,
}

pub(super) fn network_routes(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = NetworkRoutes::parse_from(args);
    report(
        "network route check failed",
        network::routes(&request.topology, &request.contract),
    )
}

pub(super) fn network_services(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = NetworkServices::parse_from(args);
    report(
        "guest network service check failed",
        network::services(&request.etc, &request.contract),
    )
}

#[derive(Parser)]
struct QrexecRoutes {
    /// Final dom0 /etc tree, including policy, handlers and installed topology.
    etc: PathBuf,
    /// Interpreter containing the same Qubes policy parser as the policy daemon.
    python: PathBuf,
    /// Enforce deployment-only administration for every declared guest.
    #[arg(long)]
    deployment: bool,
    /// Guest selected by an enabled physical input sender.
    #[arg(long, requires = "input_system")]
    input_target: Option<GuestName>,
    /// Guest system retained by the machine build even when topology paths are detached.
    #[arg(long, requires = "input_target")]
    input_system: Option<StorePath>,
}

#[derive(Parser)]
struct Render {
    /// Frozen machine settings declarations selected by dom0.
    contract: PathBuf,
}

#[derive(Parser)]
struct InputRoutes {
    /// Final /etc directory of the guest receiving dom0's physical input.
    etc: PathBuf,
}

pub(super) fn qrexec_routes(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = QrexecRoutes::parse_from(args);
    let routes = qrexec::Routes {
        etc: request.etc,
        python: request.python,
        deployment: request.deployment,
        input: request.input_target.zip(request.input_system),
    };
    report("qrexec route check failed", qrexec::check(&routes))
}

pub(super) fn input_routes(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = InputRoutes::parse_from(args);
    report(
        "guest input route check failed",
        qrexec::input(&request.etc),
    )
}

pub(super) fn render_settings(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = Render::parse_from(args);
    report(
        "invalid machine settings policy",
        qrexec::render_settings(&request.contract).map(|text| print!("{text}")),
    )
}
