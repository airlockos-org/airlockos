//! Translate offline check arguments to installed machine checks.

use airlock_machine_core::installed::{self, network, qrexec};
use airlock_nix_core::{identity::GuestName, store_path::StorePath};
use anyhow::Result;
use clap::Subcommand;
use std::{path::PathBuf, process::ExitCode};

fn report(operation: &str, result: Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{operation}: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Check {
    /// Validate an installed systemd startup transaction.
    BootUnits {
        /// Installed systemd-analyze from the target machine's package set.
        analyzer: PathBuf,
        /// Final NixOS systemd unit tree, including overrides and activation links.
        units: PathBuf,
        /// Required boot capabilities selected by the machine configuration.
        policy: PathBuf,
        /// Installed guest profile containing commands dom0 executes during readiness checks.
        #[arg(long)]
        guest_bin: Option<PathBuf>,
    },
    /// Validate installed NetVM paths and provider systems.
    NetworkRoutes {
        /// The topology installed for dom0's setup service.
        topology: PathBuf,
        /// Authored routes and the provider systems retained by the machine build.
        contract: PathBuf,
    },
    /// Validate the services required by a Linux guest network role.
    NetworkServices {
        /// Final guest /etc tree, after all guest modules have been merged.
        etc: PathBuf,
        /// Network role and upstream selected by the machine author.
        contract: PathBuf,
    },
    /// Validate the physical input handlers in a guest /etc tree.
    InputRoutes {
        /// Final /etc directory of the guest receiving dom0's physical input.
        etc: PathBuf,
    },
    /// Validate required inter-VM calls against installed handlers and policy.
    QrexecRoutes {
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
    },
}

impl Check {
    pub(super) fn run(self) -> ExitCode {
        match self {
            Self::BootUnits {
                analyzer,
                units,
                policy,
                guest_bin,
            } => report(
                "boot unit check failed",
                installed::boot_units(&analyzer, &units, &policy, guest_bin.as_deref()),
            ),
            Self::NetworkRoutes { topology, contract } => report(
                "network route check failed",
                network::routes(&topology, &contract),
            ),
            Self::NetworkServices { etc, contract } => report(
                "guest network service check failed",
                network::services(&etc, &contract),
            ),
            Self::InputRoutes { etc } => {
                report("guest input route check failed", qrexec::input(&etc))
            }
            Self::QrexecRoutes {
                etc,
                python,
                deployment,
                input_target,
                input_system,
            } => {
                let routes = qrexec::Routes {
                    etc,
                    python,
                    deployment,
                    input: input_target.zip(input_system),
                };
                report("qrexec route check failed", qrexec::check(&routes))
            }
        }
    }
}

#[derive(Subcommand)]
pub(super) enum Render {
    /// Compile the selected machine's settings read permissions.
    SettingsPolicy {
        /// Frozen machine settings declarations selected by dom0.
        contract: PathBuf,
    },
}

impl Render {
    pub(super) fn run(self) -> ExitCode {
        match self {
            Self::SettingsPolicy { contract } => report(
                "invalid machine settings policy",
                qrexec::render_settings(&contract).map(|text| print!("{text}")),
            ),
        }
    }
}
