//! User commands use the existing Qubes services. Only observations go directly to dom0.

mod client;

mod deploy;

mod diagnostics;

mod release;

use airlock_nix_core::runtime::{protocol::control::MachineControlAction, report};
use clap::{CommandFactory, Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "airlock", version, about)]
enum Command {
    /// Build, prepare and apply committed changes or follow a request.
    #[command(subcommand)]
    Deploy(deploy::Command),
    /// Inspect the installed machine.
    #[command(subcommand)]
    Machine(Machine),
    /// Inspect recorded releases and retention.
    #[command(subcommand)]
    Release(release::Command),
    /// Inspect recoverable VM data.
    #[command(subcommand)]
    Trash(Trash),
    /// Request scoped read-only VM evidence. Output may contain sensitive data.
    Diagnostics(diagnostics::Arguments),
}

#[derive(Subcommand)]
enum Machine {
    /// Show deployed source, the current transaction and pending reboot state.
    Status,
}

#[derive(Subcommand)]
enum Trash {
    /// List retired VM data that remains recoverable.
    List,
}

fn main() -> ExitCode {
    if std::env::args_os().len() == 1 {
        return match Command::command().print_help() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    let observation = match Command::parse() {
        Command::Deploy(command) => return report(command.run()),
        Command::Diagnostics(arguments) => return diagnostics::run(arguments),
        Command::Machine(Machine::Status) => MachineControlAction::Status {},
        Command::Release(command) => command.observation(),
        Command::Trash(Trash::List) => MachineControlAction::TrashList {},
    };

    report(client::observe(observation))
}
