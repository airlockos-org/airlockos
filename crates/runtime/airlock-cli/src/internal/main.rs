//! Tools for system builds, worker services and local record inspection.

mod artifact;

mod builder_store;

mod checks;

mod inspect;

use clap::Parser;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "airlock-internal", version, propagate_version = true, about)]
enum Command {
    /// Validate installed machine configuration offline.
    #[command(subcommand)]
    Check(checks::Check),
    /// Compile installed configuration from frozen declarations.
    #[command(subcommand)]
    Render(checks::Render),
    /// Mount or stop the guest builder store.
    BuilderStore(builder_store::Request),
    /// Transfer a frozen Nix configuration through dom0 admission.
    #[command(subcommand)]
    Artifact(artifact::Operation),
    /// Inspect saved records and locks locally without granting approval.
    #[command(subcommand)]
    Inspect(inspect::Command),
}

fn main() -> ExitCode {
    match Command::parse() {
        Command::Check(check) => check.run(),
        Command::Render(render) => render.run(),
        Command::BuilderStore(request) => builder_store::run(request),
        Command::Artifact(operation) => artifact::run(operation),
        Command::Inspect(command) => inspect::run(command),
    }
}
