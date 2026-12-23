//! Parse the worker role and paths for a builder-store lifecycle request.

use airlock_builder_store::{Operation, Role, Store};
use clap::{Parser, Subcommand, ValueEnum};
use std::{ffi::OsString, path::PathBuf, process::ExitCode};

#[derive(Clone, Copy, ValueEnum)]
enum Domain {
    UsrAssistant,
    SysCtrl,
}

#[derive(Subcommand)]
enum Action {
    /// Mount the authenticated base and persistent private upper layer.
    Start,
    /// Unmount this builder while preserving its base identity and build outputs.
    Stop,
}

#[derive(Parser)]
struct Request {
    // Lifecycle action; no builds are performed by this command.
    #[command(subcommand)]
    operation: Action,
    // Root-owned persistent parent retaining both identity and writable output.
    #[arg(long, global = true, default_value = "/rw/airlock-builder")]
    state: PathBuf,
    // Root-owned volatile parent containing mounts and readiness records.
    #[arg(long, global = true, default_value = "/run/airlock-builder")]
    runtime: PathBuf,
    // Unprivileged account which owns private Nix state and build outputs.
    #[arg(long, global = true, default_value = "user")]
    user: String,
    // Builder role authenticated by the immutable metadata identity.
    #[arg(long, global = true, value_enum, default_value = "usr-assistant")]
    domain: Domain,
    // Immutable metadata frontend installed by dom0.
    #[arg(long, global = true, default_value = "/dev/xvdg")]
    store_device: String,
    // Filtered external-data frontend installed by dom0.
    #[arg(long, global = true, default_value = "/dev/xvdh")]
    blob_device: String,
    // Nix database loader; it imports metadata without evaluating or building.
    #[arg(long, global = true, default_value = "nix-store")]
    nix_store: String,
}

pub(crate) fn main_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    let request = match Request::try_parse_from(args) {
        Ok(request) => request,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return ExitCode::from(code as u8);
        }
    };
    let store = Store {
        state: &request.state,
        runtime: &request.runtime,
        role: match request.domain {
            Domain::UsrAssistant => Role::UsrAssistant,
            Domain::SysCtrl => Role::SysCtrl,
        },
    };
    let operation = match request.operation {
        Action::Start => Operation::Start {
            user: &request.user,
            store_device: &request.store_device,
            blob_device: &request.blob_device,
            nix_store: &request.nix_store,
        },
        Action::Stop => Operation::Stop,
    };
    match store.execute(operation) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("airlock builder-store: {error:#}");
            ExitCode::FAILURE
        }
    }
}
