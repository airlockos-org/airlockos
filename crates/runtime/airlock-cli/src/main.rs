//! Thin command entry point. Backend authority stays behind existing qrexec policy.
mod artifact;

mod builder_store;

mod checks;

mod client;

mod inspect;

mod machine;

use std::{env, ffi::OsString, process::ExitCode};

/// Each parser receives its own command name for contextual help and diagnostics.
type Handler = fn(Vec<OsString>) -> ExitCode;

/// Keep the public spelling, help text and handler together.
const COMMANDS: &[(&str, &str, Handler)] = &[
    (
        "render-settings-policy",
        "Compile the selected machine’s settings read permissions",
        checks::render_settings,
    ),
    (
        "check-boot-units",
        "Validate an installed systemd startup transaction offline",
        checks::boot_units,
    ),
    (
        "check-network-routes",
        "Validate installed NetVM paths and provider systems",
        checks::network_routes,
    ),
    (
        "check-network-services",
        "Validate the services required by a Linux guest’s network role",
        checks::network_services,
    ),
    (
        "check-input-routes",
        "Validate the physical input handlers in a guest /etc tree",
        checks::input_routes,
    ),
    (
        "check-qrexec-routes",
        "Validate required inter-VM calls against installed handlers and policy",
        checks::qrexec_routes,
    ),
    (
        "builder-store",
        "Mount or stop the guest builder store",
        builder_store::main_from,
    ),
    (
        "artifact",
        "Transfer a frozen Nix configuration through dom0 admission",
        artifact::main_from,
    ),
    (
        "inspect",
        "Read-only local record and lock inspection (see inspect --help)",
        inspect::main_from,
    ),
    (
        "machine",
        "Configuration, deployment and maintenance (see machine --help)",
        machine::main_from,
    ),
    (
        "diagnostics",
        "Discover and request scoped read-only VM evidence",
        airlock_diagnostics::cli::main_from,
    ),
];

fn main() -> ExitCode {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let Some(command) = args.first_mut() else {
        return help();
    };
    if command == "--version" || command == "-V" {
        println!("airlock {version}", version = env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if command == "--help" || command == "-h" {
        return help();
    }
    let Some(&(name, _, run)) = COMMANDS.iter().find(|(name, ..)| command == *name) else {
        eprintln!("airlock: unknown command {command:?}; use --help");
        return ExitCode::from(2);
    };
    *command = format!("airlock {name}").into();
    run(args)
}

fn help() -> ExitCode {
    let description = env!("CARGO_PKG_DESCRIPTION");
    println!("{description}\n\nUsage: airlock <COMMAND>\n\nCommands:");
    for (name, about, _) in COMMANDS {
        println!("  {name:<13} {about}");
    }
    println!("\nOptions:\n  -h, --help     Show help\n  -V, --version  Show version");
    ExitCode::SUCCESS
}
