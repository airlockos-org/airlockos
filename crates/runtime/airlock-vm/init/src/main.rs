//! Mount the VM's admitted read-only store, activate NixOS and replace PID 1 with its init.
//! The boot image carries this static executable and BusyBox independently of that store.

#![forbid(unsafe_code)]

mod config;

mod handoff;

mod mounts;

use config::BootConfig;
use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::{DirBuilderExt, symlink},
    path::Path,
    process::ExitCode,
};

/// Report early-boot diagnostics on the inherited kernel console.
fn log(message: impl std::fmt::Display) {
    eprintln!("airlock-early-init: {message}");
}

/// Create missing parent directories with the same permissions as the final directory.
fn mkdir(path: &str, mode: u32) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(mode).create(path)
}

/// Check execute permission before accepting a candidate system or invoking the boot image's modprobe.
fn executable(path: &Path) -> bool {
    rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
}

/// Prepare the boot environment and hand off without creating a second init process.
fn boot() -> io::Result<()> {
    mounts::basic();

    for directory in [
        "/etc",
        "/nix/var/nix/profiles",
        "/run/qubes",
        "/var/log/qubes",
        "/rw",
        "/home",
        "/usr/local",
    ] {
        if let Err(error) = mkdir(directory, 0o755) {
            log(format_args!("cannot create {directory}: {error}"));
        }
    }
    if let Err(error) = symlink("/run", "/var/run")
        && error.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(io::Error::new(
            error.kind(),
            format!("cannot initialize /var/run: {error}"),
        ));
    }

    let config =
        BootConfig::parse(&fs::read_to_string("/proc/cmdline")?).map_err(io::Error::other)?;
    handoff::run(mounts::store(&config)?)
}

/// Exit only on a failed boot; successful startup replaces this executable with NixOS init.
fn main() -> ExitCode {
    match boot() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log(error);
            ExitCode::FAILURE
        }
    }
}
