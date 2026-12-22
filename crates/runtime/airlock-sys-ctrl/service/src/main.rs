//! Sys-ctrl owns source review, detached builds and deployment handoff.
//! Dom0 remains the authority for protected approval and activation.

#![forbid(unsafe_code)]

mod build;

mod controller;

mod deployment;

mod process;

mod protected;

mod records;

mod recovery;

mod review;

mod upload;

use airlock_nix_core::runtime::{
    Error, Result, decode, emit, home, now, protocol, report, require,
};

fn repo() -> std::path::PathBuf {
    std::path::PathBuf::from("/home/user/dev/airlockos-machine")
}

fn main() -> std::process::ExitCode {
    controller::main()
}
