//! Sys-ctrl owns source review, detached builds and deployment handoff.
//! Dom0 remains the authority for protected approval and activation.

#![forbid(unsafe_code)]

mod build;

mod controller;

mod deployment;

#[cfg(test)]
mod fixtures;

mod process;

mod protected;

mod records;

mod recovery;

mod review;

mod upload;

mod worker;

use airlock_nix_core::runtime::{
    Error, Result, decode, emit, home, now, protocol, report, require,
};

const REPO: &str = "/home/user/dev/airlockos-machine";

fn repo() -> std::path::PathBuf {
    std::path::PathBuf::from(REPO)
}

fn main() -> std::process::ExitCode {
    controller::main()
}
