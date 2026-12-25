//! Run inside an isolated qemu-lab dom0 with a stripped airlock-vm-service
//! (built without desktop preferences) and an Airlock source bundle. This is
//! a build experiment only. Results are observations, never admission receipts.
//! Keep sys-ctrl running and idle while the lab operator drives qrexec. Discard
//! the lab overlay on interruption because this prototype has no crash recovery.

#![forbid(unsafe_code)]

#[path = "disposable_worker/build.rs"]
mod build;
#[path = "disposable_worker/qubes.rs"]
mod qubes;
#[path = "../src/process/applications/xml.rs"]
mod xml;

use airlock_nix_core::runtime::process;
use anyhow::{Result, ensure};
use clap::Parser;
use std::{fs, path::Path, process::Command, time::Duration};

/// Run a bounded local helper. Escape failure text and keep ordinary progress on stderr.
fn run(program: &str, args: &[&str], input: Option<Vec<u8>>, seconds: u64) -> Result<Vec<u8>> {
    let output = process::run(
        Command::new(program).args(args),
        input,
        Some(Duration::from_secs(seconds)),
    )?;
    ensure!(
        output.status.success(),
        "{program} failed ({status}): {error:?}",
        status = output.status,
        error = String::from_utf8_lossy(&output.stderr[output.stderr.len().saturating_sub(2048)..])
    );
    Ok(output.stdout)
}

/// Decode command replies without modifying binary transports.
fn text(bytes: Vec<u8>) -> Result<String> {
    Ok(String::from_utf8(bytes)?.trim_end_matches('\n').to_owned())
}

/// Run a short Qubes management operation with no caller-controlled stdin.
fn tool(program: &str, args: &[&str]) -> Result<String> {
    text(run(program, args, None, 90)?)
}

/// Serialize trials and keep the test completely out of physical profiles.
fn main() -> Result<()> {
    let job = build::Job::parse();
    ensure!(
        rustix::process::geteuid().is_root()
            && Path::new("/etc/airlock/dev-mode").is_file()
            && fs::read_to_string("/etc/airlock/machine-profile")?.trim() == "qemu-lab"
            && fs::read_to_string("/sys/class/dmi/id/sys_vendor")?.trim() == "QEMU",
        "only available in disposable QEMU lab dom0"
    );
    let lock = fs::File::create("/run/airlock-worker-trial.lock")?;
    lock.try_lock()?;
    let results = qubes::BUILD.trial(|profile| {
        let first = profile.execute(|vm| job.build(vm))?;
        let second = profile.execute(|vm| job.build(vm))?;
        ensure!(
            first.uuid != second.uuid && first.result.boot != second.result.boot,
            "worker was reused"
        );
        ensure!(
            first.result.applications == second.result.applications
                && first.result.nar_sha256 == second.result.nar_sha256,
            "different candidate profiles"
        );
        Ok([first, second])
    })?;
    println!("{}", serde_json::to_string_pretty(&results)?);
    Ok(())
}
