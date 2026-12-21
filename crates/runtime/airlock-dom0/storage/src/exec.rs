//! Storage helper boundary. Embedded Qubes callbacks own only the direct child.
//! Keep the command, its deadline and its input channel together here.
use airlock_nix_core::runtime::process;
use anyhow::{Context, Result, ensure};
use std::{path::PathBuf, process::Command, time::Duration};

mod device;

pub(super) mod host;

pub(super) mod image;

pub(super) use device::{attach_loop, create_map, inventory, map_nodes, remove_map};

const BULK: Duration = Duration::from_secs(3600);
const DEVICE: Duration = Duration::from_secs(60);

/// Keep image progress and bounded failure diagnostics consistent across storage tools.
fn timed_command(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<String> {
    super::progress::command(program, || {
        let output = process::run(
            helper(program).args(args),
            input.map(Vec::from),
            Some(timeout),
        )
        .with_context(|| format!("run {program}"))?;
        Ok(String::from_utf8(output.checked(program)?)?)
    })
}

fn tool(name: &str, override_name: &str) -> String {
    std::env::var(override_name).unwrap_or_else(|_| name.to_owned())
}

/// Storage subprocesses never receive a setup selection from ambient state.
fn helper(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command
        .env_remove("AIRLOCK_STAGED_GENERATIONS")
        .env_remove("AIRLOCK_SETUP_RUN_ID");
    command
}

pub(super) fn qubes_objects(
    request: &crate::domain::WorkerRequest<&crate::domain::snapshot::Snapshot>,
) -> Result<Vec<u8>> {
    let program = std::env::var_os("AIRLOCK_QUBES_OBJECTS_BIN")
        .map(PathBuf::from)
        .map(Ok)
        .unwrap_or_else(std::env::current_exe)?;
    let output = process::run(
        helper(&program).args(["storage", "qubes-objects"]),
        Some(serde_json::to_vec(request)?),
        Some(Duration::from_secs(120)),
    )?
    .checked(&program.to_string_lossy())?;
    Ok(output)
}

pub(super) fn qubesd_state() -> Result<String> {
    timed_command(
        "systemctl",
        &[
            "show",
            "--property=ActiveState",
            "--value",
            "qubesd.service",
        ],
        None,
        DEVICE,
    )
}

/// Only standalone CLI operations can inherit streams and own an entire helper group.
/// Volume callbacks in Python must never adopt or reap the daemon's other children.
fn standalone(command: Command, label: &str) -> Result<()> {
    let status =
        airlock_dom0_process::stream(command, BULK).with_context(|| format!("run {label}"))?;
    ensure!(status.success(), "{label} failed: {status}");
    Ok(())
}

pub(super) fn menu(menu: crate::host_cli::BootMenu) -> Result<()> {
    standalone(helper(menu.path()), "boot menu publication")
}

pub(super) fn build(request: &crate::progress::Request) -> Result<()> {
    let (program, args) = request.tool()?;
    let mut command = helper(program);
    command.args(args);
    standalone(command, "image assembly tool")
}

impl crate::VerifiedImageSeed {
    /// Recheck the complete image binding and retain it until the upstream builder exits.
    pub fn assemble(
        self,
        program: &std::ffi::OsStr,
        arguments: &[std::ffi::OsString],
    ) -> Result<crate::VerifiedImageReport> {
        self.ensure_current()?;
        let report = self.report();
        let mut command = helper(program);
        command
            .args(arguments)
            .env("AIRLOCK_VERIFIED_IMAGE_SEED", &report.seed)
            .env("AIRLOCK_VERIFIED_IMAGE_HOST", &report.host)
            .env("AIRLOCK_VERIFIED_IMAGE_TOPOLOGY", &report.topology)
            .env("AIRLOCK_VERIFIED_IMAGE_PROFILE", report.profile);
        standalone(command, "upstream image assembly")?;
        Ok(report)
    }
}

#[cfg(test)]
use crate::fs::PoolLock;
#[cfg(test)]
use std::fs::File;

/// A stalled helper cannot keep a completed callback's pool lock or report success.
#[test]
fn stalled_helper_releases_admission_lock() -> Result<()> {
    let root = tempfile::tempdir()?;
    let lock = root.path().join("admission.lock");
    let run = || -> Result<String> {
        let _guard = PoolLock::acquire(&lock)?;
        timed_command(
            std::env::current_exe()?
                .to_str()
                .context("test binary path")?,
            &["--exact", "--ignored", "exec::stalled_device"],
            Some(b"mapper table"),
            Duration::from_millis(100),
        )
    };
    let error = run().unwrap_err();
    assert!(format!("{error:#}").contains("timed out"), "{error:#}");
    let file = File::open(lock)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(())
}

/// Simulate a mapper that accepts input but never acknowledges it within the deadline.
#[test]
#[ignore = "subprocess fixture for stalled_helper_releases_admission_lock"]
fn stalled_device() {
    std::thread::sleep(Duration::from_secs(3));
}
