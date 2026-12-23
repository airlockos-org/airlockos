//! Shared native test prerequisites and bounded process execution; execution never provisions or builds them.

use airlock_nix_core::runtime::process::ProcessGroup;
use airlock_vm_service::support::{self, Input, Output};
use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

/// Quote one literal argument for an explicitly selected fixture shell.
pub fn quote(value: &str) -> String {
    format!("'{value}'", value = value.replace('\'', "'\"'\"'"))
}

/// Resolve an explicitly selected executable or a sibling of the current Cargo test profile.
pub fn binary(variable: &str, name: &str) -> PathBuf {
    let path = std::env::var_os(variable)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let executable = std::env::current_exe().expect("current test executable");
            let directory = executable.parent().unwrap();
            let profile = if directory.file_name().is_some_and(|name| name == "deps") {
                directory.parent().unwrap()
            } else {
                directory
            };
            profile.join(name)
        });
    assert!(
        path.is_file(),
        "explicitly prepare {name} or set {variable}: {path:?}"
    );
    fs::canonicalize(path).unwrap()
}

/// Keep an executable at a stable path when its digest is part of a multi-step test receipt.
/// Cargo replaces build products by name. Hold the original inode in a private temporary
/// directory, copying the file when the test directory is on another filesystem.
pub fn snapshot(source: &Path, destination: PathBuf) -> Result<PathBuf> {
    let source = fs::canonicalize(source)?;
    if let Err(error) = fs::hard_link(&source, &destination) {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
        let mut input = fs::File::open(&source)?;
        let mut output = fs::File::create_new(&destination)?;
        std::io::copy(&mut input, &mut output)?;
        output.set_permissions(input.metadata()?.permissions())?;
    }
    Ok(destination)
}

/// Give an explicitly prepared inert peer the command name expected by the implementation under test.
pub fn peer_link(directory: &Path, name: &str) -> Result<PathBuf> {
    let path = directory.join(name);
    std::os::unix::fs::symlink(binary("AIRLOCK_TEST_PEER_BIN", "airlock-test-peer"), &path)?;
    Ok(path)
}

/// Run a child with bounded pipes, process-group cleanup and a finite deadline.
pub fn run(command: &mut Command, input: Option<Vec<u8>>) -> Result<Output> {
    support::run(command, input.map(Input::bytes), Duration::from_secs(30))
}

/// Decode a successful process reply, retaining its diagnostics if it fails.
pub fn json(command: &mut Command, input: Option<Vec<u8>>) -> Result<serde_json::Value> {
    let program = command.get_program().to_owned();
    let reply = run(command, input)?
        .checked()
        .with_context(|| format!("native command {program:?} failed"))?;
    serde_json::from_slice(&reply).with_context(|| {
        format!(
            "decode JSON from {program:?} ({length} bytes)",
            length = reply.len()
        )
    })
}

/// Wait for observed fixture state. Probe errors are final and a timeout identifies the missing evidence.
pub fn wait_for(
    timeout: Duration,
    evidence: &str,
    mut ready: impl FnMut() -> Result<bool>,
) -> Result<()> {
    let started = Instant::now();
    while !ready().with_context(|| format!("checking {evidence}"))? {
        let left = timeout.saturating_sub(started.elapsed());
        anyhow::ensure!(
            !left.is_zero(),
            "timed out after {timeout:?} waiting for {evidence}"
        );
        std::thread::sleep(left.min(Duration::from_millis(10)));
    }
    Ok(())
}

/// Reap an observed leader and cancel remaining descendants on every return path.
pub(crate) fn finish(group: ProcessGroup, timeout: Duration) -> Result<ExitStatus> {
    wait_for(timeout, "fixture process exit", || Ok(group.exited()?))?;
    Ok(group.finish()?)
}

#[test]
fn executable_snapshot_survives_replacement_without_overwriting_a_prior_capture() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let build = directory.path().join("tool");
    let next = directory.path().join("next");
    fs::write(&build, "first")?;
    let saved = snapshot(&build, directory.path().join("saved"))?;
    fs::write(&next, "second")?;
    fs::rename(next, &build)?;
    assert!(snapshot(&build, saved.clone()).is_err());
    assert_eq!(fs::read_to_string(saved)?, "first");
    Ok(())
}
