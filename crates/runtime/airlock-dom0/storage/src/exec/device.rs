//! Device-mapper and loop operations run under pool exclusion. A timeout leaves
//! the effect uncertain until the next complete kernel observation.
use super::{DEVICE, helper, process, timed_command, tool};
use crate::runtime::mapper_name;
use anyhow::{Result, ensure};
use std::time::Duration;

pub(crate) fn inventory() -> Result<Vec<u8>> {
    let output = process::run(
        helper(tool("dmsetup", "AIRLOCK_DMSETUP"))
            .args([
                "info",
                "--columns",
                "--noheadings",
                "--unquoted",
                "--manglename",
                "hex",
                "--separator",
                "|",
                "--options",
                "name,major,minor",
            ])
            .env("LC_ALL", "C"),
        None,
        Some(Duration::from_secs(10)),
    )?;
    ensure!(output.status.success(), "mapper inventory query failed");
    ensure!(
        output.stderr.is_empty(),
        "mapper inventory contains diagnostics"
    );
    Ok(output.stdout)
}

fn mapper(args: &[&str], table: Option<&[u8]>) -> Result<()> {
    timed_command(&tool("dmsetup", "AIRLOCK_DMSETUP"), args, table, DEVICE)?;
    Ok(())
}

pub(crate) fn create_map(name: &str, table: &str) -> Result<()> {
    mapper(
        &["-r", "create", mapper_name(name)?],
        Some(table.as_bytes()),
    )
}

pub(crate) fn map_nodes(name: &str) -> Result<()> {
    mapper(&["mknodes", mapper_name(name)?], None)
}

pub(crate) fn remove_map(name: &str, deferred: bool) -> Result<()> {
    let name = mapper_name(name)?;
    if deferred {
        mapper(&["remove", "--deferred", name], None)
    } else {
        mapper(&["remove", name], None)
    }
}

/// Validate before refresh and before interpolation into a mapper table.
fn loop_device(device: &str) -> Result<&str> {
    ensure!(
        device
            .strip_prefix("/dev/loop")
            .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit())),
        "invalid loop device"
    );
    Ok(device)
}

/// Reuse and refresh the first attached loop, or request a new read-only one.
pub(crate) fn attach_loop(path: &str) -> Result<String> {
    let program = tool("losetup", "AIRLOCK_LOSETUP");
    let run = |args: &[&str]| timed_command(&program, args, None, DEVICE);
    let existing = run(&["-j", path, "--output", "NAME", "--noheadings"])?;
    if let Some(device) = existing
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
    {
        let device = loop_device(device)?;
        run(&["-c", device])?;
        return Ok(device.into());
    }
    let device = run(&["--find", "--show", "--read-only", path])?;
    Ok(loop_device(device.trim())?.into())
}

#[test]
fn loop_names_are_single_numeric_device_nodes() {
    assert!(loop_device("/dev/loop17").is_ok());
    for bad in [
        "--detach-all",
        "/dev/loop",
        "/dev/loop0 1",
        "/dev/loop1\n/dev/loop2",
        "/dev/loop/../sda",
    ] {
        assert!(loop_device(bad).is_err());
    }
}
