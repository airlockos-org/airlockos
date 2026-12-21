//! Device-mapper and loop operations run under pool exclusion. A timeout leaves
//! the effect uncertain until the next complete kernel observation.
use super::{DEVICE, helper, process, timed_command, tool};
use crate::runtime::mapper_name;
use airlock_deployment_core::retention::mapping::{Device, FileId, Loop, Target};
use anyhow::{Context, Result, ensure};
use std::time::Duration;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
};

fn report(program: &str, args: &[&str], timeout: Duration) -> Result<Vec<u8>> {
    let output = process::run(
        helper(program).args(args).env("LC_ALL", "C"),
        None,
        Some(timeout),
    )?;
    ensure!(output.status.success(), "{program} query failed");
    ensure!(
        output.stderr.is_empty(),
        "{program} query contains diagnostics"
    );
    ensure!(
        output.stdout.is_empty() || output.stdout.ends_with(b"\n"),
        "incomplete {program} report"
    );
    Ok(output.stdout)
}

fn info(selection: &[&str]) -> Result<Vec<u8>> {
    let mut args = vec![
        "info",
        "--columns",
        "--noheadings",
        "--unquoted",
        "--manglename",
        "hex",
        "--separator",
        "|",
        "--options",
    ];
    args.extend_from_slice(selection);
    report(
        &tool("dmsetup", "AIRLOCK_DMSETUP"),
        &args,
        Duration::from_secs(10),
    )
}

pub(crate) fn inventory() -> Result<Vec<u8>> {
    info(&["name,major,minor"])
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

fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    ensure!(
        !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()),
        "invalid device field"
    );
    value.parse().ok().context("device field out of range")
}

fn address(value: &str) -> Result<Device> {
    let (major, minor) = value.split_once(':').context("missing device number")?;
    Ok(Device {
        major: number(major)?,
        minor: number(minor)?,
    })
}

fn single(report: &str) -> Result<&str> {
    let mut lines = report.lines();
    let line = lines.next().context("missing device status")?;
    ensure!(lines.next().is_none(), "ambiguous device status");
    Ok(line)
}

fn loop_status(report: &str) -> Result<(String, Loop)> {
    let mut fields = single(report)?.split_ascii_whitespace();
    let mut next = || fields.next().context("incomplete loop status");
    let name = loop_device(next()?)?;
    let device = address(next()?)?;
    let read_only = next()? == "1";
    let offset = number(next()?)?;
    let limit = number(next()?)?;
    let fs = address(next()?)?;
    let file = FileId {
        device: rustix::fs::makedev(fs.major, fs.minor),
        inode: number(next()?)?,
    };
    ensure!(fields.next().is_none(), "unexpected loop status fields");
    Ok((
        name.to_owned(),
        Loop {
            device,
            file,
            read_only,
            offset,
            limit,
        },
    ))
}

/// Reuse only a single exact association. An existing mapper cannot need a new loop.
pub(crate) fn attach_loop(path: &str, file: FileId, create: bool) -> Result<(String, Loop)> {
    let program = tool("losetup", "AIRLOCK_LOSETUP");
    let status = |selection: &[&str]| -> Result<String> {
        let mut args = vec![
            "--list",
            "--raw",
            "--noheadings",
            "--output",
            "NAME,MAJ:MIN,RO,OFFSET,SIZELIMIT,BACK-MAJ:MIN,BACK-INO",
        ];
        args.extend_from_slice(selection);
        Ok(String::from_utf8(report(&program, &args, DEVICE)?)?)
    };
    let existing = status(&["--associated", path])?;
    if existing.is_empty() {
        ensure!(create, "existing mapper has no backing loop");
        let created = String::from_utf8(report(
            &program,
            &["--find", "--show", "--read-only", path],
            DEVICE,
        )?)?;
        let device = loop_device(single(&created)?)?;
        let (name, observed) = loop_status(&status(&[device])?)?;
        ensure!(device == name, "created loop identity mismatch");
        return Ok((name, observed));
    }
    let (name, observed) = loop_status(&existing)?;
    if create {
        // A shared segment may have grown since the previous view was attached.
        ensure!(observed.usable(file), "refusing to refresh unrelated loop");
        timed_command(&program, &["-c", &name], None, DEVICE)?;
    }
    Ok((name, observed))
}

fn table(bytes: &[u8]) -> Result<Vec<Target>> {
    std::str::from_utf8(bytes)?
        .lines()
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let mut next = || fields.next().context("incomplete mapper target");
            let start = number(next()?)?;
            let length = number(next()?)?;
            ensure!(next()? == "linear", "unsupported mapper target");
            let device = address(next()?)?;
            let offset = number(next()?)?;
            ensure!(fields.next().is_none(), "unexpected mapper target fields");
            Ok(Target {
                start,
                length,
                device,
                offset,
            })
        })
        .collect()
}

fn mapper_status(bytes: &[u8]) -> Result<(&str, Device, bool)> {
    let mut fields = single(std::str::from_utf8(bytes)?)?
        .split('|')
        .map(str::trim);
    let name = mapper_name(fields.next().context("missing mapper identity")?)?;
    let major = number(fields.next().context("missing mapper major")?)?;
    let minor = number(fields.next().context("missing mapper minor")?)?;
    // Live, no inactive table, not suspended, read-only.
    let live_read_only = fields.next() == Some("L--r");
    ensure!(fields.next().is_none(), "unexpected mapper status fields");
    Ok((name, Device { major, minor }, live_read_only))
}

/// Observations decoded independently of the intended table.
pub(crate) struct Live {
    /// Name from the device report.
    pub name: String,
    /// Active table, no pending replacement, not suspended and read-only.
    pub live_read_only: bool,
    /// Ordered kernel targets.
    pub targets: Vec<Target>,
}

/// Read the live kernel table and match its reported address to the actual mount source.
pub(crate) fn live_table(name: &str, node: &str) -> Result<Live> {
    let name = mapper_name(name)?;
    let status = info(&["name,major,minor,attr", name])?;
    let (reported, device, live_read_only) = mapper_status(&status)?;
    let actual = table(&report(
        &tool("dmsetup", "AIRLOCK_DMSETUP"),
        &["table", name],
        DEVICE,
    )?)?;
    map_nodes(name)?;
    let metadata = fs::metadata(node)?;
    ensure!(
        metadata.file_type().is_block_device()
            && metadata.rdev() == rustix::fs::makedev(device.major, device.minor),
        "mapper node does not match live device"
    );
    Ok(Live {
        name: reported.to_owned(),
        live_read_only,
        targets: actual,
    })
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

#[test]
fn loop_reports_must_bind_one_untranslated_read_only_file() -> Result<()> {
    let valid = "/dev/loop2 7:2 1 0 0 8:1 1478\n";
    let file = FileId {
        device: rustix::fs::makedev(8, 1),
        inode: 1478,
    };
    let (name, status) = loop_status(valid)?;
    assert_eq!(name, "/dev/loop2");
    assert_eq!(status.device, Device { major: 7, minor: 2 });
    assert!(status.usable(file));
    for wrong in [
        "7:2 0 0 0 8:1 1478",
        "7:2 1 0 0 8:1 1479",
        "7:2 1 0 0 8:2 1478",
        "7:2 1 0 512 8:1 1478",
        "7:2 1 512 0 8:1 1478",
    ] {
        assert!(
            !loop_status(&format!("/dev/loop2 {wrong}\n"))?
                .1
                .usable(file)
        );
    }
    assert!(loop_status(&valid.repeat(2)).is_err());
    assert!(loop_status("/dev/loop2 7:2 1 0 0 8:1\n").is_err());
    Ok(())
}

#[test]
fn kernel_evidence_requires_a_live_read_only_table_of_exact_linear_rows() -> Result<()> {
    let (name, device, active) = mapper_status(b"airlock-view| 253| 12|L--r\n")?;
    assert!(active);
    assert_eq!(name, "airlock-view");
    assert_eq!(
        device,
        Device {
            major: 253,
            minor: 12
        }
    );
    for attr in ["L--w", "LI-r", "L-sr", "---r", "L--rD"] {
        assert!(!mapper_status(format!("airlock-view|253|12|{attr}\n").as_bytes())?.2);
    }
    assert!(mapper_status(b"airlock-view|253|12|L--r\nother|253|4|L--r\n").is_err());
    let targets = table(b"0 16 linear 7:42 128\n16 2 linear 7:1 0\n")?;
    assert_eq!(targets.len(), 2);
    assert_eq!(
        targets[0],
        Target {
            start: 0,
            length: 16,
            device: Device {
                major: 7,
                minor: 42
            },
            offset: 128
        }
    );
    assert_eq!(targets[1].start, 16);
    for wrong in [
        "0 16 error 7:1 0",
        "0 16 linear 7:1",
        "0 16 linear /dev/loop0 1",
        "0 16 linear 7:1 2 extra",
        "0 16 linear 7:1 -1",
        "0 16 linear 7:1 18446744073709551616",
        "0 16 linear 7:1 0\n\n",
    ] {
        assert!(table(wrong.as_bytes()).is_err(), "{wrong}");
    }
    Ok(())
}
