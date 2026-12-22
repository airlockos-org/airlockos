//! Expand only the seed image's known GPT layout, preserving partition identities.

use super::{MARKER, device};
use crate::support::{atomic, atomic_json, output, reported, root_only, run};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
mod layout;

pub(crate) use layout::{Table, checked_layout, checked_result, fills_disk};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) fn check_ext4(partition: &Path) -> Result<()> {
    reported(
        Command::new("e2fsck").args(["-f", "-p"]).arg(partition),
        None,
        &[0, 1],
    )
    .context("Filesystem check failed; stopping.")
}

pub(crate) fn kernel_size(partition: &Path, expected: u64) -> Result<()> {
    run(Command::new("udevadm").arg("settle"))?;
    let bytes: u64 = output(Command::new("blockdev").arg("--getsize64").arg(partition))?.parse()?;
    ensure!(
        bytes == expected,
        "Kernel partition size is stale. Unplug/replug this USB, then rerun make usb-install with the same USB_SERIAL; no filesystem resize was attempted."
    );
    Ok(())
}

/// Own only the mount point itself. A failed mount or unmount can leave
/// a live filesystem here, so cleanup must never recurse into the directory.
pub(super) struct Mounted {
    // Private mountpoint, removed with rmdir only.
    root: PathBuf,
    // Never retry an uncertain unmount from Drop.
    active: bool,
}

impl Mounted {
    pub(super) fn new(partition: &Path, options: &str) -> Result<Self> {
        let root = tempfile::Builder::new()
            .prefix("airlock-usb-")
            .tempdir_in("/run")?
            .keep();
        if let Err(error) = run(Command::new("mount")
            .arg("-o")
            .arg(options)
            .arg(partition)
            .arg(&root))
        {
            if let Err(cleanup) = fs::remove_dir(&root) {
                return Err(error.context(format!(
                    "check mount at {path} after failed mount, cleanup failed: {cleanup}",
                    path = root.display()
                )));
            }
            return Err(error);
        }
        Ok(Self { root, active: true })
    }

    pub(super) fn path(&self) -> &Path {
        &self.root
    }

    fn close(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        let root = &self.root;
        run(Command::new("umount").arg(root)).with_context(|| {
            format!(
                "check USB mount at {path} before retrying",
                path = root.display()
            )
        })?;
        fs::remove_dir(root)?;
        Ok(())
    }

    pub(super) fn unmount(mut self) -> Result<()> {
        self.close()
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            eprintln!("USB mount cleanup failed: {error:#}");
        }
    }
}

fn table(target: &Path) -> Result<Table> {
    #[derive(serde::Deserialize)]
    struct Report {
        // Geometry reported for the selected disk.
        partitiontable: Table,
    }

    let report: Report =
        serde_json::from_str(&output(Command::new("sfdisk").arg("--json").arg(target))?)?;
    Ok(report.partitiontable)
}

fn blkid(partition: &Path, field: &str) -> Result<String> {
    output(
        Command::new("blkid")
            .args(["-p", "-s", field, "-o", "value"])
            .arg(partition),
    )
}

/// Wait for partition-change events before verifying the disk and its recreated device links.
pub(crate) fn change_table(
    command: &mut Command,
    input: Option<Vec<u8>>,
    recheck: impl FnOnce() -> Result<()>,
) -> Result<()> {
    reported(command, input, &[0])?;
    run(Command::new("udevadm").arg("settle")).context("wait for USB partition-table events")?;

    recheck().context("verify USB identity after partition-table change")
}

pub(crate) fn backup_location(backup_base: &Path, info: &device::Disk) -> Result<()> {
    let mut existing = backup_base.to_owned();
    while !existing.try_exists()? {
        existing = existing
            .parent()
            .context("backup path has no existing ancestor")?
            .to_owned();
    }
    let backup_device = fs::metadata(existing)?.dev();
    for child in info.flatten() {
        ensure!(
            fs::metadata(&child.name)?.rdev() != backup_device,
            "Save expansion backups off the target USB."
        );
    }

    fs::create_dir_all(backup_base)?;
    let probe = tempfile::NamedTempFile::new_in(backup_base)?;
    probe.as_file().sync_all()?;
    Ok(())
}

/// Evidence published after the checked root expansion completes.
#[derive(Serialize)]
struct ExpansionReceipt<'a> {
    /// Version of the root expansion report.
    schema: &'static str,
    /// Hardware serial confirmed by the operator.
    serial: &'a str,
    /// Kernel disk path inspected during expansion.
    device: &'a Path,
    /// Filesystem UUID verified before and after resizing.
    filesystem_uuid: String,
    /// Original root partition capacity in bytes.
    root_bytes_before: u64,
    /// Expanded root partition capacity in bytes.
    root_bytes_after: u64,
    /// Final sfdisk table, retaining all upstream observations.
    partition_table: Table,
    /// Completion of the expansion and filesystem check.
    status: &'static str,
}

fn backup_table(backup_base: &Path, info: &device::Disk, before: &Table) -> Result<PathBuf> {
    let target = &info.name;
    backup_location(backup_base, info)?;
    let backup = tempfile::Builder::new()
        .prefix("grow-")
        .tempdir_in(backup_base)?
        .keep();
    atomic_json(&backup.join("before.json"), before)?;
    atomic(
        &backup.join("partition-table.sfdisk"),
        format!(
            "{dump}\n",
            dump = output(Command::new("sfdisk").arg("--dump").arg(target))?
        )
        .as_bytes(),
    )?;
    reported(
        Command::new("sfdisk")
            .arg("--backup-file")
            .arg(backup.join("partition-table"))
            .arg("--backup-pt-sectors")
            .arg(target),
        None,
        &[0],
    )?;
    run(Command::new("sync").arg("-f").arg(&backup))?;
    println!("Root expansion recovery metadata: {}", backup.display());

    Ok(backup)
}

/// Every destructive step is for the original device, partition and filesystem.
struct Expansion<'a> {
    // Stable selector used for fresh kernel observations.
    by_id: &'a Path,
    // Original confirmed physical disk.
    selected: &'a device::Disk,
    // Validated second partition of this exact disk.
    partition: PathBuf,
    // Filesystem selected before any repair or partition changes.
    uuid: String,
}

impl Expansion<'_> {
    fn recheck(&self) -> Result<()> {
        let disk = device::checked(self.by_id)?;
        self.selected.same_disk(&disk)?;
        ensure!(
            disk.partition(self.by_id)? == self.partition,
            "USB root partition changed during expansion"
        );
        ensure!(
            blkid(&self.partition, "UUID")? == self.uuid,
            "Filesystem UUID changed."
        );
        Ok(())
    }

    fn grow_partition(&self, before: &Table) -> Result<Table> {
        let info = self.selected;
        let target = &info.name;
        self.recheck()?;
        check_ext4(&self.partition)?;
        self.recheck()?;
        if !fills_disk(before, info.size) {
            change_table(
                Command::new("sfdisk")
                    .args(["--lock=yes", "--relocate", "gpt-bak-std"])
                    .arg(target),
                None,
                || self.recheck(),
            )?;
            change_table(
                Command::new("sfdisk")
                    .args([
                        "--lock=yes",
                        "--wipe=never",
                        "--wipe-partitions=never",
                        "-N",
                        "2",
                    ])
                    .arg(target),
                Some(b", +\n".to_vec()),
                || self.recheck(),
            )?;
        }

        let after = table(target)?;
        checked_layout(&after, target, &self.partition, info.size)?;
        checked_result(before, &after, info.size)?;
        Ok(after)
    }

    fn grow_filesystem(&self, bytes: u64) -> Result<()> {
        kernel_size(&self.partition, bytes)?;
        self.recheck()?;
        reported(Command::new("resize2fs").arg(&self.partition), None, &[0])?;
        self.recheck()?;
        check_ext4(&self.partition)?;
        run(&mut Command::new("sync"))?;
        self.recheck()
    }
}

pub(crate) fn expand(device: &Path, selected: &device::Disk, backup_base: &Path) -> Result<()> {
    root_only()?;
    let info = device::checked(device)?;
    selected.same_disk(&info)?;
    let serial = info.serial.as_deref().context("USB serial missing")?;
    let target = &info.name;
    let partition = info.partition(device)?;
    let before = table(target)?;
    checked_layout(&before, target, &partition, info.size)?;
    ensure!(blkid(&partition, "TYPE")? == "ext4", "Expected ext4 root.");
    ensure!(
        blkid(&partition, "LABEL")? == "airlock-usb",
        "Expected airlock-usb root label."
    );
    let filesystem_uuid = blkid(&partition, "UUID")?;
    ensure!(!filesystem_uuid.is_empty(), "Missing filesystem UUID.");
    let mount = Mounted::new(&partition, "ro,noload,nosuid,nodev,noexec")?;
    ensure!(
        fs::read_to_string(mount.path().join("airlock-usb-image"))? == MARKER,
        "Missing Airlock image marker."
    );
    mount.unmount()?;

    let expansion = Expansion {
        by_id: device,
        selected,
        partition,
        uuid: filesystem_uuid,
    };
    let backup = backup_table(backup_base, &info, &before)?;
    let after = expansion.grow_partition(&before)?;
    let bytes = after.partitions[1]
        .size
        .checked_mul(512)
        .context("root byte size overflow")?;

    expansion.grow_filesystem(bytes)?;
    atomic_json(
        &backup.join("result.json"),
        &ExpansionReceipt {
            schema: "airlock.usb-root-expansion.v1",
            serial,
            device: target,
            filesystem_uuid: expansion.uuid,
            root_bytes_before: before.partitions[1].size * 512,
            root_bytes_after: bytes,
            partition_table: after,
            status: "complete",
        },
    )?;
    run(Command::new("sync").arg("-f").arg(&backup))?;
    println!(
        "USB root expanded to {:.1} GiB; filesystem checked.",
        bytes as f64 / 1024f64.powi(3)
    );
    Ok(())
}
