//! Exclusive destination lifetime, from the unused-disk check through partition rescan.
use super::*;
use std::{
    fs::{File, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
};

/// Inspect the opened destination's inode and query its pinned device node for incarnation and capacity.
/// `blockdev` reopens the proc link for read-only ioctls; this is not an atomic kernel snapshot.
pub(crate) fn opened(file: &File) -> Result<verified::OpenedDisk> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.file_type().is_block_device(),
        "opened USB destination is not a block device"
    );
    let path = format!(
        "/proc/{process}/fd/{descriptor}",
        process = std::process::id(),
        descriptor = file.as_raw_fd()
    );
    let sequence = probe(Command::new("blockdev").arg("--getdiskseq").arg(&path))?.parse()?;
    let bytes = probe(Command::new("blockdev").arg("--getsize64").arg(&path))?.parse()?;
    Ok(verified::OpenedDisk {
        number: metadata.rdev(),
        sequence,
        bytes,
    })
}

/// Open only a freshly checked unused incarnation, without following a device symlink.
pub(crate) fn writer(by_id: &Path, info: &Disk) -> Result<File> {
    let again = checked(by_id)?;
    info.same_disk(&again)?;
    let before = fs::metadata(&info.name)?;
    ensure!(
        before.file_type().is_block_device(),
        "USB disappeared before opening"
    );
    let destination = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags((rustix::fs::OFlags::EXCL | rustix::fs::OFlags::NOFOLLOW).bits() as i32)
        .open(&info.name)?;
    ensure!(
        destination.metadata()?.file_type().is_block_device()
            && destination.metadata()?.rdev() == before.rdev(),
        "USB device changed while opening."
    );

    Ok(destination)
}

/// Keep the written device pinned without retaining the writer's exclusive block-device claim.
pub(crate) fn release_writer(destination: File) -> Result<File> {
    let descriptor = destination.as_raw_fd();
    let pinned = rustix::fs::open(
        format!("/proc/self/fd/{descriptor}"),
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;

    // Opening this proc link with O_PATH pins the same inode without opening the
    // block device. blockdev reopens it normally and must be able to acquire its
    // own partition-scan claim, which the original O_EXCL writer would prevent.
    drop(destination);
    Ok(File::from(pinned))
}
