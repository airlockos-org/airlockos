//! Locate the admitted EROFS store without depending on programs inside it.

use crate::{
    config::{BootConfig, devices},
    executable, log, mkdir,
};
use airlock_boot_core::store::{AcceptedStore, MountFacts, MountIo};
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};
use rustix::{
    fs::{CWD, StatVfsMountFlags, statvfs},
    mount::{
        FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create_exclusive,
        fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen, move_mount,
    },
};
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Command,
    time::Duration,
};

const STORE: &str = "/nix/store";

/// Create an early mountpoint and tolerate filesystems already mounted by the kernel or initrd.
fn basic_mount(
    source: &str,
    target: &str,
    filesystem: &str,
    flags: MountFlags,
    data: Option<&std::ffi::CStr>,
) {
    if let Err(error) = mkdir(target, 0o755) {
        log(format_args!("cannot create {target}: {error}"));
        return;
    }

    if let Err(error) = mount(source, target, filesystem, flags, data)
        && error != rustix::io::Errno::BUSY
    {
        log(format_args!(
            "cannot mount {filesystem} on {target}: {error}"
        ));
    }
}

/// Make kernel metadata, devices and runtime scratch space available before reading boot options.
pub(super) fn basic() {
    let restricted = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    basic_mount("proc", "/proc", "proc", restricted, None);
    basic_mount("sysfs", "/sys", "sysfs", restricted, None);
    basic_mount(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        MountFlags::NOSUID,
        Some(c"mode=0755"),
    );
    basic_mount(
        "tmpfs",
        "/run",
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(c"mode=0755"),
    );
}

/// Compare the mountpoint field, rather than matching unrelated devices or mount options.
fn has_mount(contents: &str, target: &str) -> bool {
    contents
        .lines()
        .any(|line| line.split_ascii_whitespace().nth(4) == Some(target))
}

/// Observe the current process's mount namespace, retaining the original best-effort error handling.
fn mounted(target: &str) -> bool {
    match fs::read_to_string("/proc/self/mountinfo") {
        Ok(contents) => has_mount(&contents, target),
        Err(error) => {
            log(format_args!("cannot read /proc/self/mountinfo: {error}"));
            false
        }
    }
}

/// Mount Qubes' separate kernel-module disk if the initrd has not already supplied it.
fn kernel_modules() {
    if mounted("/lib/modules") {
        return;
    }
    if let Err(error) = mkdir("/lib/modules", 0o755) {
        log(format_args!("cannot create /lib/modules: {error}"));
        return;
    }

    for device in ["/dev/xvdd", "/dev/vdd", "/dev/sdd"] {
        if rustix::fs::access(device, rustix::fs::Access::READ_OK).is_err() {
            continue;
        }
        for filesystem in ["ext4", "ext3"] {
            if mount(
                device,
                "/lib/modules",
                filesystem,
                MountFlags::RDONLY | MountFlags::NODEV,
                Some(c"ro"),
            )
            .is_ok()
            {
                log(format_args!("mounted Qubes kernel modules from {device}"));
                return;
            }
        }
    }
}

/// Ask the boot image's static BusyBox to load EROFS; a built-in driver needs no successful modprobe.
fn erofs_module() {
    if executable(Path::new("/sbin/modprobe"))
        && Command::new("/sbin/modprobe")
            .arg("erofs")
            .status()
            .is_ok_and(|status| status.success())
    {
        log("loaded kernel module erofs");
    }
}

/// Only this module can supply evidence to the guest's activation and PID 1 handoff.
pub(super) struct VerifiedBootStore<'a> {
    // Checked selection from the production Linux mount adapter.
    accepted: AcceptedStore<'a>,
}

impl VerifiedBootStore<'_> {
    /// Both startup executables are relative to this single verified system.
    pub(super) fn system(&self) -> &Path {
        Path::new(self.accepted.system())
    }
}

/// Ensure EROFS cannot interpret a regular file as one of the selected block devices.
fn block_device(path: &str) -> io::Result<u64> {
    let path = fs::canonicalize(path)?;
    let device = fs::metadata(&path)?;
    if !path.starts_with("/dev") || !device.file_type().is_block_device() {
        return Err(io::Error::other(format!(
            "expected a block device under /dev: {path:?}"
        )));
    }
    Ok(device.rdev())
}

/// Follow Nix store symlinks, including links into other packages on the same store.
fn executable_device(system: &str, program: &str) -> io::Result<u64> {
    let path = fs::canonicalize(Path::new(system).join(program))?;
    let file = fs::metadata(&path)?;
    if !path.starts_with(STORE) || !file.is_file() || !executable(&path) {
        return Err(io::Error::other(format!(
            "expected executable in the boot store: {path:?}"
        )));
    }
    Ok(file.dev())
}

/// Mount namespace and device paths belong to early PID 1 until trusted activation runs.
/// Kernel success from exclusive creation binds the single EROFS device option to this
/// new superblock. Ordinary mount can reuse an existing instance with different options.
#[derive(Default)]
struct LinuxMount {
    // Set after publication so a rejected discovery attempt can be unmounted before retry.
    attached: bool,
}

impl MountIo for LinuxMount {
    type Error = io::Error;

    fn mount(&mut self, metadata: &str, data: &str, system: &str) -> io::Result<MountFacts> {
        let source = block_device(metadata)?;
        let blob = block_device(data)?;
        if source == blob {
            return Err(io::Error::other(
                "store metadata and data resolve to the same device",
            ));
        }

        let context = fsopen("erofs", FsOpenFlags::FSOPEN_CLOEXEC)?;
        fsconfig_set_string(&context, "source", metadata)?;
        fsconfig_set_string(&context, "device", data)?;
        fsconfig_set_flag(&context, "ro")?;
        fsconfig_create_exclusive(&context)?;
        let tree = fsmount(
            &context,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_RDONLY | MountAttrFlags::MOUNT_ATTR_NODEV,
        )?;
        move_mount(
            &tree,
            "",
            CWD,
            STORE,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )?;
        self.attached = true;

        Ok(MountFacts {
            metadata: source,
            data: blob,
            mounted: fs::metadata(STORE)?.dev(),
            activate: executable_device(system, "activate")?,
            init: executable_device(system, "init")?,
            read_only: statvfs(STORE)?.f_flag.contains(StatVfsMountFlags::RDONLY),
        })
    }
}

/// An inherited mount cannot identify its EROFS data device via mountinfo. Release it
/// normally so exclusive creation can establish both devices, or stop if it is busy.
pub(super) fn store(config: &BootConfig) -> io::Result<VerifiedBootStore<'_>> {
    if config.format != "erofs" || config.blob_device.is_empty() {
        return Err(io::Error::other(
            "Linux boot requires EROFS and a data device",
        ));
    }
    let system = Path::new(&config.system);
    if system.parent() != Some(Path::new(STORE))
        || system
            .file_name()
            .is_none_or(|name| Path::new(STORE).join(name).as_os_str() != system.as_os_str())
    {
        return Err(io::Error::other(
            "expected a system directory directly under /nix/store",
        ));
    }
    mkdir(STORE, 0o555)?;
    if fs::canonicalize(STORE)? != Path::new(STORE) {
        return Err(io::Error::other("store mountpoint is a symlink"));
    }
    if has_mount(&fs::read_to_string("/proc/self/mountinfo")?, STORE) {
        unmount(STORE, UnmountFlags::empty())?;
        if has_mount(&fs::read_to_string("/proc/self/mountinfo")?, STORE) {
            return Err(io::Error::other("stacked pre-existing store mounts"));
        }
    }

    kernel_modules();
    erofs_module();
    let mut last = io::Error::other("no suitable store device");
    for round in 0..30 {
        for device in devices(config) {
            let mut linux = LinuxMount::default();
            match config.mount_store(device, &mut linux) {
                Ok(Some(accepted)) => {
                    log(format_args!("mounted read-only Nix store from {device}"));
                    return Ok(VerifiedBootStore { accepted });
                }
                Ok(None) => last = io::Error::other("store did not match the selected boot system"),
                Err(error) => last = error,
            }
            if linux.attached {
                unmount(STORE, UnmountFlags::empty())?;
            }
        }
        if round < 29 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    Err(io::Error::other(format!(
        "could not mount selected store for {system:?}: {last}"
    )))
}

#[cfg(test)]
mod tests {
    use super::has_mount;

    /// A device or nested directory mentioning the target is not itself that mountpoint.
    #[test]
    fn mountinfo_matches_the_exact_mountpoint() {
        let contents = r#"
            1 0 0:1 / /nix/store rw - erofs /dev/vde ro
            2 0 0:2 / /lib/modules rw - ext4 /dev/vdd ro
        "#;
        assert!(has_mount(contents, "/nix/store"));
        assert!(has_mount(contents, "/lib/modules"));
        assert!(!has_mount(contents, "/nix/store/system"));
        assert!(!has_mount(contents, "/dev/vde"));
    }
}
