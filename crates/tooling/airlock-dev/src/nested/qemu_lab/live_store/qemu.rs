//! Stage read-only drives before boot but connect the increment only after both
//! guests have launched their boot applications without the new package.

use super::super::qmp::Monitor;
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{fd::OwnedFd, unix::net::UnixStream},
    process::{Child, Stdio},
    time::{Duration, Instant},
};

/// Private QEMU lifetime, including error and timeout paths.
pub(super) struct Guest {
    // Foreground process owned solely by this lab.
    child: Child,
    // Each instance has a private, bidirectional serial console.
    console: BufReader<UnixStream>,
    // Private disk and socket directory.
    root: PathBuf,
    // Fixed guest label, also selects the private boot image.
    name: &'static str,
    // Desktop launches require more time than the command-line probe.
    timeout: Duration,
    // Only this guest's preconfigured disks can be connected.
    drives: Vec<String>,
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Guest {
    /// No host devices, network cards or writable drives are passed through.
    pub(super) fn boot(
        root: &Path,
        name: &'static str,
        extra: bool,
        desktop: bool,
    ) -> Result<Self> {
        let (host, guest) = UnixStream::pair()?;
        let timeout = Duration::from_secs(if desktop { 110 } else { 35 });
        host.set_read_timeout(Some(timeout))?;
        host.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut cmd = Command::new("qemu-system-x86_64");
        cmd.stdin(Stdio::from(OwnedFd::from(guest.try_clone()?)))
            .stdout(Stdio::from(OwnedFd::from(guest)));
        cmd.current_dir(root).args([
            "-name",
            name,
            "-machine",
            "pc,accel=kvm:tcg",
            "-nodefaults",
            "-no-reboot",
            "-display",
            "none",
            "-nic",
            "none",
            "-m",
            if desktop { "3072" } else { "1024" },
            "-kernel",
            "/run/booted-system/kernel",
            "-append",
            "console=ttyS0 panic=1 quiet",
            "-initrd",
            &format!("{name}.cpio"),
            "-serial",
            "stdio",
            "-qmp",
            &format!("unix:{name}.sock,server=on,wait=off"),
        ]);
        let mut drives = Vec::new();
        let mut images = vec![("base", name), ("delta", "delta")];
        if desktop {
            images.push(("previous", "previous"));
        }
        if extra {
            images.push(("extra", "extra"));
        }
        for (label, file) in images {
            for (part, extension) in [("index", "erofs"), ("data", "tar")] {
                let id = format!("{label}-{part}");
                if label == "previous" {
                    // Keep an explicit read-only block node across unplug and
                    // reattach so rollback does not rebuild the image.
                    cmd.arg("-blockdev").arg(format!(
                        "driver=raw,node-name={id},file.driver=file,file.filename={file}.{extension},read-only=on"
                    )).arg("-device").arg(format!("virtio-blk-pci,id={id},drive={id},serial={id}"));
                    continue;
                }
                cmd.arg("-drive").arg(format!(
                    "if=none,id={id},file={file}.{extension},format=raw,readonly=on"
                ));
                if label == "base" {
                    cmd.arg("-device")
                        .arg(format!("virtio-blk-pci,drive={id},serial={id}"));
                } else {
                    drives.push(id);
                }
            }
        }
        Ok(Self {
            timeout,
            drives,
            console: BufReader::new(host),
            child: cmd.spawn()?,
            root: root.to_owned(),
            name,
        })
    }

    /// Consume each marker exactly once. Keep both time and console output bounded.
    pub(super) fn wait_for(&mut self, marker: &str) -> Result<()> {
        let name = self.name;
        let start = Instant::now();
        let mut log = String::new();
        while log.len() < 65536 && start.elapsed() < self.timeout {
            let offset = log.len();
            let remaining = (65536 - offset) as u64;
            let count = self
                .console
                .by_ref()
                .take(remaining)
                .read_line(&mut log)
                .with_context(|| format!("{name} waiting for {marker}: {log}"))?;
            let line = log[offset..].trim_end();
            if count == 0 || line.contains("AIRLOCK_LIVE_ERROR") || line.contains("panicked at") {
                break;
            }
            if line.starts_with("AIRLOCK_LIVE_") {
                println!("{name}: {line}");
            }
            if line == marker {
                return Ok(());
            }
        }
        anyhow::bail!("{name} did not reach {marker}: {log}")
    }

    /// Work closed the old browser. Home continues using the same backing images.
    pub(super) fn cycle_previous(&mut self) -> Result<()> {
        if self.name != "work" {
            return Ok(());
        }
        let mut qmp = self.monitor()?;
        for id in ["previous-index", "previous-data"] {
            qmp.detach_drive(id)?;
        }
        self.wait_for("AIRLOCK_LIVE_PREVIOUS_GONE")?;
        for id in ["previous-index", "previous-data"] {
            qmp.attach_drive(id)?;
        }
        Ok(())
    }

    /// Only release the rollback barrier after both guests have executed their packages.
    pub(super) fn rollback(&mut self) -> Result<()> {
        self.console.get_mut().write_all(b"rollback\n")?;
        Ok(())
    }

    fn monitor(&self) -> Result<Monitor> {
        let name = self.name;
        Monitor::connect(&self.root.join(format!("{name}.sock")), name)?
            .context("QEMU monitor missing")
    }

    pub(super) fn attach(&self) -> Result<()> {
        let mut qmp = self.monitor()?;
        for id in &self.drives {
            qmp.attach_drive(id)?;
        }
        Ok(())
    }

    pub(super) fn detach(&self) -> Result<()> {
        let mut qmp = self.monitor()?;
        for id in &self.drives {
            qmp.detach_drive(id)?;
        }
        Ok(())
    }
}
