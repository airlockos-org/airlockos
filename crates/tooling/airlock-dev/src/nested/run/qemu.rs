//! Translate explicit nested VM settings into QEMU options independently of disk creation.

use super::*;
use std::os::unix::fs::FileTypeExt;

pub(super) struct Hardware {
    // Guest interrupt remapping and split irqchip.
    iommu: bool,
    // Dedicated second NIC for sys-net.
    sysnet: bool,
    // Host port forwarded only from loopback.
    port: u16,
    // Display backend accepted by this launcher.
    display: &'static str,
    // Managed launches use a named QMP monitor and persist through reboots.
    management: Option<(PathBuf, String)>,
    // Absent for interactive serial over stdio.
    serial: Option<PathBuf>,
}

fn option_path(path: &Path) -> Result<()> {
    ensure!(
        path.to_str()
            .is_some_and(|s| !s.contains([',', '\n', '\r'])),
        "invalid QEMU option path: {}",
        path.display()
    );
    Ok(())
}

impl Hardware {
    pub(super) fn load(directory: &Path, logs: &Path) -> Result<Self> {
        option_path(directory)?;
        let display = match setting("AIRLOCK_VM_DISPLAY", "none").as_str() {
            "none" => "none",
            "gtk" => "gtk,gl=off",
            "sdl" => "sdl",
            other => anyhow::bail!("unsupported VM display: {other}"),
        };
        let port = setting("AIRLOCK_VM_SSH_PORT", "2222")
            .parse::<u16>()
            .context("invalid VM SSH port")?;
        ensure!(port != 0, "VM SSH port must be nonzero");
        let managed = toggle("AIRLOCK_VM_MANAGED", false)?;
        let management = managed.then(|| {
            (
                directory.join("qmp.sock"),
                setting("AIRLOCK_VM_NAME", "airlock-qemu-lab"),
            )
        });
        let serial = if managed {
            option_path(logs)?;
            Some(logs.join("serial.log"))
        } else {
            (display != "none").then(|| directory.join("serial.log"))
        };
        Ok(Self {
            display,
            port,
            management,
            serial,
            iommu: toggle("AIRLOCK_VM_IOMMU", true)?,
            sysnet: toggle("AIRLOCK_VM_SYSNET_NIC", true)?,
        })
    }

    /// Keep both managed monitor socket names within the lab's qmp.sock path budget.
    pub(super) fn monitor(&self, directory: &Path, attribute: &str) -> PathBuf {
        if self.management.is_some() {
            directory.join("hmp.sock")
        } else {
            directory.join(format!("{attribute}.monitor"))
        }
    }

    pub(super) fn check_sockets(&self, monitor: &Path) -> Result<()> {
        if let Some((path, _)) = &self.management {
            ensure!(
                path.symlink_metadata()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "managed QMP socket already exists or cannot be checked"
            );
        }
        match monitor.symlink_metadata() {
            Ok(meta) => {
                ensure!(
                    meta.file_type().is_socket(),
                    "refusing to replace non-socket VM monitor"
                );
                fs::remove_file(monitor)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(super) fn configure(
        &self,
        command: &mut Command,
        ovmf: &StorePath,
        variables: &Path,
        overlay: &Path,
        monitor: &Path,
    ) -> Result<()> {
        let machine = if self.iommu {
            "q35,accel=kvm,kernel-irqchip=split"
        } else {
            "q35,accel=kvm"
        };
        if let Some((qmp, name)) = &self.management {
            command.args([
                "-qmp",
                &format!("unix:{},server=on,wait=off", qmp.display()),
                "-name",
                name,
            ]);
        }
        command.args([
            "-machine",
            machine,
            "-cpu",
            "host,migratable=off",
            "-smp",
            &setting("AIRLOCK_VM_SMP", "4"),
            "-m",
            &setting("AIRLOCK_VM_MEMORY", "12288"),
            "-drive",
            &format!("if=pflash,format=raw,readonly=on,file={ovmf}/FV/OVMF_CODE.fd"),
            "-drive",
            &format!(
                "if=pflash,format=raw,file={path}",
                path = variables.display()
            ),
        ]);
        if self.iommu {
            command.args(["-device", "intel-iommu,intremap=on,caching-mode=on"]);
        }
        command.args([
            "-drive",
            &format!(
                "if=virtio,format=qcow2,file={path},discard=unmap",
                path = overlay.display()
            ),
            "-vga",
            &setting("AIRLOCK_VM_VGA", "std"),
            "-device",
            "virtio-net-pci,netdev=net0",
            "-netdev",
            &format!(
                "user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22",
                port = self.port
            ),
        ]);
        if self.sysnet {
            command.args([
                "-device",
                "virtio-net-pci,disable-legacy=on,iommu_platform=on,vectors=0,netdev=sysnet0",
                "-netdev",
                "user,id=sysnet0",
            ]);
        }
        if self.management.is_none() {
            command.arg("-no-reboot");
        }
        command.args([
            "-device",
            "virtio-rng-pci",
            "-monitor",
            &format!("unix:{path},server=on,wait=off", path = monitor.display()),
            "-display",
            self.display,
            "-serial",
        ]);
        if let Some(serial) = &self.serial {
            support::atomic(serial, b"")?;
            command.arg(format!("file:{}", serial.display()));
        } else {
            command.arg("mon:stdio");
        }
        Ok(())
    }
}

#[test]
fn guest_paths_cannot_append_device_options() {
    assert!(option_path(Path::new("/tmp/with spaces")).is_ok());
    assert!(option_path(Path::new("/tmp/a,file=other")).is_err());
}

#[test]
fn managed_monitors_fit_the_same_unix_socket_limit() {
    let directory = PathBuf::from("x".repeat(98));
    let qmp = directory.join("qmp.sock");
    let hardware = Hardware {
        iommu: true,
        sysnet: true,
        port: 2222,
        display: "none",
        management: Some((qmp.clone(), "lab".into())),
        serial: None,
    };

    let monitor = hardware.monitor(&directory, "airlock-qemu-lab-image");
    assert_ne!(monitor, qmp);
    assert_eq!(monitor.as_os_str().len(), 107);
    assert_eq!(monitor.parent(), Some(directory.as_path()));
}
