//! Configure an independent recovery system that does not mount the normal machine's pool at boot.

use airlock_build::Workspace;
use rusix::{interop::raw::NixValue, nix_record, nix_text, nixos::ModuleContext};

/// Boot media differ in storage drivers, root label and local operator credentials.
#[derive(Clone, Copy)]
pub(crate) enum Carrier {
    Usb,
    Qemu,
}

/// Use the parent kernel and Xen with a separate userspace, read-only store and no Nix daemon.
/// Packages come from the recovery system's own module arguments, not the parent's package set.
pub(crate) fn module(
    inputs: &ModuleContext,
    workspace: &Workspace,
    source: NixValue,
    carrier: Carrier,
) -> NixValue {
    let (root, drivers, credentials) = match carrier {
        Carrier::Usb => (
            "/dev/disk/by-label/airlock-usb",
            &["nvme", "xhci_pci", "usb_storage", "uas", "sd_mod", "ahci"][..],
            nix_record! { "hashedPasswordFile": "/var/lib/airlock/usb/local-password.hash" },
        ),
        Carrier::Qemu => (
            "/dev/disk/by-label/nixos",
            &["virtio_blk", "virtio_pci", "virtio_scsi"][..],
            nix_record! { "password": "airlock" },
        ),
    };
    let diagnostics = super::diagnostics::module(workspace);
    let kernel = inputs.config.clone().select("boot.kernelPackages");
    let xen = inputs.config.clone().select("virtualisation.xen.package");

    NixValue::function_attrs_open(["pkgs"], |arguments| {
        let pkgs = arguments.clone().select("pkgs");
        let storage = airlock_build::Application::Dom0.build(&pkgs, workspace);

        let mut packages = vec![rusix::interop::raw::NixRepresentation::as_expression(
            &storage,
        )];
        packages.extend(["e2fsprogs", "util-linux", "lvm2"].map(|name| pkgs.clone().select(name)));

        let recover = "sudo airlock-dom0-service storage host recover SYSTEM";

        (
            Vec::<(&str, NixValue)>::new(),
            nix_record! {
                "imports": NixValue::list([diagnostics, crate::boot_units::initrd::module(workspace, true)]),
                "virtualisation": nix_record! {
                    "xen": nix_record! {
                        "enable": true,
                        "package": xen,
                    },
                },
                "boot": nix_record! {
                    "kernelPackages": kernel,
                    "initrd": nix_record! {
                        "systemd": nix_record! {
                            "enable": true,
                        },
                        "availableKernelModules": NixValue::list(
                            drivers.iter().copied().map(Into::into),
                        ),
                    },
                    "loader": nix_record! {
                        "systemd-boot": nix_record! {
                            "enable": true,
                        },
                        "efi": nix_record! {
                            "canTouchEfiVariables": false,
                        },
                    },
                    "kernelParams": NixValue::list(["console=tty0", "console=hvc0"].map(Into::into)),
                },
                "fileSystems": nix_record! {
                    "/": nix_record! {
                        "device": root,
                        "fsType": "ext4",
                    },
                    "/boot": nix_record! {
                        "device": "/dev/disk/by-label/ESP",
                        "fsType": "vfat",
                    },
                    "/nix/store": nix_record! {
                        "device": "/var/lib/airlock/recovery-store",
                        "fsType": "none",
                        "options": NixValue::list(["bind", "ro"].map(Into::into)),
                        "neededForBoot": true,
                    },
                },
                "environment": nix_record! {
                    "systemPackages": NixValue::list(packages),
                    "etc": nix_record! {
                        "airlock/boot-role": nix_record! {
                            "text": "recovery\n",
                        },
                        "airlock/boot-source.json": nix_record! {
                            "text": NixValue::builtin("toJSON").call(source),
                        },
                        "airlock/pool-recovery": nix_record! {
                            "text": nix_text!(
                                r#"
                        Independent pool recovery. Networking and VMs are disabled.
                        Select a retained boot entry with: {recover}
                    "#,
                                recover = recover,
                            ),
                        },
                    },
                },
                "networking": nix_record! {
                    "useDHCP": false,
                    "wireless": nix_record! {
                        "enable": false,
                    },
                },
                "users": nix_record! {
                    "mutableUsers": false,
                    "users": nix_record! {
                        "user": nix_record! {
                            "isNormalUser": true,
                            "uid": 1000,
                            "extraGroups": NixValue::list(["wheel".into()]),
                        }.merge_attrs(credentials),
                        "root": nix_record! {
                            "hashedPassword": "!",
                        },
                    },
                },
                "security": nix_record! {
                    "sudo": nix_record! {
                        "wheelNeedsPassword": true,
                    },
                },
                "nix": nix_record! {
                    "enable": false,
                },
                "system": nix_record! {
                    "stateVersion": "26.05",
                },
            },
        )
    })
}
