//! Select the nested or physical display server and bind graphical startup to input readiness.
use super::{Gui, Launch, NixValue, SystemModule, nix_record, nix_text, optional, strings};

impl Gui<'_> {
    pub(super) fn display_services(&self, agent: &NixValue, hybrid: &NixValue) -> NixValue {
        let login = self.script(
            "airlock-gui-login-xserver",
            // Xephyr retains LightDM access while Qubes shared memory uses the boot-assigned qubes group.
            Launch::new(
                crate::commands::path(self.package("util-linux"), "/bin/setpriv"),
                [
                    "--regid".into(),
                    "qubes".into(),
                    "--keep-groups".into(),
                    "--".into(),
                    crate::commands::path(
                        crate::commands::service(&self.context.pkgs),
                        "/bin/airlock-vm-service",
                    ),
                    "desktop".into(),
                    "login-xserver".into(),
                    "--probe".into(),
                    crate::commands::path(self.package("xdpyinfo"), "/bin/xdpyinfo"),
                    "--server".into(),
                    crate::commands::path(self.package("xorg-server"), "/bin/Xephyr"),
                    "--preload".into(),
                    crate::commands::path(
                        self.package("qubes-gui-daemon"),
                        "/lib/qubes-gui-daemon/shmoverride.so",
                    ),
                    "--".into(),
                ],
            )
            .forward_args()
            .contract(),
            false,
        );
        let physical = self.script(
            "airlock-gui-physical-xserver",
            Launch::new(
                crate::commands::path(self.package("xorg-server"), "/bin/Xorg"),
                [],
            )
            .forward_args()
            .set(
                "LD_PRELOAD",
                crate::commands::path(
                    self.package("qubes-gui-daemon"),
                    "/lib/qubes-gui-daemon/shmoverride.so",
                ),
            )
            .contract(),
            false,
        );

        nix_record! {
            "udev": nix_record! {
                "packages": NixValue::list([agent.clone()]),
            },
            "xserver": nix_record! {
                "enable": true,
                "desktopManager": nix_record! {
                    "xfce": nix_record! {
                        "enable": self.setting("enableXfce"),
                    },
                    "xterm": nix_record! {
                        "enable": false,
                    },
                },
                "displayManager": nix_record! {
                    "xserverBin": self
                        .context
                        .lib
                        .clone()
                        .select("mkOverride")
                        .call(50_i64)
                        .call(NixValue::if_else(hybrid.clone(), login, physical)),
                    "xserverArgs": self.when(hybrid.clone(), self.force(NixValue::list([]))),
                    "lightdm": nix_record! {
                        "enable": self.default(true),
                        "extraConfig": self.when(
                            hybrid.clone(),
                            nix_text!(r#"
                            logind-check-graphical=false
                            minimum-vt=8
                        "#)
                            .into(),
                        ),
                        "extraSeatDefaults": self.when(
                            hybrid.clone(),
                            nix_text!(r#"
                            type=xlocal
                            xserver-share=true
                        "#)
                            .into(),
                        ),
                    },
                },
            },
            "displayManager": nix_record! {
                "defaultSession": "xfce",
                "autoLogin": nix_record! {
                    "enable": false,
                },
            },
        }
    }

    pub(super) fn startup(
        &self,
        service: &NixValue,
        vm_service: NixValue,
        agent: NixValue,
        hybrid: NixValue,
    ) -> NixValue {
        let qubes_gui = optional(hybrid.clone(), strings(&["qubes-gui-agent.service"]));
        let physical_boot = hybrid
            .clone()
            .equals(false)
            .and(self.setting("physicalDesktopOnBoot"));

        let login_gate = physical_boot.clone().and(
            self.context
                .config
                .clone()
                .select("airlock.inputProxy.receiver.enable"),
        );
        // A physical display with input forwarding waits for dom0 to release graphical.target.
        let direct_login = physical_boot.and(login_gate.clone().equals(false));
        let input_startup = self.script(
            "airlock-input-startup",
            Launch::vm(vm_service.clone(), ["input-startup".into()]).contract(),
            false,
        );
        let input_dependency = optional(
            login_gate.clone(),
            strings(&["airlock-input-startup.service"]),
        );

        nix_record! {
            "defaultUnit": self.when(
                hybrid.clone().equals(false),
                self.force(NixValue::if_else(
                    direct_login.clone(),
                    "graphical.target",
                    "multi-user.target",
                )),
            ),
            "packages": NixValue::list([agent]),
            "targets": nix_record! {
                // Upstream graphical.target itself wants GDM. Boot multi-user first and
                // release the entire graphical target from dom0's input-ready handoff.
                "airlock-input-initialized": self.when(login_gate.clone(), nix_record! {
                    "wants": strings(&["graphical.target", "display-manager.service"]),
                }),
            },
            "services": nix_record! {
                "airlock-app-launch-console": nix_record! {
                    "description": "Retain application launch failures in the Xen console log",
                    "wantedBy": strings(&["multi-user.target"]),
                    "serviceConfig": nix_record! {
                        "ExecStart": nix_text!(
                            "{systemd}/bin/journalctl --boot --follow --no-tail --no-pager --output=cat --identifier=airlock-app-launch-status",
                            systemd = self.context.config.clone().select("systemd.package"),
                        ),
                        "StandardOutput": "journal+console",
                    },
                },
                // Reserve tty1 for startup progress and the greeter; other VTs keep recovery consoles.
                "getty@tty1": nix_record! {
                    "enable": self.when(login_gate.clone(), false.into()),
                },
                "airlock-input-startup": self.when(login_gate.clone(), nix_record! {
                    "description": "Show startup while dom0 initializes input forwarding",
                    "wantedBy": strings(&["multi-user.target"]),
                    "before": strings(&["display-manager.service"]),
                    "after": strings(&["systemd-udev-trigger.service"]),
                    "partOf": strings(&["display-manager.service"]),
                    "serviceConfig": nix_record! {
                        "Type": "oneshot",
                        "RemainAfterExit": true,
                        "ExecStartPre": nix_text!("-{kbd}/bin/chvt 1", kbd = self.package("kbd")),
                        "ExecStart": input_startup.to_text(),
                        "TimeoutStartSec": 15_i64,
                    },
                }),
                "display-manager": nix_record! {
                    "wantedBy": self.force(optional(
                        direct_login,
                        strings(&["graphical.target"]),
                    )),
                    "requires": NixValue::concat_lists([
                        strings(&["airlock-qubes-rw-init.service", "systemd-user-sessions.service"]),
                        qubes_gui.clone(),
                        input_dependency.clone(),
                    ]),
                    "after": NixValue::concat_lists([
                        strings(&["airlock-qubes-rw-init.service"]),
                        qubes_gui,
                        input_dependency,
                    ]),
                    "serviceConfig": nix_record! {
                        "ExecStartPre": nix_text!(
                            "{service}/bin/airlock-vm-service runtime private-storage-check",
                            service = vm_service,
                        ),
                    },
                },
                "qubes-gui-agent": nix_record! {
                    "enable": hybrid.clone(),
                    "wantedBy": strings(&["multi-user.target"]),
                    "after": strings(&[
                        "qubes-db.service",
                        "qubes-qrexec-agent.service",
                        "systemd-user-sessions.service",
                    ]),
                    "unitConfig": nix_record! {
                        "ConditionPathExists": self.force(""),
                    },
                    "path": self.packages(&[
                        "coreutils",
                        "gnused",
                        "qubes-core-agent-linux",
                        "qubes-core-qubesdb",
                        "shadow",
                        "util-linux",
                        "systemd",
                    ]),
                },
            },
            "user": self.menu_refresh(service),
            "tmpfiles": nix_record! {
                "rules": NixValue::concat_lists([
                    strings(&[
                        "d /var/log/qubes 2775 root qubes - -",
                        "f /run/qubes-service/guivm 0644 root root - -",
                        "f /run/qubes-service-environment 0644 root root - -",
                    ]),
                    optional(
                        hybrid,
                        strings(&["f /run/qubes-service/guivm-gui-agent 0644 root root - -"]),
                    ),
                ]),
            },
        }
    }
}
