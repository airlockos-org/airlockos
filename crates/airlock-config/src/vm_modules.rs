//! Supplies role-specific NixOS contributions while reusing Airlock's implementation modules.
//! Named open arguments let NixOS inject each VM's own library and package set.

use crate::inputs::args::Inputs;
use crate::model::{Role, VmSnapshot};
use rusix::interop::raw::{NixRepresentation, NixValue};
use rusix::interop::{NixAttrs, PackageFunction};
use rusix::nix_record;

/// Resolve the VM's final module setting once for Qubes, GNOME and X11. Qubes
/// represents a single layout, so a list of switchable sources cannot round-trip.
pub(crate) fn keyboard_layout(config: NixValue) -> NixValue {
    let layout = config.select("services.xserver.xkb.layout");
    NixValue::if_else(
        NixValue::builtin("match")
            .call("[a-z]+")
            .call(layout.clone())
            .equals(NixValue::null()),
        NixValue::builtin("throw").call("Airlock requires a single lowercase XKB layout code"),
        layout,
    )
}

/// Assemble module precedence once, including desktop contributions and the user's override.
pub(crate) fn for_guest(inputs: &Inputs, vm: &VmSnapshot) -> Vec<NixValue> {
    let role = &vm.role;
    let (mut modules, physical_settings) = match vm.physical_gui_target() {
        Some(target) => {
            let (base, display) = physical_gui(inputs, vm, target.as_str());
            (base, Some(display))
        }
        None => (vec![inline(inputs, vm).as_expression()], None),
    };
    if matches!(
        role,
        Role::Gui { .. } | Role::Personal { .. } | Role::Assistant { .. } | Role::Controller { .. }
    ) {
        modules.push(nix_record! {
            "services": nix_record! {
                "xserver": nix_record! {
                    "xkb": nix_record! {
                        "layout": inputs.lib.mk_default().call(vm.keyboard_layout.as_str()),
                    },
                },
            },
        });
    }

    match role {
        Role::Personal { .. } => modules.push(crate::vm::personal()),
        Role::Controller { .. } => {
            modules.push(crate::vm::application_gui());
            modules.extend(crate::vm::worker_modules(crate::vm::WorkerRole::Controller));
        }
        Role::Assistant { .. } => modules.push(crate::vm::development()),
        _ => {}
    }

    if !vm.modules.is_empty() {
        modules.push(
            inputs
                .modules_directory()
                .join_relative(&format!("{name}.nix", name = vm.name))
                .expect("validated VM module name")
                .as_expression(),
        );
    }

    modules.extend(crate::network_routes::guest(vm, inputs));
    // Display settings follow GNOME to preserve package ordering. User modules come last.
    modules.extend(physical_settings);
    modules.push(user_configuration(inputs, vm.name.as_str()));

    modules
}

/// Import the VM's optional user module through ordinary NixOS module merging.
/// The path remains a Nix input: Rust never reads or embeds the module contents.
pub(crate) fn user_configuration(inputs: &Inputs, name: &str) -> NixValue {
    let directory = inputs.user_modules_directory();
    let path = directory
        .join_relative(&format!("{name}.nix"))
        .expect("validated VM name");
    let imports = NixValue::if_else(
        directory.as_expression().equals(NixValue::null()),
        NixValue::list([]),
        NixValue::if_else(
            NixValue::builtin("pathExists").call(path.clone()),
            NixValue::list([path.as_expression()]),
            NixValue::list([]),
        ),
    );
    nix_record! { "imports": imports }
}

/// Builds the inline NixOS module that supplies a VM's hostname and role settings.
/// Named arguments request each VM's own library or package set where needed;
/// outer builder inputs remain deferred until Nix evaluates the returned module.
fn inline(inputs: &Inputs, vm: &VmSnapshot) -> PackageFunction {
    let role = &vm.role;
    let name = &vm.name;
    let arguments: &[&str] = match role {
        Role::Controller { .. } => &["pkgs"],
        Role::Assistant { .. } => &["lib", "pkgs"],
        Role::Personal { .. } => &["lib"],
        _ => &[],
    };

    // NixOS supplies _module.args (notably pkgs) by inspecting named arguments.
    // A bare `args: ...` lambda cannot request the module's package set.
    PackageFunction::from_function_attrs_open(arguments.iter().copied(), |module_arguments| {
        let hostname = NixAttrs::from_expression(nix_record! {
            "networking": nix_record! {
                "hostName": name.as_str(),
            },
        });

        let config = match role {
            Role::NetworkDriver { .. } => {
                let debug = nix_record! {
                    "airlock": nix_record! {
                        "qubeGuest": nix_record! {
                            "allowQrexecUserSelection": true,
                        },
                    },
                    "systemd": nix_record! {
                        "services": nix_record! {
                            "NetworkManager": nix_record! {
                                "wantedBy": inputs.lib.mk_force().call(NixValue::list([])),
                            },
                        },
                    },
                };

                hostname.merge(
                    inputs
                        .lib
                        .optional_attrs()
                        .call(inputs.network_debug())
                        .call(debug),
                )
            }
            Role::Service
            | Role::Isolated { .. }
            | Role::Firewall { .. }
            | Role::Command { .. } => hostname,
            Role::Gui {
                default_application,
                ..
            } => hostname.merge(NixAttrs::from_expression(nix_record! {
                "airlock": nix_record! {
                    "sysGuiGuest": nix_record! {
                        "defaultApplicationVM": default_application.as_str(),
                    },
                },
                "users": nix_record! {
                    "users": nix_record! {
                        "user": nix_record! {
                            "initialPassword": "airlock",
                        },
                    },
                },
            })),
            Role::Controller { .. } => {
                let workspace = airlock_build::Workspace::new(inputs.airlock_apps());
                let package = |application: airlock_build::Application| {
                    application.build(&module_arguments.clone().select("pkgs"), &workspace)
                };

                hostname.merge(NixAttrs::from_expression(nix_record! {
                    "airlock": nix_record! {
                        "qubeGuest": nix_record! {
                            "configRepoPath": "/home/user/dev/airlockos-machine",
                            "configNixPackage": package(airlock_build::Application::ControllerService),
                        },
                        "appGui": nix_record! {
                            "scale": inputs.lib.mk_default().call(3_i64),
                        },
                    },
                    "nix": nix_record! {
                        "settings": nix_record! {
                            "max-jobs": 1_i64,
                            "sandbox": true,
                        },
                    },
                    "hardware": nix_record! {
                        "graphics": nix_record! {
                            "enable": true,
                        },
                    },
                    "environment": nix_record! {
                        "systemPackages": NixValue::list([
                            package(airlock_build::Application::ControllerGui).as_expression()
                        ]),
                        "etc": nix_record! {
                            "airlock/ctrl-app-source": nix_record! {
                                "source": airlock_build::Workspace::new(inputs.airlock_apps()).root(),
                            },
                        },
                    },
                }))
            }
            Role::Personal { .. } | Role::Assistant { .. } => {
                // The original personal module uses its own module-system lib;
                // preserve that distinction from the outer factory's lib.
                let default = module_arguments.clone().select("lib.mkDefault").call(3_i64);
                let mut airlock: NixAttrs = NixAttrs::from_expression(nix_record! {
                    "appGui": nix_record! {
                        "scale": default,
                    },
                });
                if matches!(role, Role::Assistant { .. }) {
                    airlock = airlock.merge(NixAttrs::from_expression(nix_record! {
                        "qubeGuest": nix_record! {
                            "configNixPackage": airlock_build::Application::Cli.build(
                                &module_arguments.select("pkgs"),
                                &airlock_build::Workspace::new(inputs.airlock_apps()),
                            ),
                        },
                    }));
                }

                hostname.merge(NixAttrs::from_expression(nix_record! {
                    "airlock": airlock,
                }))
            }
        };

        (Vec::<(&str, NixValue)>::new(), config.as_expression())
    })
}

/// Supplies the USB lab GUI's account, hardware and display configuration.
/// Return display settings separately so adding a base module cannot change the override order.
fn physical_gui(
    inputs: &Inputs,
    vm: &VmSnapshot,
    default_application: &str,
) -> (Vec<NixValue>, NixValue) {
    let force = |value: NixValue| inputs.lib.mk_force().call(value);
    let login = nix_record! {
        "users": nix_record! {
            "mutableUsers": force(false.into()),
            "users": nix_record! {
                "user": nix_record! {
                    "initialPassword": force("password".into()),
                    "initialHashedPassword": force(NixValue::null()),
                },
            },
        },
    };

    let configuration = PackageFunction::from_function_attrs_open(["pkgs"], |arguments| {
        let pkgs = arguments.select("pkgs");
        let config = nix_record! {
            "networking": nix_record! {
                "hostName": vm.name.as_str(),
            },
            "airlock": nix_record! {
                "sysGuiGuest": nix_record! {
                    "displayMode": "physical-amd-lab",
                    "physicalDesktopOnBoot": true,
                    "defaultApplicationVM": default_application,
                },
                "devDom0Terminal": nix_record! {
                    "guest": nix_record! {
                        "enable": false,
                    },
                },
            },
            "hardware": nix_record! {
                "enableRedistributableFirmware": true,
                "graphics": nix_record! {
                    "enable": true,
                },
            },
            "services": nix_record! {
                "xserver": nix_record! {
                    "videoDrivers": NixValue::list(["amdgpu".into()]),
                },
            },
            "boot": nix_record! {
                "kernelModules": NixValue::list(["amdgpu".into()]),
            },
            "environment": nix_record! {
                "systemPackages": NixValue::list([pkgs.clone().select("pciutils"), pkgs.select("mesa-demos")]),
            },
        };

        (Vec::<(&str, NixValue)>::new(), config)
    });

    (vec![login, amd_panel()], configuration.as_expression())
}

/// Disable panel self-refresh on the lab's internal AMD display to avoid DMCUB/flip stalls.
/// This contributes one kernel argument without replacing Qubes boot parameters.
pub(crate) fn amd_panel() -> NixValue {
    nix_record! {
        "boot": nix_record! {
            "kernelParams": NixValue::list(["amdgpu.dcdebugmask=0x10".into()]),
        },
    }
}
