//! Rust-authored fixtures evaluated by the native integration suite.

use super::*;

/// Describe the physical evaluation boundary using caller-supplied source trees.
pub(super) fn expression() -> NixValue {
    NixValue::function_attrs(["lib", "outputs"], |arguments_1| {
        let standalone = arguments_1.clone().select(
            "outputs.nixosConfigurations.machine.config.specialisation.usb-gui-lab.configuration",
        );
        (
            Vec::<(&str, NixValue)>::new(),
            standalone.bind(|standalone| physical_expression_3(standalone, arguments_1.clone())),
        )
    })
}

/// Build the physical expression contribution using the caller supplied deferred values.
fn physical_expression_body(
    recovery: NixValue,
    arguments_1: NixValue,
    image: NixValue,
    normal: NixValue,
    prepared: NixValue,
    standalone: NixValue,
    worker: NixValue,
) -> NixValue {
    {
        let field_normal = {
            // Physical Qubes owns policy.d as one joined directory, populated by policy packages.
            let capture_policy = arguments_1
                .clone()
                .select_segments(["lib", "findFirst"])
                .call(NixValue::function(|package| {
                    package
                        .attr_or("destination", "")
                        .equals("/etc/qubes/policy.d/45-airlock-screen-capture.policy")
                }))
                .call(NixValue::builtin("throw").call("missing physical capture policy package"))
                .call(
                    normal
                        .clone()
                        .select_segments(["virtualisation", "qubes", "packages"]),
                );

            let diagnostic_policy = arguments_1
                .clone()
                .select_segments(["lib", "findFirst"])
                .call(NixValue::function(|package| {
                    package
                        .attr_or("destination", "")
                        .equals("/etc/qubes/policy.d/44-airlock-diagnostics.policy")
                }))
                .call(NixValue::builtin("throw").call("missing physical diagnostic policy package"))
                .call(
                    normal
                        .clone()
                        .select_segments(["virtualisation", "qubes", "packages"]),
                );

            let policy_directory_conflicts = arguments_1
                .clone()
                .select_segments(["lib", "filter"])
                .call(NixValue::function(|name| {
                    arguments_1
                        .clone()
                        .select_segments(["lib", "hasPrefix"])
                        .call("qubes/policy.d/")
                        .call(name)
                }))
                .call(
                    NixValue::builtin("attrNames")
                        .call(normal.clone().select_segments(["environment", "etc"])),
                );

            let field_stores = arguments_1
                .clone()
                .select("lib")
                .clone()
                .select_segments(["mapAttrs"])
                .call(NixValue::function(|_| {
                    NixValue::function(|domain| {
                        domain
                            .clone()
                            .select_segments(["backend", "store", "source"])
                    })
                }))
                .call(
                    arguments_1
                        .clone()
                        .select("lib.filterAttrs")
                        .call(NixValue::function(|_| {
                            NixValue::function(|domain| {
                                domain.select("backend.type").equals("nix-closure")
                            })
                        }))
                        .call(normal.clone().select("airlock.qubes.domains")),
                );

            NixValue::record([
                (
                    "profile",
                    normal
                        .clone()
                        .select_segments(["airlock", "machineDeployment", "profile"]),
                ),
                (
                    "source",
                    normal.clone().select_segments([
                        "airlock",
                        "machineDeployment",
                        "initialSource",
                    ]),
                ),
                (
                    "bootSource",
                    normal
                        .clone()
                        .select_segments(["airlock", "dom0", "bootMenu", "source"]),
                ),
                (
                    "device",
                    normal
                        .clone()
                        .select_segments(["airlock", "guiGpu", "device"]),
                ),
                (
                    "assignment",
                    normal.clone().select_segments([
                        "airlock", "qubes", "domains", "sys-gui", "devices", "pci",
                    ]),
                ),
                ("stores", field_stores),
                ("prepared", prepared.clone()),
                (
                    "seed",
                    worker.clone().select_segments([
                        "systemd",
                        "services",
                        "airlock-machine-source-seed",
                        "script",
                    ]),
                ),
                ("capturePolicy", capture_policy.select("text")),
                ("diagnosticPolicy", diagnostic_policy.select("text")),
                ("policyDirectoryConflicts", policy_directory_conflicts),
                (
                    "release",
                    normal.clone().select_segments([
                        "system",
                        "build",
                        "airlockMachineRelease",
                        "drvPath",
                    ]),
                ),
                (
                    "transport",
                    normal.clone().select_segments([
                        "system",
                        "build",
                        "airlockMachineTransport",
                        "drvPath",
                    ]),
                ),
                (
                    "releaseTopology",
                    normal.clone().select_segments([
                        "system",
                        "build",
                        "airlockMachineRelease",
                        "topology",
                    ]),
                ),
                (
                    "daemonStore",
                    normal.clone().select_segments([
                        "systemd",
                        "services",
                        "nix-daemon",
                        "environment",
                        "NIX_CONFIG",
                    ]),
                ),
                (
                    "hostOrdering",
                    normal.clone().select_segments([
                        "boot",
                        "initrd",
                        "systemd",
                        "services",
                        "initrd-find-nixos-closure",
                        "after",
                    ]),
                ),
            ])
        };

        let field_recovery = {
            let argument_1 = [
                (
                    "role",
                    recovery.clone().select_segments([
                        "environment",
                        "etc",
                        "airlock/boot-role",
                        "text",
                    ]),
                ),
                (
                    "source",
                    NixValue::builtin("fromJSON").call(recovery.clone().select_segments([
                        "environment",
                        "etc",
                        "airlock/boot-source.json",
                        "text",
                    ])),
                ),
                (
                    "nixEnabled",
                    recovery.clone().select_segments(["nix", "enable"]),
                ),
                (
                    "mounts",
                    NixValue::builtin("attrNames")
                        .call(recovery.clone().select_segments(["fileSystems"])),
                ),
                (
                    "store",
                    recovery
                        .clone()
                        .select_segments(["fileSystems", "/nix/store"]),
                ),
                (
                    "hasTopology",
                    recovery.clone().has_attr("airlock").and(
                        recovery
                            .clone()
                            .attr_or("airlock", NixValue::record(Vec::<(&str, NixValue)>::new()))
                            .has_attr("qubes"),
                    ),
                ),
                (
                    "hasHostStore",
                    recovery
                        .clone()
                        .select_segments(["boot", "initrd", "systemd", "services"])
                        .has_attr("airlock-host-store"),
                ),
                (
                    "sameKernel",
                    recovery
                        .clone()
                        .select_segments(["boot", "kernelPackages", "kernel", "drvPath"])
                        .equals(normal.clone().select_segments([
                            "boot",
                            "kernelPackages",
                            "kernel",
                            "drvPath",
                        ])),
                ),
                (
                    "sameXen",
                    recovery
                        .clone()
                        .select_segments(["virtualisation", "xen", "package", "drvPath"])
                        .equals(normal.clone().select_segments([
                            "virtualisation",
                            "xen",
                            "package",
                            "drvPath",
                        ])),
                ),
                (
                    "system",
                    recovery
                        .clone()
                        .select_segments(["system", "build", "toplevel", "drvPath"]),
                ),
            ];

            NixValue::record(argument_1)
        };

        let field_standalone = NixValue::record([
            (
                "domains",
                NixValue::builtin("attrNames").call(
                    standalone
                        .clone()
                        .select_segments(["airlock", "qubes", "domains"]),
                ),
            ),
            (
                "profile",
                standalone
                    .clone()
                    .select_segments(["airlock", "machineDeployment", "profile"]),
            ),
            (
                "assignment",
                standalone
                    .clone()
                    .select_segments(["airlock", "qubes", "domains", "sys-gui", "devices", "pci"]),
            ),
            (
                "system",
                standalone
                    .clone()
                    .select_segments(["system", "build", "toplevel", "drvPath"]),
            ),
        ]);

        NixValue::record([
            (
                "carrierSetup",
                image.clone().select_segments([
                    "config",
                    "airlock",
                    "qubes",
                    "setupConfigOnBoot",
                    "enable",
                ]),
            ),
            (
                "specialisations",
                NixValue::builtin("attrNames")
                    .call(image.clone().select_segments(["config", "specialisation"])),
            ),
            ("normal", field_normal),
            ("recovery", field_recovery),
            ("standalone", field_standalone),
        ])
    }
}

/// Build the physical expression contribution using the caller supplied deferred values.
fn physical_expression_2(
    prepared: NixValue,
    arguments_1: NixValue,
    standalone: NixValue,
    worker: NixValue,
    entries: NixValue,
) -> NixValue {
    {
        let receiver = arguments_1
            .clone()
            .select("outputs")
            .clone()
            .select_segments(["lib", "mkMachineConfiguration"])
            .call({
                let field_hardware_modules = NixValue::list([field(
                    ["airlock", "guiGpu", "device"],
                    NixValue::record([
                        ("bdf", NixValue::from("0000:09:03.0")),
                        ("port", NixValue::from("00_03.1-00_00.0")),
                        ("vendor", NixValue::from("8086")),
                        ("device", NixValue::from("1234")),
                        ("driver", NixValue::from("i915")),
                    ]),
                )]);

                NixValue::record([
                    ("includeAlternativeGuiProfiles", NixValue::from(false)),
                    ("storeSources", prepared.clone()),
                    ("machineEntries", entries),
                    ("hardwareModules", field_hardware_modules),
                ])
            });

        receiver.bind(|image| {
            image
                .clone()
                .select_segments(["config", "specialisation", "usb-lab", "configuration"])
                .bind(|normal| {
                    image
                        .clone()
                        .select_segments([
                            "config",
                            "specialisation",
                            "usb-text-recovery",
                            "configuration",
                        ])
                        .bind(|recovery| {
                            physical_expression_body(
                                recovery,
                                arguments_1.clone(),
                                image.clone(),
                                normal.clone(),
                                prepared.clone(),
                                standalone.clone(),
                                worker.clone(),
                            )
                        })
                })
        })
    }
}

/// Build the physical expression contribution using the caller supplied deferred values.
fn physical_expression_3(standalone: NixValue, arguments_1: NixValue) -> NixValue {
    arguments_1
        .clone()
        .select("outputs")
        .clone()
        .select_segments(["lib", "mkMachineGuestEntries"])
        .call(NixValue::from("x86_64-linux"))
        .call(field(
            ["airlockMachineSeedArchive"],
            NixValue::from("/seed.tar.gz"),
        ))
        .bind(|entries| {
            let worker = entries.clone().select("sys-ctrl.configuration.config");
            let linux = arguments_1
                .clone()
                .select("lib.filterAttrs")
                .call(NixValue::function(|name| {
                    NixValue::function(|entry| {
                        (!entry.attr_or("backendType", "").equals("hermit"))
                            .and(!name.clone().equals("sys-gui-hybrid"))
                            .and(!name.equals("sys-gui-standalone"))
                    })
                }))
                .call(entries.clone());
            let entries = arguments_1
                .clone()
                .select("lib.mapAttrs")
                .call(NixValue::function(|_| {
                    NixValue::function(|entry| {
                        NixValue::if_else(
                            entry.clone().attr_or("backendType", "").equals("hermit"),
                            hermit::evaluation_entry(entry.clone(), "0".repeat(40).into()),
                            entry,
                        )
                    })
                }))
                .call(entries);
            arguments_1
                .clone()
                .select("lib")
                .clone()
                .select_segments(["mapAttrs"])
                .call(NixValue::function(|name| {
                    NixValue::function(|_| {
                        NixValue::concat_text([
                            NixValue::from("/prepared/"),
                            name.clone().to_text(),
                        ])
                    })
                }))
                .call(linux)
                .bind(|prepared| {
                    physical_expression_2(
                        prepared,
                        arguments_1.clone(),
                        standalone.clone(),
                        worker.clone(),
                        entries.clone(),
                    )
                })
        })
}
