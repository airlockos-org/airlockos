//! Schema examples and rejection cases authored as Rusix expressions.

use super::*;

/// Exercise valid template, domain, device and RPC normalization.
fn valid() -> NixValue {
    {
        let field_outputs = NixValue::function_attrs(["self"], |arguments_1| {
            (
                Vec::<(&str, NixValue)>::new(),
                NixValue::builtin("import")
                    .call(add(
                        NixPath::from_source_text(
                            arguments_1
                                .clone()
                                .select("self")
                                .clone()
                                .select("outPath")
                                .into_expr::<String>(),
                        )
                        .as_expression(),
                        NixValue::from("/airlock/topology.nix"),
                    ))
                    .select("topology")
                    .call(arguments_1.clone().select("self.inputs.nixpkgs.lib"))
                    .bind(|topology| topology_schema_valid_body(topology, arguments_1.clone())),
            )
        });

        NixValue::record([
            (
                "description",
                NixValue::from("Airlock topology schema valid fixture"),
            ),
            ("outputs", field_outputs),
        ])
    }
}

/// Emit a valid schema example.
pub(super) fn expression() -> NixValue {
    valid()
}

/// Select the malformed topology input and apply the same schema import to every case.
pub(super) fn invalid_expression(case: &str) -> Result<NixValue, String> {
    let argument: fn(NixValue) -> NixValue = match case {
        "missing-appvm-template" => |_| field(["domains", "bad", "label"], NixValue::from("green")),
        "invalid-label" => |_| {
            field(
                ["domains", "bad"],
                NixValue::record([
                    ("template", NixValue::from("airlock-template")),
                    ("label", NixValue::from("clear")),
                ]),
            )
        },
        "unknown-option" => |_| {
            field(
                ["domains", "bad"],
                NixValue::record([
                    ("template", NixValue::from("airlock-template")),
                    ("servies", NixValue::record(Vec::<(&str, NixValue)>::new())),
                ]),
            )
        },
        "invalid-pci-device-id" => |_| {
            field(
                ["domains", "bad"],
                NixValue::record([
                    ("template", NixValue::from("airlock-template")),
                    (
                        "devices",
                        field(
                            ["pci"],
                            NixValue::list([field(["id"], NixValue::from("../bad"))]),
                        ),
                    ),
                ]),
            )
        },
        "invalid-pci-assignment-mode" => |_| {
            field(
                ["domains", "bad"],
                NixValue::record([
                    ("template", NixValue::from("airlock-template")),
                    (
                        "devices",
                        field(
                            ["pci"],
                            NixValue::list([NixValue::record([
                                ("id", NixValue::from("00_14.0")),
                                ("mode", NixValue::from("manual")),
                            ])]),
                        ),
                    ),
                ]),
            )
        },
        "template-import-without-source" => |_| {
            field(
                ["templates", "airlock-template", "import"],
                NixValue::from(true),
            )
        },
        "template-source-and-source-ref" => |arguments_1| {
            let field_templates = {
                let field_airlock_template = NixValue::record([
                    ("import", NixValue::from(true)),
                    (
                        "source",
                        add(
                            NixPath::from_source_text(
                                arguments_1
                                    .clone()
                                    .select("self")
                                    .clone()
                                    .select("outPath")
                                    .into_expr::<String>(),
                            )
                            .as_expression(),
                            NixValue::from("/template-source"),
                        ),
                    ),
                    (
                        "sourceRef",
                        field(["build"], NixValue::from("packages.x86_64-linux.template")),
                    ),
                ]);

                field(["airlock-template"], field_airlock_template)
            };

            field(["templates"], field_templates)
        },
        "template-invalid-build-ref" => |_| {
            field(
                ["templates", "airlock-template"],
                NixValue::record([
                    ("import", NixValue::from(true)),
                    ("source", field(["build"], NixValue::from("../bad"))),
                ]),
            )
        },
        "non-airlock-qrexec-service" => |_| {
            field(
                ["qrexecPolicy", "rules"],
                NixValue::list([NixValue::record([
                    ("service", NixValue::from("qubes.Filecopy")),
                    ("source", NixValue::from("dom0")),
                    ("target", NixValue::from("vault")),
                    ("action", NixValue::from("allow")),
                ])]),
            )
        },
        "reserved-qrexec-service" => |_| {
            field(
                ["qrexecPolicy", "rules"],
                NixValue::list([NixValue::record([
                    ("service", NixValue::from("airlock.Config.ArchiveCandidate")),
                    ("source", NixValue::from("dom0")),
                    ("target", NixValue::from("sys-config-vault")),
                    ("action", NixValue::from("allow")),
                ])]),
            )
        },
        "qrexec-allow-any-source" => |_| {
            field(
                ["qrexecPolicy", "rules"],
                NixValue::list([NixValue::record([
                    ("service", NixValue::from("airlock.PolicyProbe")),
                    ("source", NixValue::from("@anyvm")),
                    ("target", NixValue::from("sys-config-vault")),
                    ("action", NixValue::from("allow")),
                ])]),
            )
        },
        "qrexec-target-dom0" => |_| {
            field(
                ["qrexecPolicy", "rules"],
                NixValue::list([NixValue::record([
                    ("service", NixValue::from("airlock.PolicyProbe")),
                    ("source", NixValue::from("sys-config-vault")),
                    ("target", NixValue::from("dom0")),
                    ("action", NixValue::from("allow")),
                ])]),
            )
        },
        "nix-closure-with-template" => |_| {
            field(
                ["domains", "bad"],
                NixValue::record([
                    ("template", NixValue::from("airlock-template")),
                    ("backend", field(["type"], NixValue::from("nix-closure"))),
                ]),
            )
        },
        "nix-closure-missing-system" => |_| {
            field(
                ["domains", "bad", "backend"],
                NixValue::record([
                    ("type", NixValue::from("nix-closure")),
                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                    (
                        "root",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-root"),
                        ),
                    ),
                    (
                        "store",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-store"),
                        ),
                    ),
                ]),
            )
        },
        "nix-closure-writable-store" => |_| {
            field(
                ["domains", "bad", "backend"],
                NixValue::record([
                    ("type", NixValue::from("nix-closure")),
                    (
                        "system",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("nixosConfigurations.bad.config.system.build.toplevel"),
                        ),
                    ),
                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                    (
                        "root",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-root"),
                        ),
                    ),
                    (
                        "store",
                        NixValue::record([
                            (
                                "sourceRef",
                                field(["build"], NixValue::from("packages.x86_64-linux.bad-store")),
                            ),
                            ("readOnly", NixValue::from(false)),
                        ]),
                    ),
                ]),
            )
        },
        "nix-closure-unsupported-store-device" => |_| {
            field(
                ["domains", "bad", "backend"],
                NixValue::record([
                    ("type", NixValue::from("nix-closure")),
                    (
                        "system",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("nixosConfigurations.bad.config.system.build.toplevel"),
                        ),
                    ),
                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                    (
                        "root",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-root"),
                        ),
                    ),
                    (
                        "store",
                        NixValue::record([
                            (
                                "sourceRef",
                                field(["build"], NixValue::from("packages.x86_64-linux.bad-store")),
                            ),
                            ("device", NixValue::from("/dev/xvdf")),
                        ]),
                    ),
                ]),
            )
        },
        "nix-closure-missing-root" => |_| {
            field(
                ["domains", "bad", "backend"],
                NixValue::record([
                    ("type", NixValue::from("nix-closure")),
                    (
                        "system",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("nixosConfigurations.bad.config.system.build.toplevel"),
                        ),
                    ),
                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                    (
                        "store",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-store"),
                        ),
                    ),
                ]),
            )
        },
        "nix-closure-readonly-root" => |_| {
            field(
                ["domains", "bad", "backend"],
                NixValue::record([
                    ("type", NixValue::from("nix-closure")),
                    (
                        "system",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("nixosConfigurations.bad.config.system.build.toplevel"),
                        ),
                    ),
                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                    (
                        "root",
                        NixValue::record([
                            (
                                "sourceRef",
                                field(["build"], NixValue::from("packages.x86_64-linux.bad-root")),
                            ),
                            ("readOnly", NixValue::from(true)),
                        ]),
                    ),
                    (
                        "store",
                        field(
                            ["sourceRef", "build"],
                            NixValue::from("packages.x86_64-linux.bad-store"),
                        ),
                    ),
                ]),
            )
        },
        _ => return Err(format!("unknown invalid topology case {case}")),
    };
    let outputs = NixValue::function_attrs(["self"], |inputs| {
        let root = NixPath::from_source_text(
            inputs
                .clone()
                .select("self")
                .select("outPath")
                .into_expr::<String>(),
        );
        let topology = NixValue::builtin("import")
            .call(add(
                root.as_expression(),
                NixValue::from("/airlock/topology.nix"),
            ))
            .select("topology")
            .call(inputs.clone().select("self.inputs.nixpkgs.lib"))
            .select_segments(["mkTopology"])
            .call(argument(inputs));
        (
            Vec::<(&str, NixValue)>::new(),
            field(["airlock", "topology"], topology),
        )
    });
    Ok(field(["outputs"], outputs))
}

/// Build the topology schema valid contribution using the caller supplied deferred values.
fn topology_schema_valid_body(topology: NixValue, arguments_1: NixValue) -> NixValue {
    {
        let field_airlock = {
            let field_topology = {
                let argument_1 = {
                    let field_templates = {
                        let field_airlock_template = NixValue::record([
                            ("import", NixValue::from(true)),
                            (
                                "source",
                                add(
                                    NixPath::from_source_text(
                                        arguments_1
                                            .clone()
                                            .select("self")
                                            .clone()
                                            .select("outPath")
                                            .into_expr::<String>(),
                                    )
                                    .as_expression(),
                                    NixValue::from("/template-source"),
                                ),
                            ),
                        ]);

                        let field_airlock_built_template = NixValue::record([
                            ("import", NixValue::from(true)),
                            (
                                "source",
                                NixValue::record([
                                    (
                                        "build",
                                        NixValue::from(
                                            "packages.x86_64-linux.airlock-built-template",
                                        ),
                                    ),
                                    ("subpath", NixValue::from("airlock-built-template")),
                                ]),
                            ),
                        ]);

                        NixValue::record([
                            ("airlock-template", field_airlock_template),
                            ("airlock-built-template", field_airlock_built_template),
                        ])
                    };

                    let field_kernels = field(
                        ["6.12.64-1.fc41", "source"],
                        add(
                            NixPath::from_source_text(
                                arguments_1
                                    .clone()
                                    .select("self")
                                    .clone()
                                    .select("outPath")
                                    .into_expr::<String>(),
                            )
                            .as_expression(),
                            NixValue::from("/kernel-source"),
                        ),
                    );

                    let field_domains = {
                        let field_test_qube = NixValue::record([
                            ("template", NixValue::from("airlock-template")),
                            ("label", NixValue::from("green")),
                            ("prefs", field(["memory"], NixValue::from(1024_i64))),
                            ("features", field(["airlock-role"], NixValue::from("test"))),
                            (
                                "services",
                                field(["network-manager"], NixValue::from(false)),
                            ),
                            (
                                "devices",
                                field(
                                    ["pci"],
                                    NixValue::list([NixValue::record([
                                        ("id", NixValue::from("00_14.0")),
                                        (
                                            "options",
                                            field(["no-strict-reset"], NixValue::from(true)),
                                        ),
                                    ])]),
                                ),
                            ),
                        ]);

                        let field_legacy_fedora = NixValue::record([
                            (
                                "backend",
                                NixValue::record([
                                    ("type", NixValue::from("qubes-template")),
                                    ("template", NixValue::from("airlock-template")),
                                ]),
                            ),
                            ("label", NixValue::from("yellow")),
                            ("netvm", NixValue::null()),
                        ]);

                        let field_nix_work = {
                            let field_backend = {
                                let field_system = field(
                                    ["source"],
                                    add(
                                        NixPath::from_source_text(
                                            arguments_1
                                                .clone()
                                                .select("self")
                                                .clone()
                                                .select("outPath")
                                                .into_expr::<String>(),
                                        )
                                        .as_expression(),
                                        NixValue::from("/system-source"),
                                    ),
                                );

                                NixValue::record([
                                    ("type", NixValue::from("nix-closure")),
                                    ("system", field_system),
                                    ("kernel", field(["name"], NixValue::from("6.12.64-1.fc41"))),
                                    (
                                        "root",
                                        field(
                                            ["sourceRef"],
                                            NixValue::record([
                                                (
                                                    "build",
                                                    NixValue::from(
                                                        "packages.x86_64-linux.nix-work-root-image",
                                                    ),
                                                ),
                                                ("subpath", NixValue::from("root.img")),
                                            ]),
                                        ),
                                    ),
                                    (
                                        "store",
                                        field(
                                            ["sourceRef", "build"],
                                            NixValue::from(
                                                "packages.x86_64-linux.nix-work-store-closure",
                                            ),
                                        ),
                                    ),
                                ])
                            };

                            NixValue::record([
                                ("backend", field_backend),
                                ("label", NixValue::from("blue")),
                                ("prefs", field(["memory"], NixValue::from(2048_i64))),
                            ])
                        };

                        NixValue::record([
                            ("test-qube", field_test_qube),
                            ("legacy-fedora", field_legacy_fedora),
                            ("nix-work", field_nix_work),
                        ])
                    };

                    let field_qrexec_policy = field(
                        ["rules"],
                        NixValue::list([NixValue::record([
                            ("service", NixValue::from("airlock.PolicyProbe")),
                            ("source", NixValue::from("dom0")),
                            ("target", NixValue::from("test-qube")),
                            ("action", NixValue::from("allow")),
                        ])]),
                    );

                    NixValue::record([
                        ("templates", field_templates),
                        ("kernels", field_kernels),
                        ("prefs", field(["default_kernel"], NixValue::from(""))),
                        ("domains", field_domains),
                        ("qrexecPolicy", field_qrexec_policy),
                    ])
                };

                topology
                    .clone()
                    .select_segments(["mkTopology"])
                    .call(argument_1)
            };

            field(["topology"], field_topology)
        };

        field(["airlock"], field_airlock)
    }
}
