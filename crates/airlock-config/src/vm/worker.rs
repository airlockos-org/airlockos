//! Install private-store build commands and the controller's review RPC endpoints.

use super::WorkerRole;
use crate::commands::Launch;
use airlock_build::{Application, Workspace};
use rusix::{
    interop::{
        NixExpression, NixPath,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody},
};

/// Mount the worker's admitted pool view and private writable layer before qrexec starts.
pub(super) fn store(role: WorkerRole) -> NixValue {
    ContextualModule::new(|context| {
        let cfg = context.config.clone().select("airlock.qubeGuest");
        let pkgs = &context.pkgs;
        let workspace = Workspace::new(NixPath::from_source_text(
            pkgs.clone().select("airlockAppsSource").to_text().into_expr::<String>(),
        ));
        let quote = |value: NixValue| context.lib.clone().select("escapeShellArg").call(value);
        let tool = airlock_build::native::writer(pkgs, false)
            .call("usr-assistant-build-store")
            .call(nix_text!(
                r#"
                exec {cli}/bin/airlock-internal builder-store \
                  "$@" --domain {role} --user {user} --nix-store {nix}/bin/nix-store
            "#,
                cli = Application::Cli.build(pkgs, &workspace),
                role = quote(role.identity().into()),
                user = quote(cfg.clone().select("user")),
                nix = pkgs.clone().select("nix"),
            ));
        let prerequisites = NixValue::list([
            "airlock-qubes-rw-init.service".into(),
            "dev-xvdg.device".into(),
            "dev-xvdh.device".into(),
        ]);
        let service = nix_record! {
            "description": format!(
                "Mount {role}'s pinned pool base and persistent private build layer",
                role = role.identity(),
            ),
            "wantedBy": NixValue::list(["multi-user.target".into()]),
            "requires": prerequisites.clone(),
            "after": prerequisites,
            "before": NixValue::list(["qubes-qrexec-agent.service".into()]),
            "path": NixValue::list([pkgs.clone().select("coreutils"), pkgs.clone().select("util-linux")]),
            "serviceConfig": nix_record! {
                "Type": "oneshot",
                "RemainAfterExit": true,
                "ExecStart": nix_text!("{tool} start", tool = tool.clone()),
                "ExecStop": nix_text!("{tool} stop", tool = tool),
                "TimeoutStartSec": 120_i64,
                // Build workers must see the mounts created by this service.
                "PrivateMounts": false,
            },
        };

        ModuleBody::new(nix_record! {
            "airlock": nix_record! {
                "qubeGuest": nix_record! {
                    "configNixStoreRoot": context.lib.select("mkDefault").call("/rw/airlock-builder/merged"),
                },
            },
            "assertions": NixValue::list([nix_record! {
                "assertion": cfg.select("configNixStoreRoot").equals("/rw/airlock-builder/merged"),
                "message": "the builder's persistent pool-backed store must use /rw/airlock-builder/merged",
            }]),
            "boot": nix_record! {
                "supportedFilesystems": NixValue::list(["erofs".into(), "overlay".into()]),
            },
            "nix": nix_record! {
                "settings": nix_record! {
                    "experimental-features": NixValue::list([
                        "local-overlay-store".into(),
                        "read-only-local-store".into(),
                    ]),
                },
            },
            "systemd": nix_record! {
                "services": NixValue::record([(
                    format!("airlock-{role}-build-store", role = role.identity()),
                    service,
                )]),
            },
        })
        .key(format!("airlock.vm.{role}.store", role = role.identity()))
    })
    .into_expression()
}

/// All worker entry points must share repository, state, cache and store selection.
fn worker_command(
    service: NixValue,
    cfg: &NixValue,
    operation: impl IntoIterator<Item = NixValue>,
) -> Launch {
    let user = cfg.clone().select("user");
    let args = [
        "worker".into(),
        "--repo".into(),
        cfg.clone().select("configRepoPath").to_text(),
        "--state".into(),
        nix_text!(
            "/home/{user}/.local/share/airlock/machine-build",
            user = user.clone()
        )
        .into(),
        "--cache".into(),
        nix_text!("/home/{user}/.cache/airlock-machine-source", user = user).into(),
        "--store".into(),
        cfg.clone().select("configNixStoreRoot").to_text(),
    ];
    Launch::vm(service, args.into_iter().chain(operation))
}

/// Seed an absent checkout from its admitted archive and retain offline input dependencies.
pub(super) fn seed() -> NixValue {
    ContextualModule::with_arguments(["specialArgs"], |context| {
        let arguments: NixValue = context.argument("specialArgs");
        let archive = arguments
            .clone()
            .attr_or("airlockMachineSeedArchive", NixValue::null());
        let offline = arguments.attr_or("airlockMachineOfflineInputs", NixValue::null());
        let cfg = context.config.select("airlock.qubeGuest");
        let seed = worker_command(
            crate::commands::service(&context.pkgs),
            &cfg,
            [
                "seed".into(),
                "--archive".into(),
                archive.clone().to_text(),
                "--user".into(),
                cfg.clone().select("user").to_text(),
            ],
        )
        .contract();
        let dependencies =
            NixValue::builtin("map")
                .call(NixValue::builtin("storePath"))
                .call(
                    context.lib.clone().select("unique").call(
                        NixValue::builtin("attrValues").call(offline.clone().select("inputs")),
                    ),
                );
        let service = nix_record! {
            "description": "Seed the pinned shallow airlockos-machine checkout",
            "wantedBy": NixValue::list(["multi-user.target".into()]),
            "wants": NixValue::list(["airlock-qubes-rw-init.service".into()]),
            "requires": NixValue::list(["airlock-qubes-rw-init.service".into()]),
            "after": NixValue::list(["airlock-qubes-rw-init.service".into()]),
            "before": NixValue::list(["qubes-qrexec-agent.service".into()]),
            "path": NixValue::list(
                [
                    "coreutils",
                    "gitMinimal",
                    "gnugrep",
                    "gnutar",
                    "gzip",
                    "gawk",
                    "jq",
                ]
                .map(|name| context.pkgs.clone().select(name)),
            ),
            "script": airlock_build::native::hook(&context.pkgs, "airlock-machine-seed", seed),
            "serviceConfig": nix_record! {
                "Type": "oneshot",
            },
        };

        ModuleBody::new(nix_record! {
            "system": nix_record! {
                "extraDependencies": NixValue::if_else(
                    offline.equals(NixValue::null()),
                    NixValue::list([]),
                    dependencies,
                ),
            },
            "systemd": nix_record! {
                "services": nix_record! {
                    "airlock-machine-source-seed": context
                        .lib
                        .select("mkIf")
                        .call(archive.equals(NixValue::null()).equals(false))
                        .call(service),
                },
            },
        })
        .key("airlock.vm.machine-source-seed")
    })
    .into_expression()
}

/// Configure build tooling for one declared worker role, including controller-only authority.
pub(super) fn module(role: WorkerRole) -> NixValue {
    ContextualModule::new(|context| {
        let cfg = context.config.clone().select("airlock.qubeGuest");
        let pkgs = &context.pkgs;
        let package = |name| pkgs.clone().select(name);
        let quote = |value: NixValue| context.lib.clone().select("escapeShellArg").call(value);
        let user = cfg.clone().select("user");
        let store = cfg.clone().select("configNixStoreRoot");
        let store_directory: NixValue =
            nix_text!("{store}/nix/store", store = store.clone()).into();
        let binary = |name, script| {
            airlock_build::native::writer(&context.pkgs, true)
                .call(name)
                .call(script)
        };
        let native = crate::commands::service(pkgs);
        let runtime_path = context
            .lib
            .clone()
            .select("makeBinPath")
            .call(NixValue::list(
                ["coreutils", "gitMinimal", "util-linux", "gnumake"].map(package),
            ));
        let worker = |operation: &str| {
            worker_command(native.clone(), &cfg, [operation.into()])
                .forward_args()
                .prefix("PATH", runtime_path.clone())
                .contract()
        };
        let source_tool = binary("airlock-usr-assistant-machine-source", worker("source"));
        let build_tool = binary("airlock-usr-assistant-machine-build", worker("build"));
        let nix_store = binary(
            "airlock-config-nix-store",
            store_command(native, package("nix"), store),
        );

        let tools = nix_record! {
            "source": source_tool,
            "build": build_tool,
            "store": nix_store,
        };
        let configuration = tools.bind(|tools| {
            let workspace = Workspace::new(NixPath::from_source_text(
                package("airlockAppsSource").to_text().into_expr::<String>(),
            ));
            let mut runtime = vec![
                package("gitMinimal"),
                package("python3.pkgs.qubes-core-qrexec.domU"),
            ];
            let (name, application) = match role {
                WorkerRole::Development => ("airlock", Application::Cli),
                WorkerRole::Controller => {
                    runtime.extend([
                        tools.clone().select("source"),
                        tools.clone().select("build"),
                        tools.clone().select("store"),
                        Application::Cli.build(pkgs, &workspace).as_expression(),
                        package("coreutils"),
                        package("gnutar"),
                        package("gzip"),
                        package("gawk"),
                        package("jq"),
                        package("python3"),
                        package("systemd"),
                    ]);

                    ("airlock-sys-ctrl-service", Application::ControllerService)
                }
            };
            let application = application.build(pkgs, &workspace);
            let runtime = NixValue::list(runtime);
            let wrap = |name: &'static str| {
                package("writeShellApplication").call(nix_record! {
                    "name": name,
                    "runtimeInputs": runtime.clone(),
                    "text": nix_text!(
                        r#"
                    export AIRLOCK_ARTIFACT_PHYSICAL_STORE={store}
                    export AIRLOCK_ARTIFACT_NIX=airlock-config-nix
                    exec {application}/bin/{name} "$@"
                "#,
                        store = quote(store_directory.clone()),
                        application = application.clone(),
                        name = name,
                    ),
                })
            };

            wrap(name).bind(|command| {
                let mut packages = vec![
                    tools.clone().select("source"),
                    tools.clone().select("build"),
                    tools.clone().select("store"),
                    command.clone(),
                    package("gitMinimal"),
                    package("gnutar"),
                ];
                let extra = match role {
                    WorkerRole::Development => {
                        packages.push(wrap("airlock-internal"));
                        nix_record! {}
                    }
                    WorkerRole::Controller => controller(pkgs, command, user),
                };
                let environment = extra
                    .clone()
                    .attr_or("environment", nix_record! {})
                    .merge_attrs(nix_record! {
                        "systemPackages": NixValue::list(packages),
                    });

                extra.merge_attrs(nix_record! {
                    "environment": environment,
                })
            })
        });

        ModuleBody::new(configuration)
            .key(format!("airlock.vm.{role}.build", role = role.identity()))
    })
    .into_expression()
}

/// Restrict review endpoints and background observation to the controller VM.
fn controller(pkgs: &NixValue, command: NixValue, user: NixValue) -> NixValue {
    let wrapper = |name, script| {
        airlock_build::native::writer(pkgs, false)
            .call(name)
            .call(script)
    };
    let endpoint = |script| {
        nix_record! {
            "source": script,
            "mode": "0555",
        }
    };
    let rpc_config = nix_record! {
        "text": nix_text!("force-user='{user}'\n", user = user.clone()),
    };

    nix_record! {
        // The user manager owns detached reviews. Closing the submitting
        // qrexec session must not terminate an approved build.
        "users": nix_record! {
            "users": NixValue::builtin("listToAttrs").call(NixValue::list([nix_record! {
                "name": user.clone(),
                "value": nix_record! { "linger": true },
            }])),
        },
        "systemd": nix_record! {
            "services": nix_record! {
                "airlock-controller-observe": nix_record! {
                    "description": "Record authoritative dom0 deployment outcomes",
                    "after": NixValue::list(["qubes-qrexec-agent.service".into()]),
                    "serviceConfig": nix_record! {
                        "Type": "oneshot",
                        "User": user,
                        "ExecStart": nix_text!(
                            "{command}/bin/airlock-sys-ctrl-service observe",
                            command = command.clone(),
                        ),
                        "TimeoutStartSec": 30_i64,
                    },
                },
            },
            "timers": nix_record! {
                "airlock-controller-observe": nix_record! {
                    "wantedBy": NixValue::list(["timers.target".into()]),
                    "timerConfig": nix_record! {
                        "OnBootSec": "1min",
                        "OnUnitInactiveSec": "1min",
                    },
                },
            },
        },
        "environment": nix_record! {
            "etc": nix_record! {
                "qubes-rpc/airlock.Ctrl.GuestDeploy": endpoint(wrapper(
                    "airlock-ctrl-guest-deploy-qrexec",
                    nix_text!(
                        r#"
                [ "${{QREXEC_REMOTE_DOMAIN:-}}" = usr-assistant ] || exit 1
                exec {command}/bin/airlock-sys-ctrl-service serve
            "#,
                        command = command.clone(),
                    ),
                )),
                "airlock/controller-review-required": nix_record! {
                    "text": "v1\n",
                },
                "qubes/rpc-config/airlock.Ctrl.GuestDeploy": rpc_config.clone(),
                "qubes-rpc/airlock.Ctrl.ReviewStatus": endpoint(wrapper(
                    "airlock-review-status-qrexec",
                    nix_text!(
                        r#"
                exec {command}/bin/airlock-sys-ctrl-service review-status-serve
            "#,
                        command = command,
                    ),
                )),
                "qubes/rpc-config/airlock.Ctrl.ReviewStatus": rpc_config,
            },
        },
    }
}

/// Only the pinned overlay can supply archive bytes.
fn store_command(native: NixValue, nix: NixValue, store: NixValue) -> NixValue {
    Launch::vm(
        native,
        [
            "nix".into(),
            "--executable".into(),
            crate::commands::path(nix, "/bin/nix-store"),
            "--root".into(),
            store.to_text(),
            "--pinned".into(),
            "--store-command".into(),
            "--".into(),
        ],
    )
    .forward_args()
    .contract()
}

/// A single RPC, running as the ordinary guest account. No interactive shell,
/// controller endpoints or seed checkout are required by the disposable.
pub(super) fn disposable() -> NixValue {
    ContextualModule::new(|context| {
        let pkgs = &context.pkgs;
        let cfg = context.config.clone().select("airlock.qubeGuest");
        let workspace = airlock_build::native::workspace(pkgs);
        let native = Application::DisposableWorker.build(pkgs, &workspace).as_expression();
        let dump = airlock_build::native::writer(pkgs, true).call("airlock-config-nix-store")
            .call(store_command(native.clone(), pkgs.clone().select("nix"), cfg.clone().select("configNixStoreRoot")));
        let endpoint = airlock_build::native::writer(pkgs, false).call("airlock-worker-build")
            .call(worker_command(native, &cfg, ["serve".into()])
                .only_from("sys-ctrl").set("PATH","/run/current-system/sw/bin:/run/wrappers/bin:/bin".into()).contract());
        let store = "airlock-sys-ctrl-build-store.service";
        ModuleBody::new(nix_record! {
            "networking": nix_record! {"hostName": "disposable-worker"},
            "nixpkgs": nix_record! { "flake": nix_record! { "setFlakeRegistry": false, "setNixPath": false } },
            "systemd": nix_record! {"services": nix_record! {
                "qubes-qrexec-agent": nix_record! {
                    "requires": crate::nixos::strings(&[store,"qubes-network-uplink.service"]),
                    "after": crate::nixos::strings(&[store,"qubes-network-uplink.service"]),
                },
            }},
            "environment": nix_record! {
                "systemPackages": NixValue::list([dump,pkgs.clone().select("gitMinimal"), pkgs.clone().select("nix")]),
                "etc": nix_record! {
                    "qubes-rpc/airlock.Worker.Build": nix_record! {"source": endpoint, "mode":"symlink"},
                    "qubes/rpc-config/airlock.Worker.Build": nix_record! {"text": nix_text!("force-user='{user}'\n", user=cfg.select("user"))},
                },
            },
        }).key("airlock.vm.disposable-worker")
    }).into_expression()
}
