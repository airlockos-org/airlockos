//! Configure source-reviewed machine deployment and its existing Qubes control interfaces.

mod options;

mod services;

use airlock_build::{Workspace, tools::Tool};
use airlock_machine_core::model::INSTALLED_MACHINE_SOURCE_SCHEMA;
use rusix::{
    interop::{
        NixExpression, NixPath,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody, ModuleContext},
};

/// Install the native coordinator and guarded startup services for an authored machine.
pub(crate) fn module(source: &NixPath, workspace: &Workspace) -> NixValue {
    named_module(source, workspace, "airlock.host.deployment")
}

/// Give an explicitly selected repair implementation a distinct module identity.
pub(crate) fn named_module(source: &NixPath, workspace: &Workspace, key: &str) -> NixValue {
    ContextualModule::new(|context| {
        let engine = Tool::Dom0
            .build(&context.pkgs, workspace, source)
            .as_expression();
        let setup = Tool::Setup
            .build(&context.pkgs, workspace, source)
            .as_expression();
        let cfg = context.config.clone().select("airlock.machineDeployment");
        let configuration = engine.bind(|engine| {
            context.lib.clone().select("mkMerge").call(NixValue::list([
                metadata(&context, &cfg, &engine),
                rpcs(&context, &engine),
                services::configuration(&context, &cfg, &engine, setup),
            ]))
        });

        ModuleBody::new(
            context
                .lib
                .clone()
                .select("mkIf")
                .call(cfg.select("enable"))
                .call(configuration),
        )
        .key(key)
        .import_value(options::declarations(&context))
    })
    .into_expression()
}

/// Write deployment policy and committed source metadata consumed by the native coordinator.
fn metadata(context: &ModuleContext, cfg: &NixValue, engine: &NixValue) -> NixValue {
    let when = |condition, value| {
        context
            .lib
            .clone()
            .select("mkIf")
            .call(condition)
            .call(value)
    };
    let source = cfg.clone().select("initialSource");
    let marker = nix_record! {
        "text": nix_text!(r#"
        v1
    "#),
    };
    let guarded = crate::host::physical_desktop_on_boot(context);

    nix_record! {
        "airlock": nix_record! {
            "qubes": nix_record! {
                "deferredSetupConfigOnBoot": nix_record! {
                    "enable": when(
                        guarded.clone(),
                        context.lib.clone().select("mkForce").call(true),
                    ),
                },
            },
        },
        "assertions": NixValue::list([nix_record! {
            "assertion": context.config.clone().select("airlock.devDom0Terminal.host.enable").equals(false),
            "message": "Machine deployment requires the guest-accessible dom0 terminal to be disabled.",
        }, nix_record! {
            "assertion": context.config.clone().select("airlock.qubes.configAccessPolicy.enable").equals(false),
            "message": "Machine deployment requires the legacy configuration access policy to be disabled.",
        }]),
        "system": nix_record! {
            "build": nix_record! {
                "machineDeploymentCoordinator": engine.clone(),
            },
        },
        "environment": nix_record! {
            "systemPackages": NixValue::list([engine.clone()]),
            "etc": nix_record! {
                "airlock/split-startup": when(guarded, marker),
                "airlock/deployment-review.json": nix_record! {
                    "text": NixValue::builtin("toJSON").call(NixValue::if_else(
                        cfg.clone().select("userReview"),
                        "required-v1",
                        "exempt-v1",
                    )),
                },
                "airlock/machine-source.json": when(
                    source.clone().equals(NixValue::null()).equals(false),
                    nix_record! {
                        "text": NixValue::builtin("toJSON").call(
                            nix_record! {
                                "schema": INSTALLED_MACHINE_SOURCE_SCHEMA,
                            }
                            .merge_attrs(source),
                        ),
                    },
                ),
                "airlock/machine-profile": nix_record! {
                    "text": nix_text!(
                        r#"
                    {profile}
                "#,
                        profile = cfg.clone().select("profile"),
                    ),
                },
                "airlock/generation-retention.json": nix_record! {
                    "text": NixValue::builtin("toJSON").call(nix_record! {
                        "enabled": cfg.clone().select("generationRetention.enable"),
                        "newest": 2_i64,
                        "weeklyDays": 7_i64,
                        "keepAgingSuccessor": true,
                    }),
                },
            },
        },
    }
}

/// Install exact sudo helpers paired with Qubes caller checks for each coordinator operation.
fn rpcs(context: &ModuleContext, engine: &NixValue) -> NixValue {
    use Handler::{Admission, Controller, Observation};

    /// Inputs accepted from qrexec by the privileged helper for a service.
    enum Handler {
        /// A fixed operation on the source-reviewed deployment path.
        Controller,
        /// A sys-ctrl admission with an explicit service argument.
        Admission,
        /// A machine observation carrying both transport identity and requested scope.
        Observation,
    }

    let mut files = Vec::new();
    let mut commands = Vec::new();
    for (name, operation, handler) in [
        ("airlock.Ctrl.ReviewControl", "review-control", Controller),
        ("airlock.Ctrl.BuildPrepare", "rpc build-prepare", Controller),
        ("airlock.Ctrl.Worker", "rpc worker", Controller),
        ("airlock.Pool.AdmitBuild", "build-receive", Admission),
        (
            airlock_machine_core::services::qrexec::Call::Controller.service(),
            "rpc machine-control",
            Observation,
        ),
        (
            "airlock.Ctrl.GuestPlan",
            "rpc guest-receive plan",
            Controller,
        ),
        (
            "airlock.Ctrl.GuestApply",
            "rpc guest-receive apply",
            Controller,
        ),
        (
            "airlock.Ctrl.MachinePlan",
            "rpc machine-receive plan",
            Controller,
        ),
        (
            "airlock.Ctrl.MachineApply",
            "rpc machine-receive apply",
            Controller,
        ),
        (
            "airlock.Ctrl.MachinePrepare",
            "rpc machine-receive prepare",
            Controller,
        ),
        (
            "airlock.Pool.AdmitCandidate",
            "admission-receive",
            Admission,
        ),
    ] {
        let (count, arguments, allowed, forwarded) = match handler {
            Controller => (0_i64, "", "sys-ctrl", ""),
            Admission => (
                1,
                r#" "$1" --caller sys-ctrl"#,
                "sys-ctrl",
                r#" "${QREXEC_SERVICE_ARGUMENT:-}""#,
            ),
            Observation => (
                2,
                r#" "$1" "$2""#,
                "usr-assistant|sys-ctrl",
                r#" "$QREXEC_REMOTE_DOMAIN" "${QREXEC_SERVICE_ARGUMENT:-}""#,
            ),
        };
        let helper = context
            .pkgs
            .clone()
            .select("writeShellScript")
            .call(format!("{name}-root"))
            .call(nix_text!(
                r#"
                set -eu
                [ "$#" -eq {count} ] || exit 2
                exec {engine}/bin/airlock-dom0-service {operation}{arguments}
            "#,
                count = count,
                engine = engine.clone(),
                operation = operation,
                arguments = arguments,
            ));
        let handler = context
            .pkgs
            .clone()
            .select("writeShellScript")
            .call(format!("{name}-qrexec"))
            .call(nix_text!(
                r#"
                set -eu
                case "${{QREXEC_REMOTE_DOMAIN:-}}" in {allowed}) ;; *) exit 1 ;; esac
                exec /run/wrappers/bin/sudo -n {helper}{forwarded}
            "#,
                allowed = allowed,
                helper = helper.clone(),
                forwarded = forwarded,
            ));
        files.push((
            format!("qubes-rpc/{name}"),
            nix_record! {
                "source": handler,
                "mode": "0555",
            },
        ));
        commands.push(nix_record! {
            "command": helper.to_text(),
            "options": NixValue::list(["NOPASSWD".into()]),
        });
    }
    let policy = |name, text| {
        context
            .pkgs
            .clone()
            .select("writeTextDir")
            .call(name)
            .call(text)
    };

    nix_record! {
        "environment": nix_record! {
            "etc": NixValue::record(files),
        },
        "security": nix_record! {
            "sudo": nix_record! {
                "extraRules": NixValue::list([nix_record! {
                    "users": NixValue::list([context.config.clone().select("airlock.dom0.user")]),
                    "commands": NixValue::list(commands),
                }]),
            },
        },
        "virtualisation": nix_record! {
            "qubes": nix_record! {
                "packages": NixValue::list([
                    policy(
                        "etc/qubes/policy.d/06-airlock-configuration.policy",
                        include_str!("deployment/configuration.policy"),
                    ),
                    policy(
                        "etc/qubes/policy.d/05-airlock-retired.policy",
                        include_str!("deployment/retired.policy"),
                    ),
                    policy(
                        "etc/qubes/policy.d/45-airlock-lifecycle.policy",
                        include_str!("deployment/lifecycle.policy"),
                    ),
                    policy(
                        "etc/qubes/policy.d/43-airlock-ctrl-guest.policy",
                        include_str!("deployment/controller.policy"),
                    ),
                ]),
            },
        },
    }
}
