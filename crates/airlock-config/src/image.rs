//! Assemble installation media from the same native services used by the installed machine.

mod store;

mod usb;

mod local;

mod console;

mod repair;

use airlock_build::Workspace;
use rusix::{
    interop::{
        NixExpression, NixPath,
        raw::{NixRepresentation, NixValue},
    },
    nix_record,
};

/// Export image operations with explicit application sources and deferred target package sets.
pub(crate) fn constructors() -> NixValue {
    NixValue::function(|apps| {
        let workspace = Workspace::new(NixPath::from_expression(apps));

        nix_record! {
            "preparedStore": NixValue::function_attrs_open(["pkgs", "entries", "offlineInputs"], |args| {
                (
                    vec![("offlineInputs", NixValue::null())],
                    store::prepared(
                        &args.clone().select("pkgs"),
                        &workspace,
                        args.clone().select("entries"),
                        args.select("offlineInputs"),
                    ),
                )
            }),
            "repair": repair::constructor(&workspace),
            "runtimeTool": NixValue::function(|pkgs| store::runtime_tool(&pkgs, &workspace)),
            "usb": usb::module(&workspace),
            "console": console::module(),
        }
    })
}

/// Build the installed runtime preparation command with its Qubes bridge.
pub(crate) use store::runtime_tool;

/// Build immutable VM payloads and their independent builder views.
pub(crate) use store::prepared as prepared_store;

/// Construct the USB image module from the selected application source.
pub(crate) use usb::module as usb_module;

/// Construct the independent physical console image.
pub(crate) use console::module as console_module;

/// Construct a guarded host-only repair against an admitted baseline.
pub(crate) use repair::constructor as repair_constructor;

/// Assemble a QEMU disk using the same prepared VM pool and Qubes runtime as physical images.
pub(crate) use local::module as local_module;

/// Record how the reviewed component assembler names this exact configuration
/// without the factory checkout and prepared disks. The host keeps only the
/// reference document. Each descriptor keeps its recipe until assembly so the
/// computed host is identical to the one built by a disposable worker.
pub(crate) fn deployment_reference(
    machine: NixValue,
    entries: NixValue,
    profile: &str,
) -> NixValue {
    let guest = machine.clone().select("airlock.buildGuestComponent");
    let guests = NixValue::builtin("mapAttrs")
        .call(NixValue::function(|name| {
            NixValue::function(|_| {
                let recipe = guest.clone().call(nix_record! {
                    "name": name.clone(), "profile": profile, "native": NixValue::null(),
                });
                let plain = |key| {
                    NixValue::builtin("unsafeDiscardStringContext").call(recipe.clone().select(key))
                };
                nix_record! { "derivation": plain("drvPath"), "output": plain("outPath") }
            })
        }))
        .call(entries);
    let release = machine
        .clone()
        .select("airlock.assembleComponentRelease")
        .call(nix_record! {
            "guests": guests.clone(), "profile": profile, "evidence": NixValue::null(),
        });
    let seed = machine.select("airlock.evaluationSeed").call(nix_record! {
        "guests": guests, "release": release.clone(), "profile": profile,
    });
    let reference = release.bind(|release| {
        nix_record! {
            "host": release.clone().select("manifest.host"),
            "profile": release.clone().select("manifest.profile"),
            "topology": release.select("topology"),
        }
    });
    nix_record! {
        "system": nix_record! { "build": nix_record! { "airlockEvaluationSeed": seed } },
        "environment": nix_record! {
            "etc": nix_record! {
                "airlock/deployment-reference.json": nix_record! {
                    "text": NixValue::builtin("unsafeDiscardStringContext")
                        .call(NixValue::builtin("toJSON").call(reference)),
                },
            },
        },
    }
}
