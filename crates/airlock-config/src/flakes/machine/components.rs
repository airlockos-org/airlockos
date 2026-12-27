//! Expose one guest build and a host assembly that consumes realized guest descriptors.
//! Nix's output context preserves the original recipes through the release build graph.

use super::{Build, qemu_lab};
use rusix::{
    interop::{NixExpression, raw::NixValue},
    nix_record,
};

/// Restore a verified output's Nix recipe dependency without evaluating its original expression.
/// The worker has realized this exact named output before giving it to the constructor.
fn output(reference: &NixValue) -> NixValue {
    let context = NixValue::builtin("listToAttrs").call(NixValue::list([nix_record! {
        "name": reference.clone().select("derivation"),
        "value": nix_record! { "outputs": NixValue::list(["out".into()]) },
    }]));
    NixValue::builtin("appendContext")
        .call(reference.clone().select("output"))
        .call(context)
}

/// Check the deployable fields of the component descriptor on both sides of Nix's JSON boundary.
fn checked_descriptor(payload: NixValue) -> NixValue {
    let domain = payload.clone().select("domain");
    let backend = domain.clone().select("backend");
    let kind = backend.clone().select("type");
    let strings = |fields| {
        NixValue::builtin("all")
            .call(NixValue::builtin("isString"))
            .call(NixValue::list(fields))
    };
    let common = strings(vec![backend.clone().select("system.source")]);
    let native = strings(vec![backend.clone().select("artifact.executable")]).and(
        payload
            .clone()
            .select("rootMetadata")
            .equals(NixValue::null()),
    );
    let linux = strings(vec![
        backend.clone().select("root.source"),
        backend.select("store.source"),
        domain.select("prefs.kernelopts"),
        payload.clone().select("rootMetadata"),
    ]);
    let valid = common.and(NixValue::if_else(
        kind.clone().equals("hermit"),
        native,
        kind.equals("nix-closure").and(linux),
    ));

    NixValue::if_else(
        valid,
        payload,
        NixValue::builtin("throw").call("invalid built component descriptor"),
    )
}

/// Evaluate one production factory and serialize only its deployable artifacts.
pub(super) fn guest(build: &Build, assembly: &NixValue) -> NixValue {
    NixValue::function(|request| {
        let name = request.clone().select("name");
        let compiled = request.clone().select("native");
        let extra = NixValue::if_else(
            compiled.clone().equals(NixValue::null()),
            nix_record! {},
            nix_record! {
                "airlockCompiledApplications": NixValue::builtin("listToAttrs").call(NixValue::list([nix_record! {
                    "name": name.clone(), "value": output(&compiled),
                }])),
            },
        );
        let entries = NixValue::if_else(
            request.select("profile").equals("qemu-lab"),
            qemu_lab::entries_with(build, "x86_64-linux".into(), extra.clone()),
            assembly
                .clone()
                .select("entries")
                .call("x86_64-linux")
                .call(extra),
        );
        let entry = NixValue::builtin("getAttr").call(name).call(entries);
        entry.bind(|entry| super::incremental::canonical_guest(build, entry)).bind(|entry| {
            let hermit = entry.clone().attr_or("backendType", "nix-closure").equals("hermit");
            let domain = crate::assembly::materialize(entry.clone(), &nix_record! {}, "");
            let body = nix_record! {
                "domain": domain,
                "rootMetadata": NixValue::if_else(hermit, NixValue::null(), entry.select("rootImage.metadata").to_text()),
            };
            build.pkgs("x86_64-linux".into()).select("writeText")
                .call("airlock-component.json")
                .call(NixValue::builtin("toJSON").call(checked_descriptor(body)))
        })
    })
}

/// Reconstruct the small artifact portion of the existing entry interface.
/// Keep the full bundle recipe in the release. Host checks consume the
/// already realized Linux system independently of its application store.
fn entry(reference: NixValue) -> NixValue {
    let cached = reference.clone().has_attr("payload");
    NixValue::if_else(
        cached.clone(),
        airlock_build::store::store_path(reference.clone().select("output")),
        output(&reference),
    ).bind(|bundle| {
        let context = NixValue::builtin("getContext").call(bundle.clone());
        let retain = |value| NixValue::builtin("appendContext").call(value).call(context.clone());
        // readFile propagates the descriptor's runtime references. Nix's JSON
        // decoder accepts plain text; attach the checked recipe to the paths
        // consumed below rather than dropping their build dependencies.
        let text = NixValue::builtin("unsafeDiscardStringContext")
            .call(NixValue::builtin("readFile").call(bundle));
        NixValue::if_else(cached, reference.select("payload"), NixValue::builtin("fromJSON").call(text)).bind(|payload| {
            let payload = checked_descriptor(payload);
            let domain = payload.clone().select("domain");
            let backend = domain.clone().select("backend");
            let system = backend.clone().select("system.source");
            let linux = nix_record! {
                "completed": true,
                "domain": domain.clone(),
                "configuration": nix_record! { "config": nix_record! { "system": nix_record! { "build": nix_record! {
                    // Network, qrexec and startup checks must read this exact
                    // system. Retaining the bundle here would also key dom0's
                    // passedChecks on every application-only change.
                    "toplevel": airlock_build::store::store_path(system.clone()),
                } } } },
                "rootImage": nix_record! {
                    "outPath": retain(NixValue::builtin("dirOf").call(backend.clone().select("root.source"))),
                    "metadata": retain(payload.select("rootMetadata")),
                },
                "storeArtifact": retain(backend.clone().select("store.source")),
                "kernelopts": retain(domain.clone().select("prefs.kernelopts")),
            };
            let native = nix_record! {
                "completed": true,
                "backendType": "hermit",
                "domain": domain.merge_attrs(nix_record! {
                    "backend": backend.clone().merge_attrs(nix_record! {
                        // dom0 directly retains the Hermit image. Give it the
                        // same realized identity for cached and freshly built guests.
                        // The executable below still keeps the original recipe.
                        "system": backend.clone().select("system").merge_attrs(nix_record! {
                            "source": airlock_build::store::store_path(system),
                        }),
                        "artifact": backend.clone().select("artifact").merge_attrs(nix_record! {
                            "executable": retain(backend.clone().select("artifact.executable")),
                        }),
                    }),
                }),
            };
            NixValue::if_else(backend.select("type").equals("hermit"), native, linux)
        })
    })
}

/// Assemble the original USB or QEMU release using only completed guest entries.
pub(super) fn release(build: &Build, assembly: &NixValue) -> NixValue {
    NixValue::function(|request| {
        let completed = NixValue::builtin("mapAttrs")
            .call(NixValue::function(|_| NixValue::function(entry)))
            .call(request.clone().select("guests"));
        let evidence = request.clone().select("evidence");
        // Preserve the existing lazy alternative boot entries. The selected USB
        // release uses its named completed entries; alternatives are not searched.
        let alternatives = assembly
            .clone()
            .select("entries")
            .call("x86_64-linux")
            .call(nix_record! {});
        let usb = assembly
            .clone()
            .select("configuration")
            .call(nix_record! {
                "machineEntries": completed.clone().merge_attrs(nix_record! {
                    "sys-gui-hybrid": alternatives.clone().select("sys-gui-hybrid"),
                    "sys-gui-standalone": alternatives.select("sys-gui-standalone"),
                }),
                "componentEvidence": evidence.clone(),
            })
            .select(
                "config.specialisation.usb-lab.configuration.system.build.airlockMachineRelease",
            );
        let qemu = qemu_lab::completed(build, completed, evidence)
            .select("config.system.build.airlockMachineRelease");
        let fresh = NixValue::if_else(
            request.clone().select("profile").equals("qemu-lab"),
            qemu,
            usb,
        );
        NixValue::if_else(
            request.clone().has_attr("baseline"),
            super::incremental::applications(build, request),
            fresh,
        )
    })
}

/// Keep only evaluated, immutable outputs in the shared builder. Derivation
/// paths would pull the full compiler graph into every disposable store.
pub(super) fn seed(build: &Build) -> NixValue {
    NixValue::function(|request| {
        let guests = NixValue::builtin("mapAttrs")
            .call(NixValue::function(|_| {
                NixValue::function(|guest| output(&guest))
            }))
            .call(request.clone().select("guests"));
        let inputs = NixValue::builtin("fromJSON").call(
            NixValue::builtin("readFile").call(build.file("generated/evaluation-inputs.json")),
        );
        let record = nix_record! {
            "schema": "airlock.evaluation-seed.v1",
            "profile": request.clone().select("profile"),
            "inputs": inputs,
            "guests": guests,
            "release": request.select("release").to_text(),
        };
        build
            .pkgs("x86_64-linux".into())
            .select("writeText")
            .call("airlock-evaluation-seed.json")
            .call(NixValue::builtin("toJSON").call(record))
    })
}
