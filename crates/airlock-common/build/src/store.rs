//! Cache immutable package serialization and common EROFS indexes at Nix derivation boundaries.
//! Closure discovery is confined to image preparation: reading a closureInfo list realizes that input first.

use crate::{Application, Workspace};
use rusix::{
    interop::{
        NixExpression, Package,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
};

/// Detach a guest topology while retaining only its natively derived host requirements.
/// The caller supplies its existing guest-handoff check. The separate requirement output keeps
/// Nix references to kernels and executables; Linux root and shared-store payloads remain detached.
pub fn detached_boot_topology(
    pkgs: &NixValue,
    native: &NixValue,
    topology: NixValue,
    handoff: NixValue,
) -> NixValue {
    pkgs.clone().select("runCommand").call("airlock-usb-prepared-topology.json").call(nix_record! {
        "__structuredAttrs": true,
        "outputs": NixValue::list(["out".into(), "requirements".into()]),
        "unsafeDiscardReferences": nix_record! { "out": true },
    }).call(nix_text!(r#"
        {handoff}
        {native}/bin/airlock-dom0-service storage image boot-requirements {topology} > "$requirements"
        cp {topology} "$out"
    "#, handoff = handoff, native = native.clone(), topology = topology))
}

/// Build the format-only tool from an independently locked source root.
/// Application manifests, lockfile, feature graph and authoring code never enter this derivation.
pub(crate) fn packer(pkgs: &NixValue, workspace: &Workspace) -> Package {
    let independent = Workspace::new(workspace.file("tooling/airlock-store-packer"));
    Package::from_expression(crate::crate_graph::package(
        pkgs,
        &independent,
        crate::crate_graph::Build {
            member: None,
            features: &["default"],
            binaries: &["airlock-store-packer"],
            attributes: nix_record! {
                "pname": "airlock-store-packer", "doCheck": false,
                "meta": nix_record! {
                    "description": "Canonical immutable package fragment packing",
                    "mainProgram": "airlock-store-packer",
                    "license": pkgs.clone().select("lib.licenses.mit"),
                    "platforms": pkgs.clone().select("lib.platforms.linux"),
                },
            },
        },
    ))
}

/// Restore a known realized store root's dependency context without copying or renaming its contents.
pub fn store_path(path: NixValue) -> NixValue {
    NixValue::builtin("appendContext").call(path.clone()).call(
        NixValue::builtin("listToAttrs").call(NixValue::list([nix_record! {
            "name": path,
            "value": nix_record! { "path": true },
        }])),
    )
}

/// Write a derivation-aware JSON input; embedded artifact paths retain their build dependencies.
fn json(pkgs: &NixValue, name: &str, value: NixValue) -> NixValue {
    pkgs.clone()
        .select("writeText")
        .call(name)
        .call(NixValue::builtin("toJSON").call(value))
}

/// Cache one fragment per exact Nix package, with no dependency on dom0, guest names or the Airlock revision.
fn fragment(pkgs: &NixValue, tool: &NixValue, logical: NixValue) -> NixValue {
    let source = store_path(logical.clone());
    pkgs.clone()
        .select("runCommand")
        .call(nix_text!(
            "airlock-store-fragment-{name}",
            name = NixValue::builtin("baseNameOf").call(logical.clone()),
        ))
        .call(nix_record! {
            "__structuredAttrs": true,
            // Store paths inside tar bytes are image data, not roots of the assembler's Nix closure.
            "unsafeDiscardReferences": nix_record! { "out": true },
            "nativeBuildInputs": NixValue::list([pkgs.clone().select("gnutar")]),
        })
        .call(nix_text!(
            r#"
        exec {tool}/bin/airlock-store-packer fragment {logical} {source} "$out"
    "#,
            tool = tool.clone(),
            logical = pkgs.clone().select("lib.escapeShellArg").call(logical),
            source = source,
        ))
}

/// Index only the selected fragments; the consuming pool's placement is absent from these inputs.
fn index(pkgs: &NixValue, tool: &NixValue, fragments: NixValue) -> NixValue {
    let manifest = json(pkgs, "airlock-store-index-inputs.json", fragments);
    pkgs.clone()
        .select("runCommand")
        .call("airlock-store-index")
        .call(nix_record! {
            "__structuredAttrs": true,
            "unsafeDiscardReferences": nix_record! { "out": true },
        })
        .call(nix_text!(
            r#"
            exec {tool}/bin/airlock-store-cache index {manifest} "$out" {erofs}/bin/mkfs.erofs
        "#,
            tool = tool.clone(),
            manifest = manifest,
            erofs = pkgs.clone().select("erofs-utils"),
        ))
}

/// Realize the placement decision once, then drop the planner's dependency context.
/// Each segment gets only its own ordered fragment derivations as payload inputs.
fn segments(
    pkgs: &NixValue,
    tool: &NixValue,
    native: &NixValue,
    builder: &NixValue,
    paths: NixValue,
    fragments: NixValue,
) -> NixValue {
    let plan = pkgs
        .clone()
        .select("runCommand")
        .call("airlock-store-segment-plan.json")
        .call(nix_record! {
            "__structuredAttrs": true,
            "unsafeDiscardReferences": nix_record! { "out": true },
        })
        .call(nix_text!(
            r#"
            exec {native}/bin/airlock-dom0-service storage image plan-segments \
              {fragments} {paths} {builder}/registration > "$out"
        "#,
            native = native.clone(),
            fragments = json(pkgs, "airlock-store-fragments.json", fragments.clone()),
            paths = json(pkgs, "airlock-store-closures.json", paths),
            builder = builder.clone(),
        ));
    let groups = NixValue::builtin("fromJSON").call(
        NixValue::builtin("unsafeDiscardStringContext")
            .call(NixValue::builtin("readFile").call(plan)),
    );
    NixValue::builtin("map")
        .call(NixValue::function(|members| {
            let selected = NixValue::builtin("map")
                .call(NixValue::function(|path| {
                    NixValue::list([
                        path.clone(),
                        NixValue::builtin("getAttr")
                            .call(path)
                            .call(fragments.clone()),
                    ])
                }))
                .call(members.clone());
            let blob = pkgs
                .clone()
                .select("runCommand")
                .call("airlock-store-segment")
                .call(nix_record! {
                    "__structuredAttrs": true,
                    "unsafeDiscardReferences": nix_record! { "out": true },
                })
                .call(nix_text!(
                    r#"
                exec {tool}/bin/airlock-store-segment {input} "$out"
            "#,
                    tool = tool.clone(),
                    input = json(pkgs, "airlock-store-segment-inputs.json", selected),
                ));
            nix_record! { "members": members, "blob": blob.to_text() }
        }))
        .call(groups)
}

/// Cache the initial guest pool in independent segments. The builder must include all runtime
/// closures and provide their complete Nix registration for dependency-aware placement.
pub fn guest_image_cache(
    pkgs: &NixValue,
    workspace: &Workspace,
    runtime: NixValue,
    builder: NixValue,
) -> NixValue {
    let closures = NixValue::concat_lists([runtime, NixValue::list([builder.clone()])]);
    cache(pkgs, workspace, closures, Some(builder))
}

/// Build a cache manifest for complete closureInfo-style inputs containing sorted `store-paths` files.
///
/// Each package's fragment depends on its source, GNU tar and the packing executable only.
/// Each index depends on its complete fragment set and the patched EROFS tool. Nix can therefore
/// reuse both across image builds even when the consuming dom0 service or VM identity changes.
/// Resolving the package list realizes the supplied closures during image evaluation; callers
/// must keep this out of normal machine evaluation and live deployment paths.
pub fn image_cache(pkgs: &NixValue, workspace: &Workspace, closures: NixValue) -> NixValue {
    cache(pkgs, workspace, closures, None)
}

fn cache(
    pkgs: &NixValue,
    workspace: &Workspace,
    closures: NixValue,
    builder: Option<NixValue>,
) -> NixValue {
    // A caller can supply an import expression. Bind it outside the generated
    // callbacks so Nix shares one package set across thousands of fragments.
    pkgs.clone()
        .bind(|pkgs| cache_manifest(&pkgs, workspace, closures, builder))
}

fn cache_manifest(
    pkgs: &NixValue,
    workspace: &Workspace,
    closures: NixValue,
    builder: Option<NixValue>,
) -> NixValue {
    let lib = pkgs.clone().select("lib");
    let indexer = Application::StoreCache
        .build(pkgs, workspace)
        .as_expression();
    let packer = Application::StorePacker
        .build(pkgs, workspace)
        .as_expression();
    let path_sets = NixValue::builtin("map")
        .call(NixValue::function(|closure| {
            let paths = lib
                .clone()
                .select("filter")
                .call(NixValue::function(|path| !path.equals("")))
                .call(
                    lib.clone().select("splitString").call("\n").call(
                        NixValue::builtin("readFile")
                            .call(nix_text!("{closure}/store-paths", closure = closure)),
                    ),
                );
            // A closure manifest must not become every fragment's dependency. Restore
            // each package's own store context only at its serialization boundary.
            NixValue::builtin("map")
                .call(NixValue::builtin("unsafeDiscardStringContext"))
                .call(paths)
        }))
        .call(closures);
    path_sets.bind(|path_sets| {
        let paths = lib
            .clone()
            .select("unique")
            .call(NixValue::builtin("concatLists").call(path_sets.clone()));
        let fragments = lib
            .clone()
            .select("genAttrs")
            .call(paths)
            .call(NixValue::function(|path| fragment(pkgs, &packer, path)));

        fragments.bind(|fragments| {
            let indexes = NixValue::builtin("map")
                .call(NixValue::function(|paths| {
                    let selected =
                        lib.clone()
                            .select("genAttrs")
                            .call(paths)
                            .call(NixValue::function(|path| {
                                NixValue::builtin("getAttr")
                                    .call(path)
                                    .call(fragments.clone())
                            }));
                    index(pkgs, &indexer, selected)
                }))
                .call(path_sets.clone());

            let manifest = if let Some(builder) = &builder {
                let native = Application::Dom0.build(pkgs, workspace).as_expression();
                let segmenter = Application::StoreSegment.build(pkgs, workspace).as_expression();
                nix_record! {
                    "schema": "airlock.image-cache.v2",
                    "segments": segments(pkgs, &segmenter, &native, builder, path_sets, fragments.clone()),
                    "fragments": fragments,
                    "indexes": indexes,
                }
            } else {
                nix_record! {
                    "schema": "airlock.image-cache.v1",
                    "fragments": fragments,
                    "indexes": indexes,
                }
            };

            json(pkgs, "airlock-image-cache.json", manifest)
        })
    })
}
