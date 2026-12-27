//! Compose personal application changes from the installed machine's evaluated
//! host and guests. Only the store coordinate of an affected domain may change.
use super::Build;
use airlock_build::{store::store_path, vm::Images};
use rusix::{
    interop::{
        NixExpression,
        raw::{NixRepresentation, NixValue},
    },
    nix_record, nix_text,
};

/// Use one runtime system identity for both paths. A derivation context and
/// a direct store context otherwise give closureInfo different output names
/// for identical inventories. Only component builds cross this realization
/// boundary. Ordinary system evaluation and image module discovery stay lazy.
pub(super) fn canonical_guest(build: &Build, entry: NixValue) -> NixValue {
    let system = entry.clone().select("configuration.config.system.build");
    let top = system.clone().select("toplevel").to_text();
    let runtime = NixValue::builtin("seq")
        .call(NixValue::builtin("readDir").call(top.clone()))
        .call(NixValue::builtin("unsafeDiscardStringContext").call(top));
    let normalized = entry.clone().merge_attrs(nix_record! {
        "storeArtifact": inventory(build, entry.clone().select("domain.backend"),
            entry.clone().select("storeArtifactName"), runtime, system.clone().select("airlockApplicationRoots")),
    });
    let linux = entry
        .clone()
        .attr_or("backendType", "nix-closure")
        .equals("nix-closure");
    NixValue::if_else(
        linux.and(system.has_attr("airlockApplicationRoots")),
        normalized,
        entry,
    )
}

fn guest_packages(build: &Build) -> NixValue {
    build
        .shared
        .clone()
        .select("builders")
        .call("x86_64-linux")
        .select("pkgs")
}

fn inventory(
    build: &Build,
    backend: NixValue,
    name: NixValue,
    system: NixValue,
    applications: NixValue,
) -> NixValue {
    let pkgs = guest_packages(build);
    Images {
        pkgs: &pkgs,
        workspace: &build.workspace,
    }
    .boot_manifest(
        name,
        NixValue::list([store_path(system)]),
        applications,
        backend.clone().select("store.device"),
        backend.select("store.mountpoint"),
    )
    .as_expression()
}

fn store(build: &Build, name: NixValue, backend: &NixValue) -> NixValue {
    guest_packages(build).bind(|pkgs| {
        // Evaluate the actual assignment in the reviewed module. This keeps
        // package selection and name resolution in Nix even for a cache hit.
        let module: NixValue = nix_text!(
            "{source}/vms/{name}.nix",
            source = build.source.clone(),
            name = name.clone()
        )
        .into();
        let packages = NixValue::if_else(
            NixValue::builtin("pathExists").call(module.clone()),
            NixValue::builtin("import")
                .call(module)
                .call(nix_record! {"pkgs":pkgs.clone()})
                .attr_or("airlock", nix_record! {})
                .attr_or("applications", NixValue::list([])),
            NixValue::list([]),
        );
        let packages = crate::topology::normalize::require(
            NixValue::builtin("all")
                .call(build.lib.clone().select("types.package.check"))
                .call(packages.clone()),
            "Invalid personal application list.",
            packages,
        );
        let profile = crate::vm::application_profile(&pkgs, packages);
        inventory(
            build,
            backend.clone(),
            nix_text!("airlock-domain-{name}-store-closure", name = name).into(),
            backend.clone().select("system.source"),
            NixValue::list([profile]),
        )
        .to_text()
    })
}

/// Bind the previous release as an input, never as an output or a new parent
/// generation. Nix scans the new JSON for exactly the runtime paths it names.
pub(super) fn applications(build: &Build, request: NixValue) -> NixValue {
    let pkgs = build.pkgs("x86_64-linux".into());
    let baseline = request.clone().select("baseline");
    let release = store_path(baseline.clone().select("release"));
    let retain = |value| {
        NixValue::builtin("appendContext")
            .call(value)
            .call(NixValue::builtin("getContext").call(release.clone()))
    };
    let manifest = baseline.clone().select("manifest");
    let identity = super::super::source_identity(&build.inputs.clone().select("self"));
    let manifest = manifest.clone().merge_attrs(nix_record! {
        "host":retain(manifest.select("host")),
        "revision":identity.clone().select("revision"),
        "timestamp":identity.select("timestamp"),
        "lockHash":NixValue::builtin("hashFile").call("sha256").call(build.file("flake.lock")),
    });
    let topology = baseline.clone().select("topology");
    let changes = baseline.clone().select("applications");
    let domains = NixValue::builtin("mapAttrs")
        .call(NixValue::function(|name| {
            NixValue::function(|domain| {
                let backend = domain.clone().select("backend");
                let system = backend.clone().select("system");
                // The host transport links Hermit images directly. Giving those
                // links the complete release context would pull in all VM payloads.
                let source = system.clone().select("source");
                let source = NixValue::if_else(
                    backend.clone().select("type").equals("hermit"),
                    store_path(source.clone()),
                    retain(source),
                );
                let system = system.merge_attrs(nix_record! { "source": source });
                let original = backend
                    .clone()
                    .merge_attrs(nix_record! { "system": system });
                let updated = original.clone().merge_attrs(nix_record! {
                    "store": backend.clone().select("store").merge_attrs(nix_record! {
                        "source": store(build, name.clone(), &backend),
                    }),
                });
                let changed = NixValue::builtin("elem")
                    .call(name.clone())
                    .call(changes.clone());
                domain.merge_attrs(nix_record! {
                    "backend": NixValue::if_else(changed, updated, original),
                })
            })
        }))
        .call(topology.clone().select("domains"));
    let roots = pkgs
        .clone()
        .select("writeText")
        .call("airlock-machine-root-artifacts.json")
        .call(NixValue::builtin("toJSON").call(baseline.select("roots")));
    crate::release::packages(
        &pkgs,
        manifest,
        topology.merge_attrs(nix_record! {"domains":domains}),
        roots,
        request.select("evidence"),
    )
    .select("release")
}
