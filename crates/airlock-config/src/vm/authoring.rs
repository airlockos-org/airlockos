//! Supply the admitted Rust toolchain and dependency vendor tree to machine-authoring VMs.

use airlock_build::Workspace;
use airlock_nix_core::flake_lock::ApplicationBindingSchema;
use rusix::{
    interop::{NixPath, raw::NixValue},
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody},
};

/// Keep authoring offline and reproducible without provisioning tools in quick tests or on dom0.
pub(super) fn module(machine: &NixPath, workspace: &Workspace) -> NixValue {
    ContextualModule::new(|context| {
        let lock = NixValue::builtin("fromJSON").call(
            NixValue::builtin("readFile").call(machine.join_relative("flake.lock").unwrap()),
        );
        let root = NixValue::builtin("getAttr").call(lock.clone().select("root")).call(lock.clone().select("nodes"));
        let locked_applications = NixValue::builtin("getAttr")
            .call(root.select("inputs.airlock-apps"))
            .call(lock.select("nodes"))
            .select("locked");
        let role = context.config.clone().select("airlock.qubeGuest.role");
        let disposable = role.clone().equals("offline-worker");
        let enabled = NixValue::builtin("elem").call(role.clone()).call(NixValue::list([
            "sys-ctrl".into(),
            "usr-assistant".into(),
            "sys-config-vault".into(),
            "sys-config-staging".into(),
            "sys-config-validator".into(),
        ]));
        let manifest = machine.join_relative("Cargo.toml").unwrap();
        let machine_compiler = NixValue::builtin("pathExists").call(manifest.clone()).and(
            NixValue::builtin("fromTOML")
                .call(NixValue::builtin("readFile").call(manifest))
                .select("package.name").equals("airlock-machine-config"),
        );
        let bindings = context.lib.clone().select("optionalAttrs").call(machine_compiler.clone()).call(nix_record! {
            "airlock/authoring/applications.json": nix_record! {
                "text": NixValue::builtin("toJSON").call(nix_record! {
                    "schema": ApplicationBindingSchema::V1.as_str(),
                    "locked": locked_applications,
                    "applications": workspace.root(),
                }),
            },
        }).merge_attrs(context.lib.clone().select("optionalAttrs").call(role.equals("sys-ctrl").or(disposable.clone()).and(machine_compiler)).call(nix_record! {
            "airlock/authoring/compiler": nix_record! {
                "source": compiler(&context.pkgs, workspace, machine),
            },
        }));
        let settings = nix_record! {
            "environment": nix_record! {
                "systemPackages": NixValue::concat_lists([NixValue::list(
                    ["cargo", "rustc", "stdenv.cc", "pkg-config", "gitMinimal", "gnumake"]
                        .map(|name| context.pkgs.clone().select(name)),
                ), NixValue::list([airlock_build::crate_graph::generator(&context.pkgs)])]),
                "variables": nix_record! {
                    "AIRLOCK_CRATE2NIX": nix_text!("{generator}/bin/crate2nix", generator = airlock_build::crate_graph::generator(&context.pkgs)),
                },
                "etc": (nix_record! {
                    "airlock/authoring/vendor": nix_record! {
                        "source": dependencies(&context.pkgs, &workspace.root()),
                    },
                    "airlock/authoring/packer-vendor": nix_record! {
                        "source": packer_dependencies(&context.pkgs, &workspace.root()),
                    },
                    // Offline authoring/recovery needs the complete application source,
                    // not only the crates used by this VM's installed executables.
                    // The installed binding below must continue identifying that exact tree.
                    "airlock/config-inputs/airlock-apps": nix_record! {
                        "source": workspace.root(),
                    },
                }).merge_attrs(bindings.clone()),
            },
        };
        // The application trial accepts only the image compiler's pinned inputs.
        // Do not expose the development toolchain or vendor directories.
        let trial = nix_record! { "environment": nix_record! { "etc": bindings } };
        ModuleBody::new(context.lib.clone().select("mkMerge").call(NixValue::list([context.lib.clone().select("mkIf").call(enabled).call(settings), context.lib.select("mkIf").call(disposable).call(trial)])))
            .key("airlock.vm.authoring")
    })
    .into_expression()
}

/// Compile the installed machine during image/release construction, before its first user request.
/// This is a build-time executable and source receipt; no build cache is imported from usr-assistant.
pub(crate) fn compiler(pkgs: &NixValue, workspace: &Workspace, machine: &NixPath) -> NixValue {
    // Flake self paths can be context-free strings. Capture an actual store input for the sandbox.
    let captured = machine
        .join_relative("generated/machine-compiler-source")
        .unwrap();
    let source = NixValue::builtin("path").call(nix_record! {
        "path": NixValue::if_else(NixValue::builtin("pathExists").call(captured.clone()), captured, machine.clone()),
        "name": "airlock-machine-compiler-source",
    });
    let applications = NixValue::builtin("path").call(nix_record! {
        "path": workspace.root(), "name": "airlock-machine-compiler-apps",
    });
    pkgs.clone().select("runCommand").call("airlock-installed-machine-compiler")
        .call(nix_record! {
            "nativeBuildInputs": NixValue::list(["cargo", "rustc", "stdenv.cc"].map(|name| pkgs.clone().select(name))),
            "AIRLOCK_ADMITTED_APPS": workspace.root(),
        })
        .call(nix_text!(r#"
            cp -r {source} source
            chmod -R u+w source
            cd source
            export CARGO_HOME="$TMPDIR/cargo"
            mkdir -p "$CARGO_HOME"
            cargo_args=(
              --config 'patch.crates-io.airlock-config.path="{apps}/airlock-config"'
              --config 'source.airlock-admitted.directory="{vendor}"'
            )
            cargo "${{cargo_args[@]}}" build --release --locked --offline
            cargo "${{cargo_args[@]}}" metadata --locked --offline --no-deps --format-version 1 > "$TMPDIR/metadata.json"
            target/release/airlock-machine-config package-compiler "$out" "$TMPDIR/metadata.json"
        "#, source = source, apps = applications, vendor = dependencies(pkgs, &workspace.root())))
}

/// Vendor the pinned application workspace dependencies for machine and candidate compilation.
pub(crate) fn dependencies(pkgs: &NixValue, applications: &NixPath) -> NixValue {
    let registry = pkgs
        .clone()
        .select("rustPlatform.importCargoLock")
        .call(Workspace::new(applications.clone()).cargo_lock());
    pkgs.clone().select("symlinkJoin").call(nix_record! {
        "name": "airlock-authoring-vendor",
        "paths": NixValue::list([registry,
            applications.join_relative("airlock-git-crates").unwrap().snapshot().into()]),
        "postBuild": nix_text!(r#"
            rm "$out/Cargo.lock"
            ln -s {lock} "$out/Cargo.lock"
        "#, lock = applications.join_relative("Cargo.lock").unwrap().snapshot()),
    })
}

/// Keep the store packer's independent lock and vendor tree outside application dependency churn.
pub(crate) fn packer_dependencies(pkgs: &NixValue, applications: &NixPath) -> NixValue {
    pkgs.clone().select("rustPlatform.importCargoLock").call(nix_record! {
        "lockFile": applications.join_relative("tooling/airlock-store-packer/Cargo.lock").unwrap().snapshot(),
    })
}
