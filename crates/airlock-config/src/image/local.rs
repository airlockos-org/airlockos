//! Boot the QEMU carrier from the same host and guest pool used by reviewed releases.

use super::{store, usb};
use airlock_build::{Application, Workspace};
use rusix::{
    interop::NixExpression,
    interop::raw::{NixRepresentation, NixValue},
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody},
};

/// Seed the normal Qubes database and guest storage before the first nested boot.
pub(crate) fn module(workspace: &Workspace, prepared: NixValue) -> NixValue {
    ContextualModule::with_arguments(["modulesPath"], |context| {
        let unified = store::unified(&context.pkgs, workspace, &context.config, prepared.clone());
        let settings = unified.bind(|unified| {
            let runtime = store::runtime(
                &context.pkgs,
                workspace,
                store::boot_topology(&context.config),
                unified.clone(),
            );
            let native = Application::Dom0.build(&context.pkgs, workspace).as_expression();
            let image = usb::disk_builder(&context).call(
                usb::disk_arguments(&context, "nixos").merge_attrs(nix_record! { "copyChannel": false }),
            );
            let (install, ownership) = usb::installation(&context, &native, &unified, &runtime, crate::host::recovery::Carrier::Qemu);
            let image = context.lib.clone().select("overrideDerivation").call(image)
                .call(NixValue::function(|old| {
                    let command = old.clone().select("buildCommand");
                    let mounted = "mount $rootDisk $mountPoint";
                    let unmount = "umount -R /mnt";
                    let activate = "-- /nix/var/nix/profiles/system/bin/switch-to-configuration boot";
                    let valid = [mounted, unmount, activate].into_iter().fold(true.into(), |valid: NixValue, hook| {
                        valid.and(context.lib.clone().select("hasInfix").call(hook).call(command.clone()))
                    });
                    let command = NixValue::builtin("replaceStrings")
                        .call(NixValue::list([mounted.into(), unmount.into(), activate.into()]))
                        .call(NixValue::list([
                            NixValue::concat_text([mounted.into(), "\n".into(), install]),
                            NixValue::concat_text([ownership, "\n".into(), unmount.into()]),
                            "-- env NIX_REMOTE=local NIX_CONFIG='store = local' /nix/var/nix/profiles/system/bin/switch-to-configuration boot".into(),
                        ]))
                        .call(command);
                    NixValue::if_else(valid, nix_record! {
                        "buildCommand": command,
                        "preVM": NixValue::concat_text([
                            nix_text!("{check}\n", check = unified.clone().select("checkCommand")).into(),
                            old.select("preVM"),
                        ]),
                    }, NixValue::builtin("throw").call("Upstream disk assembly no longer exposes the checked runtime installation hooks."))
                }));

            let settings = nix_record! {
                "system": nix_record! {
                    "build": nix_record! {
                        "image": context.lib.clone().select("mkForce").call(image),
                        "localPreparedRuntime": runtime,
                    },
                },
            };
            context.lib.clone().select("mkMerge").call(NixValue::list([
                settings, usb::prepared_configuration(&context, workspace, prepared),
            ]))
        });
        ModuleBody::new(settings)
            .key("airlock.image.local")
    }).into_expression()
}
