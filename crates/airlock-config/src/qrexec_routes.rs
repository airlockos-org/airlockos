//! Check each declared machine-control caller and the physical input sender against installed artifacts.

use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::{ContextualModule, ModuleBody, ModuleContext},
};

/// Pass dom0's startup and input requirements to the guest-only deployment entry point.
/// This is a lazy module argument. It contributes no dom0 artifact to the guest system.
pub(crate) fn for_deployment(guest: NixValue, airlock: NixValue, name: NixValue) -> NixValue {
    let domains = airlock.clone().select("qubes.domains");
    let domain = NixValue::builtin("getAttr")
        .call(name.clone())
        .call(domains.clone());
    let policy = NixValue::if_else(
        NixValue::builtin("hasAttr")
            .call(name.clone())
            .call(domains),
        crate::boot_units::selected_policy(airlock.clone(), name, domain),
        NixValue::null(),
    );
    let sender = airlock.select("inputProxy.sender");
    let target = NixValue::if_else(
        sender.clone().select("enable"),
        sender.select("target"),
        NixValue::null(),
    );
    guest.select("extendModules").call(nix_record! {
        "specialArgs": nix_record! { "airlockPhysicalInputTarget": target, "airlockStartupRequirement": policy },
    })
}

/// Check the merged /etc without taking a dependency on the toplevel that requires this check.
pub(crate) fn guest(workspace: &Workspace, name: NixValue) -> NixValue {
    ContextualModule::with_arguments(["specialArgs"], |context| {
        let receiver = context
            .config
            .clone()
            .select("airlock.inputProxy.receiver.enable");
        let selected = context
            .argument::<NixValue>("specialArgs")
            .attr_or("airlockPhysicalInputTarget", NixValue::null())
            .equals(name);
        let check = context
            .pkgs
            .clone()
            .select("runCommand")
            .call("airlock-input-route-check")
            .call(nix_record! {
                "checker": Application::Cli.build(&context.pkgs, workspace).as_expression(),
                "guestEtc": context.config.clone().select("system.build.etc"),
            })
            .call(
                r#"
            "$checker/bin/airlock-internal" check input-routes "$guestEtc/etc"
            touch "$out"
        "#,
            );
        ModuleBody::new(nix_record! { "system": nix_record! {
            "checks": context.lib.select("optional").call(receiver.or(selected)).call(check),
        }})
        .key("airlock.vm.input-route-check")
    })
    .into_expression()
}

pub(crate) fn host(context: &ModuleContext, workspace: &Workspace) -> NixValue {
    let domains = context.config.clone().select("airlock.qubes.domains");
    let qubes = context.config.clone().select("airlock.qubes.enable");
    let deployment = context
        .config
        .clone()
        .select("airlock")
        .attr_or("machineDeployment", nix_record! {})
        .attr_or("enable", false);
    let sender = context.config.clone().select("airlock.inputProxy.sender");
    let enabled = sender.clone().select("enable");
    let target = sender.select("target");
    let guest = NixValue::builtin("getAttr")
        .call(target.clone())
        .call(domains.clone());
    // Retain selected systems even if the installed topology has discarded Nix string context.
    let linux = context
        .lib
        .clone()
        .select("filterAttrs")
        .call(NixValue::function(|_| {
            NixValue::function(|domain| {
                context
                    .lib
                    .clone()
                    .select("attrByPath")
                    .call(NixValue::list(["backend".into(), "type".into()]))
                    .call(NixValue::null())
                    .call(domain)
                    .equals("nix-closure")
            })
        }))
        .call(domains);
    let systems = context
        .lib
        .clone()
        .select("mapAttrsToList")
        .call(NixValue::function(|_| {
            NixValue::function(|domain| domain.select("backend.system.source"))
        }))
        .call(linux);
    let check = context.pkgs.clone().select("runCommand").call("airlock-qrexec-route-check").call(nix_record! {
        "checker": Application::Cli.build(&context.pkgs, workspace).as_expression(),
        "python": context.pkgs.clone().select("python3.withPackages").call(NixValue::function(|pkgs| NixValue::list([pkgs.select("qubes-core-qrexec")]))),
        "guestSystems": systems,
        "hostEtc": context.config.clone().select("system.build.etc"),
        "deployment": deployment.clone(),
        "inputTarget": NixValue::if_else(enabled.clone(), target, ""),
        "inputSystem": NixValue::if_else(enabled.clone(), guest.select("backend.system.source"), ""),
    }).call(r#"
        args=()
        if [ -n "$deployment" ]; then args+=(--deployment); fi
        if [ -n "$inputTarget" ]; then args+=(--input-target "$inputTarget" --input-system "$inputSystem"); fi
        "$checker/bin/airlock-internal" check qrexec-routes "$hostEtc/etc" "$python/bin/python3" "${args[@]}"
        touch "$out"
    "#);
    nix_record! { "system": nix_record! { "checks": context.lib.clone().select("optional")
    .call(enabled.or(qubes).or(deployment)).call(check) } }
}
