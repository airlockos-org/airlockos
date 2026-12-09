//! Check each declared machine-control caller and the physical input sender against installed artifacts.

use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::ModuleContext,
};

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
        "$checker/bin/airlock" check-qrexec-routes "$hostEtc/etc" "$python/bin/python3" "${args[@]}"
        touch "$out"
    "#);
    nix_record! { "system": nix_record! { "checks": context.lib.clone().select("optional")
    .call(enabled.or(qubes).or(deployment)).call(check) } }
}
