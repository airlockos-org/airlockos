//! Bind authored NetVM choices to the installed topology and selected provider systems.

use crate::model::{GuestBackend, MachineSnapshot, Role};
use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::{ContextualModule, ModuleBody},
};

/// A scenario may select a subset of bootstrap guests before merging NixOS modules.
/// Preserve that inventory independently of later overrides to the installed domains.
pub(crate) fn module(
    machine: &MachineSnapshot,
    workspace: &Workspace,
    selected: Option<NixValue>,
) -> NixValue {
    ContextualModule::new(|ctx| {
        let domains = ctx.config.clone().select("airlock.qubes.domains");
        let required = NixValue::record(machine.vms().map(|vm| {
            let role = match (&vm.role, &vm.backend) {
                (Role::NetworkDriver { .. }, _) => "driver",
                (Role::Firewall { .. }, GuestBackend::Nixos) => "linux-firewall",
                (Role::Firewall { .. }, GuestBackend::Hermit { .. }) => "hermit-firewall",
                _ => "guest",
            };
            let name = vm.name.as_str();
            // Retain each connected system as a derivation input, even if the topology writer
            // deliberately strips string context from the deployed JSON.
            let system = if role == "guest" && vm.role.uplink().is_none() { NixValue::null() } else {
                ctx.lib.clone().select("attrByPath").call(NixValue::list([
                    name.into(), "backend".into(), "system".into(), "source".into(),
                ])).call(NixValue::null()).call(domains.clone())
            };
            (name, nix_record! {
                "role": role,
                "netvm": vm.role.uplink().map_or_else(NixValue::null, |name| name.as_str().into()),
                "system": system,
            })
        }));
        let required = selected.as_ref().map_or(required.clone(), |selection| {
            NixValue::builtin("intersectAttrs").call(selection.clone()).call(required)
        });
        let contract = ctx.pkgs.clone().select("writeText").call("airlock-network-routes.json")
            .call(NixValue::builtin("toJSON").call(required));
        let check = ctx.pkgs.clone().select("runCommand").call("airlock-network-route-check").call(nix_record! {
            "checker": Application::Cli.build(&ctx.pkgs, workspace).as_expression(),
            "hostEtc": ctx.config.clone().select("system.build.etc"),
            "contract": contract,
        }).call(r#"
            "$checker/bin/airlock" check-network-routes "$hostEtc/etc/airlock/qubes-topology.json" "$contract"
            touch "$out"
        "#);
        ModuleBody::new(nix_record! { "system": nix_record! { "checks": NixValue::list([check]) } })
    }).into_expression()
}
