//! Bind authored NetVM choices to the installed topology and selected provider systems.

use crate::model::{GuestBackend, MachineSnapshot, Role, VmSnapshot};
use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::{ContextualModule, ModuleBody},
};

/// Freeze the role and NetVM before applying user-owned NixOS modules.
fn contract(vm: &VmSnapshot) -> NixValue {
    let role = match (&vm.role, &vm.backend) {
        (Role::NetworkDriver { .. }, _) => "driver",
        (Role::Firewall { .. }, GuestBackend::Nixos) => "linux-firewall",
        (Role::Firewall { .. }, GuestBackend::Hermit { .. }) => "hermit-firewall",
        _ => "guest",
    };
    nix_record! {
        "role": role,
        "netvm": vm.role.uplink().map_or_else(NixValue::null, |name| name.as_str().into()),
    }
}

fn uses_network(vm: &VmSnapshot) -> bool {
    matches!(vm.role, Role::NetworkDriver { .. }) || vm.role.uplink().is_some()
}

/// Validate the merged guest /etc before packaging a networked Linux VM for deployment.
pub(crate) fn guest(vm: &VmSnapshot, inputs: &crate::inputs::args::Inputs) -> Option<NixValue> {
    if !uses_network(vm) || !matches!(vm.backend, GuestBackend::Nixos) {
        return None;
    }
    let workspace = Workspace::new(inputs.airlock_apps());
    Some(
        ContextualModule::new(|ctx| {
            let declaration = ctx
                .pkgs
                .clone()
                .select("writeText")
                .call("airlock-guest-network.json")
                .call(NixValue::builtin("toJSON").call(contract(vm)));
            let check = ctx
                .pkgs
                .clone()
                .select("runCommand")
                .call("airlock-network-service-check")
                .call(nix_record! {
                    "checker": Application::Cli.build(&ctx.pkgs, &workspace).as_expression(),
                    "guestEtc": ctx.config.clone().select("system.build.etc"),
                    "contract": declaration,
                })
                .call(
                    r#"
                "$checker/bin/airlock-internal" check network-services "$guestEtc/etc" "$contract"
                touch "$out"
            "#,
                );
            // The dedicated driver diagnosis profile starts NetworkManager manually.
            // This flag is a factory input, outside the editable guest configuration.
            let checks = if matches!(vm.role, Role::NetworkDriver { .. }) {
                ctx.lib
                    .select("optional")
                    .call(!inputs.network_debug())
                    .call(check)
            } else {
                NixValue::list([check])
            };
            ModuleBody::new(nix_record! { "system": nix_record! { "checks": checks } })
                .key("airlock.vm.network-service-check")
        })
        .into_expression(),
    )
}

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
            let name = vm.name.as_str();
            // Retain each connected system as a derivation input, even if the topology writer
            // deliberately strips string context from the deployed JSON.
            let system = if !uses_network(vm) { NixValue::null() } else {
                ctx.lib.clone().select("attrByPath").call(NixValue::list([
                    name.into(), "backend".into(), "system".into(), "source".into(),
                ])).call(NixValue::null()).call(domains.clone())
            };
            (name, contract(vm).merge_attrs(nix_record! { "system": system }))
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
            "$checker/bin/airlock-internal" check network-routes "$hostEtc/etc/airlock/qubes-topology.json" "$contract"
            touch "$out"
        "#);
        // Pin the build route in dom0's generation. It must never be inferred
        // from the controller's NetVM or the machine-wide default.
        let mut etc = nix_record! {};
        if let Some(host) = machine.host()
            && let Some(vm) = machine.vms().find(|vm| vm.name == host.controller)
            && let Role::Controller { worker_firewall, .. } = &vm.role
        {
            etc = nix_record! {
                "airlock/worker-firewall": nix_record! { "text": worker_firewall.as_str() },
            };
        }
        ModuleBody::new(nix_record! {
            "environment": nix_record! { "etc": etc },
            "system": nix_record! { "checks": NixValue::list([check]) },
        })
    }).into_expression()
}
