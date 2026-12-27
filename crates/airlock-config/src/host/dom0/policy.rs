//! Install the desktop RPCs and compile settings permissions from the selected machine.

use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::ModuleContext,
};

/// Install desktop services independently of the settings-read policy.
pub(super) fn gui(context: &ModuleContext) -> NixValue {
    context
        .pkgs
        .clone()
        .select("writeTextDir")
        .call("etc/qubes/policy.d/50-airlock-sys-gui.policy")
        .call(include_str!("gui.policy"))
}

/// The same immutable declarations are installed for conformance checking and compiled for Qubes.
pub(super) fn settings(context: &ModuleContext, workspace: &Workspace) -> NixValue {
    let cfg = context.config.clone().select("airlock");
    let qubes = cfg.clone().select("qubes");
    let domains = qubes.clone().select("domains");
    let default_gui = qubes
        .select("prefs")
        .attr_or("default_guivm", NixValue::null());
    let assignments = context
        .lib
        .clone()
        .select("mapAttrs")
        .call(NixValue::function(|_| {
            NixValue::function(|domain| {
                let gui = domain
                    .attr_or("prefs", nix_record! {})
                    .attr_or("guivm", default_gui.clone());
                NixValue::if_else(gui.clone().equals(""), NixValue::null(), gui)
            })
        }))
        .call(domains.clone());
    let clips = context
        .config
        .clone()
        .select("environment.etc")
        .attr_or("airlock/clipboards.json", nix_record! {})
        .attr_or("text", "[]");
    let contract = context.pkgs.clone().select("writeText").call("airlock-settings-reads.json")
        .call(NixValue::builtin("toJSON").call(nix_record! {
            "domains": assignments,
            "gui": NixValue::if_else(cfg.clone().select("dom0.gui.enable").and(domains.has_attr("sys-gui")), "sys-gui", NixValue::null()),
            "clipboards": NixValue::builtin("fromJSON").call(clips),
            "grants": cfg.select("dom0.settingsReads"),
        }));
    let package = context.pkgs.clone().select("runCommand").call("airlock-settings-policy")
        .call(nix_record! {
            "compiler": Application::Cli.build(&context.pkgs, workspace).as_expression(),
            "contract": contract.clone(),
        }).call(r#"
            mkdir -p "$out/etc/qubes/policy.d"
            "$compiler/bin/airlock-internal" render settings-policy "$contract" > "$out/etc/qubes/policy.d/07-airlock-settings.policy"
        "#);
    nix_record! {
        "environment": nix_record! { "etc": nix_record! { "airlock/settings-reads.json": nix_record! { "source": contract } } },
        "virtualisation": nix_record! { "qubes": nix_record! { "packages": NixValue::list([package]) } },
    }
}
