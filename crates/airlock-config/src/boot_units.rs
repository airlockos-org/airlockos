//! Attach the verified startup check to the NixOS toplevel for each host and Linux guest.

use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::{ContextualModule, ModuleBody, ModuleContext},
};

/// Build against the final unit directory, after NixOS has resolved module overrides.
/// system.checks requires this derivation to succeed without installing its tools on the machine.
fn check(context: &ModuleContext, workspace: &Workspace, policy: NixValue) -> NixValue {
    let policy = context
        .pkgs
        .clone()
        .select("writeText")
        .call("airlock-boot-unit-policy.json")
        .call(NixValue::builtin("toJSON").call(policy));
    // The offline systemd manager needs a writable /run/systemd, even for verify.
    // Expose only the immutable store and disposable runtime directories.
    let command = context.pkgs.clone().select("runCommand").call("airlock-boot-unit-check").call(nix_record! {
        "checker": Application::Cli.build(&context.pkgs, workspace).as_expression(),
        "wrapper": context.pkgs.clone().select("bubblewrap"),
        "systemd": context.config.clone().select("systemd.package"),
        "units": context.config.clone().select_segments(["environment","etc","systemd/system","source"]),
        "policy": policy,
    }).call(r#"
        "$wrapper/bin/bwrap" --unshare-pid --ro-bind /nix/store /nix/store \
          --dev /dev --proc /proc --dir /etc --tmpfs /tmp --tmpfs /run \
          "$checker/bin/airlock" check-boot-units "$systemd/bin/systemd-analyze" "$units" "$policy"
        touch "$out"
    "#);
    nix_record! { "system": nix_record! { "checks": NixValue::list([command]) } }
}

/// Select required milestones from host policy independently of the emitted service edges.
pub(crate) fn host(context: &ModuleContext, workspace: &Workspace) -> NixValue {
    let setting = |name| context.config.clone().select("airlock").select(name);
    // The deployment module can be omitted when the dom0 module is used on its own.
    let deployment = context
        .lib
        .clone()
        .select("attrByPath")
        .call(NixValue::list([
            "airlock".into(),
            "machineDeployment".into(),
            "enable".into(),
        ]))
        .call(false)
        .call(context.config.clone());
    check(
        context,
        workspace,
        nix_record! {
            "kind": "host",
            "setup": setting("qubes.setupConfigOnBoot.enable"),
            "deployment": deployment,
            "supervised": setting("bootSupervisor.enable"),
            "desktop": setting("guiGpu.enable").and(setting("guiGpu.startOnBoot")),
            "input": setting("inputProxy.sender.enable"),
            "network": setting("qubes.startNetworkProvidersOnBoot.enable"),
            "deferred": setting("qubes.deferredSetupConfigOnBoot.enable"),
        },
    )
}

/// Select provider obligations from the requested machine role before guest modules are merged.
pub(crate) fn guest(workspace: &Workspace, role: NixValue) -> NixValue {
    ContextualModule::new(|context| {
        let gui = context.config.clone().select("airlock.sysGuiGuest");
        let desktop = gui
            .clone()
            .select("enable")
            .and(gui.clone().select("physicalDesktopOnBoot"))
            .and(gui.select("displayMode").equals("hybrid").equals(false));
        ModuleBody::new(check(
            &context,
            workspace,
            nix_record! {
                "kind": "guest",
                "provider": crate::vm::network_provider(role.clone()),
                "desktop": desktop,
                "input": context.config.clone().select("airlock.inputProxy.receiver.enable"),
            },
        ))
        .key("airlock.vm.boot-unit-check")
    })
    .into_expression()
}
