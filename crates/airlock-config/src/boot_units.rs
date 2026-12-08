//! Attach the verified startup check to the NixOS toplevel for each host and Linux guest.

use crate::vm::WorkerRole;
use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record, nix_text,
    nixos::{ContextualModule, ModuleBody, ModuleContext},
};

/// Build against the final unit directory, after NixOS has resolved module overrides.
/// system.checks requires this derivation to succeed without installing its tools on the machine.
fn check(
    context: &ModuleContext,
    workspace: &Workspace,
    name: &str,
    systemd: NixValue,
    units: NixValue,
    policy: NixValue,
) -> NixValue {
    let policy = context
        .pkgs
        .clone()
        .select("writeText")
        .call("airlock-boot-unit-policy.json")
        .call(NixValue::builtin("toJSON").call(policy));
    // The offline systemd manager needs a writable /run/systemd, even for verify.
    // Expose only the immutable store and disposable runtime directories.
    context
        .pkgs
        .clone()
        .select("runCommand")
        .call(name)
        .call(nix_record! {
            "checker": Application::Cli.build(&context.pkgs, workspace).as_expression(),
            "wrapper": context.pkgs.clone().select("bubblewrap"),
            "systemd": systemd,
            "units": units,
            "policy": policy,
        })
        .call(
            r#"
        "$wrapper/bin/bwrap" --unshare-pid --ro-bind /nix/store /nix/store \
          --dev /dev --proc /proc --dir /etc --tmpfs /tmp --tmpfs /run \
          "$checker/bin/airlock" check-boot-units "$systemd/bin/systemd-analyze" "$units" "$policy"
        touch "$out"
    "#,
        )
}

/// Check the units being assembled by this NixOS module without depending on its own toplevel.
fn local_check(context: &ModuleContext, workspace: &Workspace, policy: NixValue) -> NixValue {
    check(
        context,
        workspace,
        "airlock-boot-unit-check",
        context.config.clone().select("systemd.package"),
        context
            .config
            .clone()
            .select_segments(["environment", "etc", "systemd/system", "source"]),
        policy,
    )
}

/// Inspect the unit tree and systemd version of the exact guest selected by dom0.
fn selected_check(
    context: &ModuleContext,
    workspace: &Workspace,
    name: &str,
    system: NixValue,
    policy: NixValue,
) -> NixValue {
    check(
        context,
        workspace,
        name,
        nix_text!("{system}/systemd", system = system.clone()).into(),
        nix_text!("{system}/etc/systemd/system", system = system).into(),
        policy,
    )
}

/// Identify the two roles for which dom0 requires an active build store.
fn is_worker(role: NixValue) -> NixValue {
    role.clone()
        .equals(WorkerRole::Controller.identity())
        .or(role.equals(WorkerRole::Development.identity()))
}

/// Match dom0's readiness requirement even when the machine selects a prebuilt guest.
fn worker_checks(context: &ModuleContext, workspace: &Workspace) -> NixValue {
    let checks = context
        .lib
        .clone()
        .select("mapAttrsToList")
        .call(NixValue::function(|name| {
            NixValue::function(|domain| {
                let role = domain
                    .clone()
                    .select("features")
                    .attr_or("airlock-role", NixValue::null());
                let check = selected_check(
                    context,
                    workspace,
                    "airlock-worker-store-check",
                    domain.select("backend.system.source"),
                    nix_record! { "kind": "guest", "worker": role.clone(),
                    "input": false, "desktop": false, "provider": false },
                );
                context
                    .lib
                    .clone()
                    .select("optional")
                    .call(is_worker(role.clone()))
                    .call(NixValue::if_else(
                        name.clone().equals(role),
                        check,
                        NixValue::builtin("throw").call(nix_text!(
                            "Airlock build worker role must match the VM name {name}",
                            name = name.clone()
                        )),
                    ))
            })
        }))
        .call(context.config.clone().select("airlock.qubes.domains"));
    NixValue::builtin("concatLists").call(checks)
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
    let desktop = crate::host::physical_desktop_on_boot(context);
    let input = setting("inputProxy.sender.enable");
    let dom0 = local_check(
        context,
        workspace,
        nix_record! {
            "kind": "host",
            "setup": setting("qubes.setupConfigOnBoot.enable"),
            "deployment": deployment,
            "supervised": setting("bootSupervisor.enable"),
            "desktop": desktop.clone(),
            "input": input.clone(),
            "network": setting("qubes.startNetworkProvidersOnBoot.enable"),
            "deferred": setting("qubes.deferredSetupConfigOnBoot.enable"),
        },
    );

    // Dom0 waits for sys-gui's login even if a guest override disables its own desktop policy.
    let gui = setting("qubes.domains.sys-gui.backend.system.source");
    let login = selected_check(
        context,
        workspace,
        "airlock-sys-gui-login-check",
        gui,
        nix_record! {
            "kind": "guest", "provider": false, "desktop": true,
            "input": input.and(setting("inputProxy.sender.target").equals("sys-gui")),
        },
    );
    let required_login = context
        .lib
        .clone()
        .select("optional")
        .call(desktop)
        .call(login);
    nix_record! { "system": nix_record! { "checks": NixValue::concat_lists([NixValue::list([dom0]), required_login, worker_checks(context, workspace)]) } }
}

/// Select storage and network obligations from the requested machine role before guest modules are merged.
pub(crate) fn guest(workspace: &Workspace, role: NixValue) -> NixValue {
    ContextualModule::new(|context| {
        let gui = context.config.clone().select("airlock.sysGuiGuest");
        let desktop = gui
            .clone()
            .select("enable")
            .and(gui.clone().select("physicalDesktopOnBoot"))
            .and(gui.select("displayMode").equals("hybrid").equals(false));
        let units = local_check(
            &context,
            workspace,
            nix_record! {
                "kind": "guest",
                "provider": crate::vm::network_provider(role.clone()),
                "worker": NixValue::if_else(is_worker(role.clone()), role.clone(), NixValue::null()),
                "desktop": desktop,
                "input": context.config.clone().select("airlock.inputProxy.receiver.enable"),
            },
        );
        ModuleBody::new(nix_record! { "system": nix_record! { "checks": NixValue::list([units]) } })
            .key("airlock.vm.boot-unit-check")
    })
    .into_expression()
}
