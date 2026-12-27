//! Attach the verified startup check to the NixOS toplevel for each host and Linux guest.

pub(crate) mod initrd;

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
    name: NixValue,
    systemd: NixValue,
    units: NixValue,
    policy: NixValue,
    bin: NixValue,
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
            "guestBin": bin,
        })
        .call(
            r#"
        args=()
        if [ -n "$guestBin" ]; then args+=(--guest-bin "$guestBin"); fi
        "$wrapper/bin/bwrap" --unshare-pid --ro-bind /nix/store /nix/store \
          --dev /dev --proc /proc --dir /etc --tmpfs /tmp --tmpfs /run \
          "$checker/bin/airlock-internal" check boot-units "$systemd/bin/systemd-analyze" "$units" "$policy" "${args[@]}"
        touch "$out"
    "#,
        )
}

/// Check the units being assembled by this NixOS module without depending on its own toplevel.
fn local_check(
    context: &ModuleContext,
    workspace: &Workspace,
    policy: NixValue,
    bin: NixValue,
) -> NixValue {
    check(
        context,
        workspace,
        "airlock-boot-unit-check".into(),
        context.config.clone().select("systemd.package"),
        nix_text!(
            "{etc}/etc/systemd/system",
            etc = context.config.clone().select("system.build.etc")
        )
        .into(),
        policy,
        bin,
    )
}

/// Inspect the unit tree and systemd version of the exact guest selected by dom0.
fn selected_check(
    context: &ModuleContext,
    workspace: &Workspace,
    name: NixValue,
    system: NixValue,
    policy: NixValue,
) -> NixValue {
    check(
        context,
        workspace,
        name,
        nix_text!("{system}/systemd", system = system.clone()).into(),
        nix_text!("{system}/etc/systemd/system", system = system.clone()).into(),
        policy,
        nix_text!("{system}/sw/bin", system = system).into(),
    )
}

/// Identify the two roles for which dom0 requires an active build store.
fn is_worker(role: NixValue) -> NixValue {
    role.clone()
        .equals(WorkerRole::Controller.identity())
        .or(role.equals(WorkerRole::Development.identity()))
}

/// Translate dom0's readiness requirements without consulting the guest's service settings.
pub(crate) fn selected_policy(airlock: NixValue, name: NixValue, domain: NixValue) -> NixValue {
    let gui = airlock.clone().select("guiGpu");
    let desktop = name
        .clone()
        .equals("sys-gui")
        .and(gui.clone().select("enable"))
        .and(gui.select("startOnBoot"));
    let sender = airlock.select("inputProxy.sender");
    let role = domain
        .clone()
        .attr_or("features", nix_record! {})
        .attr_or("airlock-role", NixValue::null());
    let provider = domain
        .attr_or("prefs", nix_record! {})
        .attr_or("provides_network", false)
        .equals(true);
    let worker = NixValue::if_else(
        is_worker(role.clone()),
        NixValue::if_else(
            name.clone().equals(role.clone()),
            role,
            NixValue::builtin("throw").call(nix_text!(
                "Airlock build worker role must match the VM name {name}",
                name = name.clone()
            )),
        ),
        NixValue::null(),
    );
    nix_record! {
        "kind": "guest", "worker": worker, "provider": provider, "desktop": desktop,
        "input": sender.clone().select("enable").and(sender.select("target").equals(name)),
    }
}

/// Inspect the exact Linux systems selected by dom0, including prebuilt guest systems.
fn selected_checks(context: &ModuleContext, workspace: &Workspace) -> NixValue {
    let airlock = context.config.clone().select("airlock");
    let checks = context
        .lib
        .clone()
        .select("mapAttrsToList")
        .call(NixValue::function(|name| {
            NixValue::function(|domain| {
                let linux = domain
                    .clone()
                    .attr_or("backend", nix_record! {})
                    .attr_or("type", "")
                    .equals("nix-closure");
                let policy = selected_policy(airlock.clone(), name.clone(), domain.clone());
                let label = NixValue::if_else(
                    policy.clone().select("desktop"),
                    "airlock-sys-gui-login-check",
                    NixValue::if_else(
                        policy.clone().select("worker").equals(NixValue::null()),
                        "airlock-selected-guest-check",
                        "airlock-worker-store-check",
                    ),
                );
                let requires_linux = policy.clone().select("desktop").or(policy
                    .clone()
                    .select("worker")
                    .equals(NixValue::null())
                    .equals(false));
                let check = selected_check(
                    context,
                    workspace,
                    label,
                    domain.select("backend.system.source"),
                    policy,
                );
                NixValue::if_else(
                    linux,
                    NixValue::list([check]),
                    NixValue::if_else(
                        requires_linux,
                        NixValue::builtin("throw").call(nix_text!(
                            "Airlock startup requires a Linux system for {name}",
                            name = name.clone()
                        )),
                        NixValue::list([]),
                    ),
                )
            })
        }))
        .call(airlock.select("qubes.domains"));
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
        "".into(),
    );
    let has_gui = NixValue::builtin("hasAttr")
        .call("sys-gui")
        .call(setting("qubes.domains"));
    nix_record! {
        "assertions": NixValue::list([nix_record! {
            "assertion": desktop.equals(false).or(has_gui),
            "message": "Physical desktop startup requires a sys-gui domain.",
        }]),
        "system": nix_record! { "checks": NixValue::concat_lists([NixValue::list([dom0]), selected_checks(context, workspace)]) },
    }
}

/// Select storage and network obligations from the requested machine role before guest modules are merged.
pub(crate) fn guest(workspace: &Workspace, role: NixValue) -> NixValue {
    ContextualModule::with_arguments(["specialArgs"], |context| {
        let gui = context.config.clone().select("airlock.sysGuiGuest");
        let desktop = gui
            .clone()
            .select("enable")
            .and(gui.clone().select("physicalDesktopOnBoot"))
            .and(gui.select("displayMode").equals("hybrid").equals(false));
        let policy = nix_record! {
            "kind": "guest", "provider": crate::vm::network_provider(role.clone()),
            "worker": NixValue::if_else(is_worker(role.clone()), role.clone(), NixValue::null()),
            "desktop": desktop, "input": context.config.clone().select("airlock.inputProxy.receiver.enable"),
        };
        let bin: NixValue = nix_text!("{profile}/bin", profile=context.config.clone().select("system.path")).into();
        let local = local_check(&context, workspace, policy.clone(), bin.clone());
        let expected = context.argument::<NixValue>("specialArgs").attr_or("airlockStartupRequirement", NixValue::null());
        let additional = context.lib.clone().select("optional")
            .call(expected.clone().equals(NixValue::null()).equals(false).and(expected.clone().equals(policy).equals(false)))
            .call(local_check(&context, workspace, expected, bin));
        ModuleBody::new(nix_record! { "system": nix_record! { "checks": NixValue::concat_lists([NixValue::list([local]), additional]) } })
            .key("airlock.vm.boot-unit-check")
    }).into_expression()
}
