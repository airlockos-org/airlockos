//! Check dom0's early store handoff using the packaged unit tree and systemd's fstab generator.

use airlock_build::{Application, Workspace};
use rusix::{
    interop::raw::{NixRepresentation, NixValue},
    nix_record,
    nixos::{ContextualModule, ModuleBody},
};

/// Normal and independent recovery modules each install their own unconditional check.
pub(crate) fn module(workspace: &Workspace, recovery: bool) -> NixValue {
    ContextualModule::new(|ctx| {
        let initrd = ctx.config.clone().select("boot.initrd.systemd");
        let selected = initrd.clone().select_segments(["contents", "/etc/systemd/system"]);
        let units = selected.clone().select("source");
        let present = NixValue::builtin("any").call(NixValue::function(|entry| {
            entry.clone().select("enable").and(entry.clone().select("source").equals(units.clone()))
                .and(entry.select("target").equals("/etc/systemd/system"))
        })).call(initrd.clone().select("storePaths"));
        let suppressed = NixValue::builtin("elem").call(units.clone().to_text()).call(initrd.clone().select("suppressedStorePaths"));
        let modern = ctx.config.clone().select("system.nixos-init.enable");
        let store = if recovery { "sysroot-nix-store.mount" } else { "airlock-host-store.service" };
        let gate = NixValue::list([store.into()]);
        let root = ctx.lib.clone().select("mkIf").call(modern.clone()).call(nix_record! {
            "after": gate.clone(), "requires": gate,
        });
        let policy = ctx.pkgs.clone().select("writeText").call("airlock-initrd-policy.json")
            .call(NixValue::builtin("toJSON").call(nix_record! {
                "kind": "initrd", "recovery": recovery,
                "find_closure": modern.equals(false),
            }));
        let check = ctx.pkgs.clone().select("runCommand").call("airlock-initrd-store-check")
            .call(nix_record! {
                "checker": Application::Cli.build(&ctx.pkgs, workspace).as_expression(),
                "wrapper": ctx.pkgs.clone().select("bubblewrap"),
                "shell": ctx.pkgs.clone().select("runtimeShell"),
                "systemd": initrd.clone().select("package"),
                "units": units,
                "policy": policy,
                "fstab": initrd.clone().select("managerEnvironment.SYSTEMD_SYSROOT_FSTAB"),
                "cmdline": NixValue::join_text(" ", ctx.config.clone().select("boot.kernelParams")),
            }).call(r#"
            "$wrapper/bin/bwrap" --unshare-pid --ro-bind /nix/store /nix/store \
              --proc /proc --dev /dev --tmpfs /tmp --tmpfs /run --dir /etc --dir /sysroot \
              --ro-bind /dev/null /etc/initrd-release --chdir / \
              --dir /run/early --dir /run/generated --dir /run/late \
              --setenv SYSTEMD_IN_INITRD 1 --setenv SYSTEMD_PROC_CMDLINE "$cmdline" \
              --setenv SYSTEMD_SYSROOT_FSTAB "$fstab" "$shell" -eu -c '
                "$systemd/lib/systemd/system-generators/systemd-fstab-generator" /run/generated /run/early /run/late
                exec "$checker/bin/airlock-internal" check boot-units "$systemd/bin/systemd-analyze" "/run/early:$units:/run/generated:/run/late" "$policy"
              '
            touch "$out"
        "#);
        ModuleBody::new(nix_record! {
            "boot": nix_record! { "initrd": nix_record! { "systemd": nix_record! { "targets": nix_record! { "initrd": root } } } },
            "assertions": NixValue::list([nix_record! {
                "assertion": initrd.select("enable").and(present).and(suppressed.equals(false)),
                "message": "Airlock dom0 requires the checked systemd unit tree in its initrd.",
            }]),
            "system": nix_record! { "checks": NixValue::list([check]) },
        }).key("airlock.dom0.initrd-store-check")
    }).into_expression()
}
