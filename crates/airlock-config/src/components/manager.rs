//! Run the Qubes domains widget with a separate statistics subscription for every managed VM.

use rusix::{
    interop::raw::NixValue,
    nix_record, nix_text,
    nixos::{ModuleBody, NixosModule},
};

/// Use Qubes' per-VM statistics call. Its dom0 call would expose every VM in a single stream.
pub(crate) fn widget(targets: Vec<String>) -> NixosModule {
    NixosModule::with_arguments([] as [&str; 0], move |ctx| {
        let package = ctx
            .pkgs
            .clone()
            .select("python3.pkgs.qubes-desktop-linux-manager");
        let helper = ctx
            .pkgs
            .clone()
            .select("writeText")
            .call("airlock-managed-stats.py")
            .call(include_str!("managed-stats.py"));
        let scoped = package.override_attrs(NixValue::function(|old| nix_record! {
            "postPatch": NixValue::concat_text([old.attr_or("postPatch", ""), nix_text!(r#"
                cp {helper} qui/tray/airlock_stats.py
                substituteInPlace qui/tray/domains.py \
                  --replace-fail 'asyncio.ensure_future(stats_dispatcher.listen_for_events()),' \
                    'asyncio.ensure_future(listen_for_managed_stats(qapp, dispatcher, app.update_stats)),'
                sed -i '/^def main():/i from qui.tray.airlock_stats import listen_for_managed_stats\n' qui/tray/domains.py
            "#, helper = helper.clone()).into()]),
        }));
        ModuleBody::new(nix_record! {
            "environment": nix_record! { "etc": nix_record! { "airlock/manager-targets": nix_record! { "text": targets.join("\n") } } },
            "systemd": nix_record! { "user": nix_record! { "services": nix_record! {
                "qubes-widget@qui-domains": nix_record! {
                    "description": "Qubes domains widget",
                    "serviceConfig": nix_record! {
                        "ExecStart": nix_text!("{scoped}/bin/widget-wrapper {scoped}/bin/qui-domains", scoped = scoped),
                        "Restart": "on-failure",
                        "RestartSec": 1_i64,
                    },
                },
            } } },
        })
    })
}
