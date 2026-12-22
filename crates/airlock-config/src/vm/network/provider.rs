//! Render the firewall prerequisites and forwarding consumer as one ordered set.
use super::{ModuleContext, NixValue, Tools, nix_record, nix_text, once, strings};
use airlock_machine_planning::network_routes::forwarding_marker;

/// Airlock's Linux network-provider services in the packet forwarding startup sequence.
#[derive(Clone, Copy)]
enum ProviderService {
    /// Install the guest source-address filters.
    AntiSpoofing,
    /// Install the base firewall rules.
    BaseFirewall,
    /// Configure packet forwarding for downstream guests.
    Forwarding,
}

impl ProviderService {
    /// NixOS service attribute to which the unit definition belongs.
    fn service(self) -> &'static str {
        match self {
            Self::AntiSpoofing => "qubes-antispoof",
            Self::BaseFirewall => "qubes-iptables",
            Self::Forwarding => "qubes-network",
        }
    }

    /// Full systemd name used when one unit refers to another.
    fn unit(self) -> String {
        format!("{service}.service", service = self.service())
    }

    /// Require the prerequisite to start successfully before starting this consumer.
    fn requires_started(self, prerequisite: Self) -> StartedDependency {
        StartedDependency {
            consumer: self,
            prerequisite,
        }
    }
}

/// One declaration owns both systemd relationships and the service they apply to.
struct StartedDependency {
    /// Service whose startup depends on the prerequisite.
    consumer: ProviderService,
    /// Service that must start first.
    prerequisite: ProviderService,
}

impl StartedDependency {
    /// Render the hard dependency alongside any additional ordering-only relationships.
    fn render(self, also_after: &[&str], definition: NixValue) -> (&'static str, NixValue) {
        let unit = NixValue::from(self.prerequisite.unit());
        let after = NixValue::list(
            std::iter::once(unit.clone()).chain(also_after.iter().map(|name| (*name).into())),
        );
        (
            self.consumer.service(),
            definition.merge_attrs(nix_record! {
                "requires": NixValue::list([unit]),
                "after": after,
            }),
        )
    }
}

pub(super) fn units(
    context: &ModuleContext,
    tools: &Tools,
    path: &NixValue,
    agent: &NixValue,
) -> [(&'static str, NixValue); 3] {
    use ProviderService::{AntiSpoofing, BaseFirewall, Forwarding};
    let package = |name| context.pkgs.clone().select(name);
    [
        (AntiSpoofing.service(),
            nix_record! {
                "description": "Qubes anti-spoofing firewall rules",
                "before": strings(&["network-pre.target"]),
                "requiredBy": strings(&["network-pre.target"]),
                "path": NixValue::list([package("nftables")]),
                "serviceConfig": once(nix_record! {
                    "ExecStart": nix_text!(
                        "{nft}/bin/nft -f {agent}/etc/qubes/qubes-antispoof.nft",
                        nft = package("nftables"),
                        agent = agent.clone(),
                    ),
                }),
            },
        ),
        BaseFirewall.requires_started(AntiSpoofing).render(
            &[],
            nix_record! {
                "description": "Qubes base firewall settings",
                "before": strings(&["network-pre.target"]),
                "requiredBy": strings(&["network-pre.target"]),
                "path": path.clone(),
                "serviceConfig": once(nix_record! {
                    "ExecStart": tools.firewall.clone().to_text(),
                }),
            },
        ),
        Forwarding.requires_started(BaseFirewall).render(
            &["network-pre.target", "qubes-sysinit.service"],
            nix_record! {
                "description": "Qubes network forwarding setup",
                "wantedBy": strings(&["multi-user.target"]),
                "wants": NixValue::list([BaseFirewall.unit().into(), "qubes-sysinit.service".into()]),
                "before": strings(&["network.target"]),
                "path": path.clone(),
                "unitConfig": nix_record! {
                    "ConditionPathExists": forwarding_marker(),
                },
                "serviceConfig": once(nix_record! {
                    "ExecStart": nix_text!(
                        "{proxy}/bin/network-proxy-setup",
                        proxy = tools.proxy.clone(),
                    ),
                    "ExecStop": nix_text!(
                        "{agent}/lib/qubes/init/network-proxy-stop.sh",
                        agent = agent.clone(),
                    ),
                }),
            },
        ),
    ]
}
