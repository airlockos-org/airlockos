//! Linux service requirements for each declared network role and NetVM connection.

use vstd::prelude::*;

verus! {

/// Network capability assigned to the VM by the machine author.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), derive(serde::Deserialize))]
#[cfg_attr(all(feature = "wire", not(verus_keep_ghost)), serde(rename_all = "kebab-case"))]
pub enum Role {
    /// A VM which may consume a NetVM connection.
    Guest,
    /// Linux VM responsible for the physical network device.
    Driver,
    /// Linux VM which forwards and filters downstream traffic.
    LinuxFirewall,
    /// Native firewall whose executable is validated separately.
    HermitFirewall,
}

/// Installed systemd service inspected by both machine and Linux guest builds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Template instantiated when a virtual uplink appears.
    UplinkTemplate,
    /// Starts the guest's configured virtual uplink.
    Uplink,
    /// Xen backend for downstream virtual network interfaces.
    XenDriver,
    /// Sets up Qubes forwarding.
    Forwarding,
    /// Applies downstream firewall policy.
    Firewall,
    /// Installs the baseline packet filter.
    Iptables,
    /// Protects the forwarding interface against spoofing.
    Antispoof,
    /// Publishes the service markers that enable forwarding.
    Sysinit,
    /// Configures physical network interfaces in the driver VM.
    NetworkManager,
}

/// Preserve earlier requirements while adding one conditional service.
fn require(units: &mut Vec<Service>, needed: bool, service: Service)
    ensures forall|s: Service| #[trigger] final(units)@.contains(s) ==
        (old(units)@.contains(s) || (needed && s == service)),
{
    broadcast use vstd::seq_lib::lemma_seq_contains_after_push;
    if needed { units.push(service); }
}

impl Role {
    /// Services needed by the declared role, independently of the guest's own service settings.
    pub open spec fn requires_service(self, uplink: bool, service: Service) -> bool {
        match service {
            Service::UplinkTemplate | Service::Uplink => uplink && self != Role::HermitFirewall,
            Service::NetworkManager => self == Role::Driver,
            _ => self == Role::Driver || self == Role::LinuxFirewall,
        }
    }

    /// Enumerate every service the build must inspect for this VM.
    pub fn services(self, uplink: bool) -> (units: Vec<Service>)
        ensures forall|s: Service| #[trigger] units@.contains(s) == self.requires_service(uplink, s),
    {
        let mut units = Vec::new();
        let provider = matches!(self, Role::Driver | Role::LinuxFirewall);
        let connected = uplink && !matches!(self, Role::HermitFirewall);
        require(&mut units, provider, Service::XenDriver);
        require(&mut units, provider, Service::Forwarding);
        require(&mut units, provider, Service::Firewall);
        require(&mut units, provider, Service::Iptables);
        require(&mut units, provider, Service::Antispoof);
        require(&mut units, provider, Service::Sysinit);
        require(&mut units, matches!(self, Role::Driver), Service::NetworkManager);
        require(&mut units, connected, Service::UplinkTemplate);
        require(&mut units, connected, Service::Uplink);
        units
    }
}

}

impl Service {
    /// Unit basename and boot target. The hotplug template is installed without a target link.
    pub fn installation(self) -> (&'static str, Option<&'static str>) {
        match self {
            Self::UplinkTemplate => ("qubes-network-uplink@", None),
            Self::Uplink => ("qubes-network-uplink", Some("multi-user")),
            Self::XenDriver => ("xendriverdomain", Some("multi-user")),
            Self::Forwarding => ("qubes-network", Some("multi-user")),
            Self::Firewall => ("qubes-firewall", Some("multi-user")),
            Self::Iptables => ("qubes-iptables", Some("network-pre")),
            Self::Antispoof => ("qubes-antispoof", Some("network-pre")),
            Self::Sysinit => ("qubes-sysinit", Some("sysinit")),
            Self::NetworkManager => ("NetworkManager", Some("multi-user")),
        }
    }
}
