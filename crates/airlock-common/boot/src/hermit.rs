//! A boot command can be added only to a complete, unambiguous PVH configuration.
//! The adapter checks placement and values before counting each XML element.

use super::application::Application;
use vstd::prelude::*;

verus! {

/// Counts of validated elements, independent of their order in upstream XML.
#[derive(Default)]
pub struct Elements {
    /// Xen root domain.
    pub domain: usize,
    /// Operating system container.
    pub os: usize,
    /// Authenticated executable.
    pub kernel: usize,
    /// x86_64 PVH type.
    pub pvh: usize,
    /// Declared memory.
    pub memory: usize,
    /// Current memory.
    pub current: usize,
    /// Single static CPU.
    pub cpu: usize,
    /// Scratch disk.
    pub disk: usize,
    /// Physical disk driver.
    pub driver: usize,
    /// Encrypted volatile disk source.
    pub source: usize,
    /// Fixed scratch target.
    pub target: usize,
    /// Upstream block script.
    pub block_script: usize,
    /// Upstream Ethernet interface.
    pub interface: usize,
    /// Captured MAC address.
    pub mac: usize,
    /// Upstream domain identity.
    pub backend: usize,
    /// Qubes routing script.
    pub vif_script: usize,
    /// Assigned IPv4 address.
    pub ipv4: usize,
    /// Assigned IPv6 address.
    pub ipv6: usize,
}

impl Elements {
    /// Require each mandatory element exactly once. Only clipboard can have scratch,
    /// and only a network provider can have a vif or a captured IPv6 address.
    pub fn complete(&self, app: Application, scratch: bool, ipv6: bool) -> (ok: bool)
        ensures ok == (
            self.domain == 1 && self.os == 1 && self.kernel == 1 && self.pvh == 1
            && self.memory == 1 && self.current == 1 && self.cpu == 1
            && (if scratch {
                !app.provider() && self.disk == 1 && self.driver == 1 && self.source == 1
                    && self.target == 1 && self.block_script == 1
            } else {
                self.disk == 0 && self.driver == 0 && self.source == 0
                    && self.target == 0 && self.block_script == 0
            })
            && (if app.provider() {
                self.interface == 1 && self.mac == 1 && self.backend == 1
                    && self.vif_script == 1 && self.ipv4 == 1
                    && (if ipv6 { self.ipv6 == 1 } else { self.ipv6 == 0 })
            } else {
                !ipv6 && self.interface == 0 && self.mac == 0 && self.backend == 0
                    && self.vif_script == 0 && self.ipv4 == 0 && self.ipv6 == 0
            })),
    {
        let network = app.networking();
        let disks: usize = if scratch { 1 } else { 0 };
        let vifs: usize = if network { 1 } else { 0 };
        let addresses: usize = if ipv6 { 1 } else { 0 };
        (!scratch || !network) && (!ipv6 || network)
            && self.domain == 1 && self.os == 1 && self.kernel == 1 && self.pvh == 1
            && self.memory == 1 && self.current == 1 && self.cpu == 1
            && self.disk == disks && self.driver == disks && self.source == disks
            && self.target == disks && self.block_script == disks
            && self.interface == vifs && self.mac == vifs && self.backend == vifs
            && self.vif_script == vifs && self.ipv4 == vifs
            && self.ipv6 == addresses
    }
}

}
