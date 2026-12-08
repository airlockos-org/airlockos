//! Check that following the installed NetVM edges takes a VM through its declared
//! providers to a working network-driver configuration within the finite inventory.

use vstd::prelude::*;

/// Qubes service switch published by dom0 for Linux guest forwarding.
pub const FORWARDING_FLAG: &str = "qubes-network";

/// Guest directory where Qubes materializes dom0's enabled service switches.
pub const SERVICE_MARKERS: &str = "/run/qubes-service";

/// Path tested by the guest forwarding unit for the switch enabled by dom0.
pub fn forwarding_marker() -> String {
    format!("{SERVICE_MARKERS}/{FORWARDING_FLAG}")
}

verus! {

/// One machine guest, indexed in the same identity table for both configurations.
pub struct Node {
    /// NetVM selected by the machine author, absent for drivers and isolated VMs.
    pub intended: Option<usize>,
    /// Effective NetVM in the installed topology after resolving inheritance.
    pub installed: Option<usize>,
    /// This guest is declared as a PCI network driver.
    pub driver: bool,
    /// This guest has the provider capability and its required guest configuration.
    pub forwarding: bool,
}

/// A path to the declared driver consists solely of matching edges to forwarding providers.
pub open spec fn reaches(nodes: Seq<Node>, i: int, fuel: nat) -> bool
    decreases fuel,
{
    &&& fuel > 0 && 0 <= i < nodes.len()
    &&& nodes[i].installed == nodes[i].intended
    &&& match nodes[i].installed {
        None => nodes[i].driver && nodes[i].forwarding,
        Some(p) => !nodes[i].driver && p < nodes.len() && nodes[p as int].forwarding
            && reaches(nodes, p as int, (fuel - 1) as nat),
    }
}

/// The first unsatisfied requirement along a route, retaining indices for diagnostics.
#[derive(Debug)]
pub enum Failure {
    /// No terminal driver was reached within the machine's guest count.
    Cycle,
    /// A selected guest is outside the inventory.
    Missing,
    /// Installed and intended NetVM differ on this guest.
    Edge(usize),
    /// The end of the route is not a configured network driver.
    Terminal(usize),
    /// The downstream guest needs a provider which cannot forward.
    Forwarding(usize, usize),
}

/// Walk at most one hop per guest. Success proves the entire route reaches its driver.
pub fn check(nodes: &[Node], start: usize) -> (result: Result<(), Failure>)
    ensures result.is_ok() == reaches(nodes@, start as int, nodes.len() as nat),
{
    let mut i = start;
    let mut fuel = nodes.len();
    while fuel > 0
        invariant reaches(nodes@, start as int, nodes.len() as nat) == reaches(nodes@, i as int, fuel as nat),
        decreases fuel,
    {
        reveal_with_fuel(reaches, 2);
        if i >= nodes.len() { return Err(Failure::Missing); }
        let node = &nodes[i];
        if node.installed != node.intended { return Err(Failure::Edge(i)); }
        match node.installed {
            None => return if node.driver && node.forwarding { Ok(()) } else { Err(Failure::Terminal(i)) },
            Some(p) => {
                if node.driver { return Err(Failure::Edge(i)); }
                if p >= nodes.len() { return Err(Failure::Missing); }
                if !nodes[p].forwarding { return Err(Failure::Forwarding(i, p)); }
                i = p;
            },
        }
        fuel -= 1;
    }
    reveal_with_fuel(reaches, 1);
    Err(Failure::Cycle)
}

}
