//! Check the effective startup transaction returned by the target systemd. A hard boot
//! prerequisite must both pull the provider into the transaction and wait for it.

pub mod policy;

use crate::graph::{Edge, Graph};
use vstd::prelude::*;

verus! {

/// Membership in a directed dependency relation.
pub open spec fn contains(edges: Seq<Edge>, gate: Edge) -> bool {
    exists|i: int| 0 <= i < edges.len() && #[trigger] edges[i] == gate
}

fn has_edge(edges: &[Edge], gate: Edge) -> (found: bool)
    ensures found == contains(edges@, gate),
{
    let mut i = 0;
    while i < edges.len()
        invariant i <= edges.len(), forall|j: int| 0 <= j < i ==> #[trigger] edges@[j] != gate,
        decreases edges.len() - i,
    {
        if edges[i].dependent == gate.dependent && edges[i].dependency == gate.dependency {
            assert(edges@[i as int] == gate);
            return true;
        }
        i += 1;
    }
    false
}

/// Setup may deliberately stop a daemon during offline storage reconciliation.
/// Require its initial startup and reject dependencies that would stop setup too.
pub fn restartable(after: &[Edge], wants: &[Edge], hard: &[Edge], gate: Edge) -> (ok: bool)
    ensures ok == (contains(after@, gate) && contains(wants@, gate) && !contains(hard@, gate)),
{
    has_edge(after, gate) && has_edge(wants, gate) && !has_edge(hard, gate)
}

/// Explain which property of the effective boot transaction failed.
#[derive(Debug)]
pub enum Denial {
    /// An ordering edge refers to a job outside the transaction.
    Invalid,
    /// No ordering satisfies every dependency.
    Cycle,
    /// This policy entry lacks a hard dependency or its corresponding ordering constraint.
    Gate(usize),
}

/// Accept only a full dependency-first permutation with every policy gate represented in both relations.
pub fn check(count: usize, after: Vec<Edge>, hard: &[Edge], gates: &[Edge]) -> (result: Result<Vec<usize>, Denial>)
    ensures result.is_ok() ==> crate::graph::full_order(crate::graph::GraphState { count, edges: after@ }, result.unwrap()@),
        result.is_ok() ==> forall|i: int| 0 <= i < gates.len() ==>
            contains(after@, #[trigger] gates@[i]) && contains(hard@, gates@[i]),
{
    let mut i = 0;
    while i < gates.len()
        invariant i <= gates.len(), forall|j: int| 0 <= j < i ==>
            contains(after@, #[trigger] gates@[j]) && contains(hard@, gates@[j]),
        decreases gates.len() - i,
    {
        if !has_edge(after.as_slice(), gates[i]) || !has_edge(hard, gates[i]) { return Err(Denial::Gate(i)); }
        i += 1;
    }

    let Some(graph) = Graph::new(count, after) else { return Err(Denial::Invalid); };
    match graph.order() {
        Some(order) => Ok(order),
        None => Err(Denial::Cycle),
    }
}

}
