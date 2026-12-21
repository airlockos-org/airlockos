//! The image installer partitions the staged store under exclusive ownership.
//! Before deleting any ordinary objects it must independently enumerate both
//! directories. Only the exact, unchanged discard list can cross this boundary.

use vstd::prelude::*;

verus! {

/// Complete equality of two ordered inventories, including every basename.
pub open spec fn exact(expected: Seq<String>, observed: Seq<String>) -> bool {
    expected.len() == observed.len() && forall|i:int| 0 <= i < expected.len()
        ==> #[trigger] expected[i]@ == observed[i]@
}

fn agrees(expected: &[String], observed: &[String]) -> (ok: bool)
    ensures ok == exact(expected@, observed@),
{
    if expected.len() != observed.len() { return false; }
    let mut i = 0;
    while i < expected.len()
        invariant 0 <= i <= expected.len(), expected.len() == observed.len(),
            forall|j:int| 0 <= j < i ==> #[trigger] expected[j]@ == observed[j]@,
        decreases expected.len() - i,
    {
        if expected[i] != observed[i] { return false; }
        i += 1;
    }
    true
}

/// One-use permission to remove only the staged entries observed after
/// preserving the complete nonempty recovery closure.
pub struct Cleanup {
    // Previously classified ordinary entries and Nix staging metadata.
    entries: Vec<String>,
}

impl View for Cleanup {
    type V = Seq<String>;

    closed spec fn view(&self) -> Self::V { self.entries@ }
}

impl Cleanup {
    /// Inputs are sorted directory basenames. The filesystem adapter checks
    /// membership and builds disjoint recovery and discard lists before moving.
    pub fn check(required: &[String], recovered: &[String], planned: Vec<String>, remaining: &[String]) -> (out: Option<Self>)
        ensures out.is_some() == (required.len() > 0 && exact(required@, recovered@)
            && exact(planned@, remaining@)),
            out.is_some() ==> out.unwrap()@ == planned@,
    {
        if required.is_empty() || !agrees(required, recovered) || !agrees(&planned, remaining) {
            return None;
        }
        Some(Self { entries: planned })
    }

    /// Consume the authorization without granting access to any later additions.
    pub fn entries(self) -> (out: Vec<String>)
        ensures out@ == self@,
    {
        self.entries
    }
}

} // verus!
