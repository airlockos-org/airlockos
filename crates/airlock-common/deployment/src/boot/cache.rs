//! Decide which Qubes observations matter and when a scoped boot may skip setup.
//! XML decoding, filesystem observations and digest computation remain adapter duties.

use super::{
    DomainState, Reuse,
    artifacts::{self, Guest, Volume},
};
use crate::storage::root_import::{FEATURE, PENDING};
use vstd::prelude::*;

verus! {

/// How a saved feature contributes to the configuration snapshot.
pub enum Feature {
    /// An interrupted import must be repaired before producing a fingerprint.
    PendingRoot,
    /// A declared setting or a feature in a managed namespace.
    Include,
    /// An unrelated runtime feature.
    Ignore,
}

/// Feature namespace membership compares the entire UTF-8 prefix.
pub open spec fn prefix(key: Seq<char>, namespace: Seq<char>) -> bool {
    let bytes = vstd::utf8::encode_utf8(key);
    let start = vstd::utf8::encode_utf8(namespace);
    start.len() <= bytes.len()
        && forall|i: int| 0 <= i < start.len() ==> bytes[i] == start[i]
}

fn prefixed(key: &str, namespace: &str) -> (out: bool)
    ensures out == prefix(key@, namespace@),
{
    let bytes = key.as_bytes();
    let start = namespace.as_bytes();
    if bytes.len() < start.len() { return false; }
    let mut i = 0;
    while i < start.len()
        invariant 0 <= i <= start.len() <= bytes.len(),
            bytes@ == vstd::utf8::encode_utf8(key@), start@ == vstd::utf8::encode_utf8(namespace@),
            forall|j: int| 0 <= j < i ==> bytes[j] == start[j],
        decreases start.len() - i,
    {
        if bytes[i] != start[i] { return false; }
        i += 1;
    }
    true
}

/// Classify the start prohibition before filtering undeclared features.
pub fn feature(key: &str, value: &str, declared: bool) -> (out: Feature)
    ensures (out is PendingRoot) == (key@ == FEATURE@ && value@ == PENDING@),
        (out is Include) == (!(out is PendingRoot)
            && (declared || prefix(key@, "airlock-"@) || prefix(key@, "service."@))),
{
    if key == FEATURE && value == PENDING { Feature::PendingRoot }
    else if declared || prefixed(key, "airlock-") || prefixed(key, "service.") { Feature::Include }
    else { Feature::Ignore }
}

/// Only the GUI's unowned session layout can disappear from saved properties.
pub fn property(key: &str, owns_layout: bool) -> (keep: bool)
    ensures keep == (owns_layout || key@ != "keyboard_layout"@),
{ owns_layout || key != "keyboard_layout" }

/// Elide only a lazily created collection with exactly its class and no contents.
pub fn devices(attributes: usize, class: bool, children: usize, text: bool) -> (keep: bool)
    ensures !keep == (attributes == 1 && class && children == 0 && !text),
{ attributes != 1 || !class || children != 0 || text }

/// Linux needs all four declared volumes. A diskless guest may gain only one
/// volatile volume whose encrypted scratch attributes the adapter checked.
pub fn volumes(guest: &Guest, names: &[String], scratch_matches: bool) -> (ok: bool)
    ensures ok == match guest {
        Guest::Hermit { .. } => names.len() == 0 || (names.len() == 1
            && names[0]@ == "volatile"@ && scratch_matches),
        Guest::Nixos { .. } => artifacts::contains(names@, "root"@)
            && artifacts::contains(names@, "private"@) && artifacts::contains(names@, "store"@)
            && artifacts::contains(names@, "store-data"@),
    },
{
    match guest {
        Guest::Hermit { .. } => names.is_empty() ||
            (names.len() == 1 && names[0].as_str() == "volatile" && scratch_matches),
        Guest::Nixos { .. } => artifacts::present(names, Volume::Root.name())
            && artifacts::present(names, Volume::Private.name())
            && artifacts::present(names, Volume::Store.name())
            && artifacts::present(names, Volume::StoreData.name()),
    }
}

/// Every requested VM has a fingerprint in the requested order.
pub open spec fn covered(requested: Seq<String>, observed: Seq<DomainState>) -> bool {
    requested.len() == observed.len() && forall|i: int| 0 <= i < requested.len() ==>
        requested[i]@ == (#[trigger] observed[i]).domain@ && observed[i].fingerprint@.len() > 0
}

/// Check against the independently selected scope before reuse or publication.
pub fn complete(requested: &[String], observed: &[DomainState]) -> (ok: bool)
    ensures ok == covered(requested@, observed@),
{
    if requested.len() != observed.len() { return false; }
    let mut i = 0;
    while i < requested.len()
        invariant 0 <= i <= requested.len() == observed.len(),
            forall|j: int| 0 <= j < i ==> requested[j]@ == (#[trigger] observed[j]).domain@
                && observed[j].fingerprint@.len() > 0,
        decreases requested.len() - i,
    {
        if requested[i] != observed[i].domain || observed[i].fingerprint.is_empty() { return false; }
        i += 1;
    }
    true
}

/// Whether this boot operation is allowed to repair the requested scope.
#[derive(Clone, Copy)]
pub enum Scope {
    /// Setup may apply the selected declaration to these guests.
    Configurable,
    /// These guests have already been handed off and must remain unchanged.
    Protected,
}

/// A cache miss never grants permission to reconfigure protected guests.
pub enum Decision {
    /// Skip configuration only. Runtime readiness still needs fresh evidence.
    Reuse(Reuse),
    /// Apply setup and collect new evidence before publication.
    Configure,
    /// Refuse handoff or publication and require recovery.
    Recover,
}

impl Scope {
    /// Resolve missing or mismatched evidence according to setup authority.
    pub fn mismatch(self) -> (out: Decision)
        ensures (out is Configure) == (self is Configurable),
            (out is Recover) == (self is Protected),
    {
        match self { Self::Configurable => Decision::Configure, Self::Protected => Decision::Recover }
    }
}

/// Project aggregate hashes and per-VM observations onto one requested scope.
pub struct Evidence<'a> {
    /// Identity of the selected inputs.
    pub identity: &'a str,
    /// Shared Qubes and policy fingerprint.
    pub shared: &'a str,
    /// Completed fingerprints in request order, omitting missing or pending guests.
    pub domains: &'a [DomainState],
}

/// Reuse requires complete evidence even if both snapshots omitted the same VM.
pub fn decide(scope: Scope, requested: &[String], fresh: Evidence, saved: Evidence) -> (out: Decision)
    ensures (out is Reuse) == (covered(requested@, fresh.domains@)
        && fresh.identity@.len() > 0 && fresh.identity@ == saved.identity@
        && fresh.shared@.len() > 0 && fresh.shared@ == saved.shared@
        && super::unchanged(fresh.domains@, saved.domains@)),
        (out is Configure) == (!(out is Reuse) && scope is Configurable),
        (out is Recover) == (!(out is Reuse) && scope is Protected),
{
    if !complete(requested, fresh.domains) { return scope.mismatch(); }
    match Reuse::check(fresh.identity.to_string(), saved.identity, fresh.shared, saved.shared,
        fresh.domains, saved.domains) {
        Some(token) => Decision::Reuse(token),
        None => scope.mismatch(),
    }
}

}
