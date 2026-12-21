//! Publication and recovery interpret the same journal and manifest pair under
//! pool exclusion. The adapter supplies authenticated records, protection and
//! pointer observations. Recovery never requests a change to the current link.

use vstd::prelude::*;

verus! {

/// Exact coordinates retained by both durable records.
#[derive(Clone, Copy)]
pub struct Key<'a> {
    /// Logical storage namespace.
    pub domain: &'a str,
    /// Positive reserved generation number.
    pub number: u64,
    /// Original transaction identifier.
    pub transaction: &'a str,
}

impl Key<'_> {
    /// Bind a decoded manifest to the owning intent before interpreting status.
    pub fn matches(&self, other: Key<'_>) -> (out: bool)
        ensures out == (self.number > 0 && self.number == other.number
            && self.domain@.len() > 0 && self.domain@ == other.domain@
            && self.transaction@.len() > 0 && self.transaction@ == other.transaction@),
    {
        self.number > 0 && self.number == other.number
            && !self.domain.is_empty() && self.domain == other.domain
            && !self.transaction.is_empty() && self.transaction == other.transaction
    }
}

/// Durable state of the transaction owning the generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journal {
    /// Initial reservation, before the durable commit decision.
    Preparing,
    /// Irrevocable publication decision.
    Committed,
    /// Cancellation acknowledged on disk.
    Aborted,
}

/// Manifest state at the canonical path, after identity checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Document {
    /// Confirmed absent. Read failures are errors in the adapter.
    Missing,
    /// Complete publication awaiting a commit decision or finalization.
    Prepared,
    /// Finalized manifest.
    Committed,
}

/// Which worker is interpreting these observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The original writer still holds the admission lock.
    Publish,
    /// Recovery or explicit cancellation after the writer stopped.
    Recover,
}

/// The only permissible next effect for this observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Persist the checked prepared manifest.
    Prepare,
    /// Publish the irreversible journal decision.
    Commit,
    /// Complete the manifest after journal commit.
    Finalize,
    /// Both records agree. Selection may be considered separately.
    Published,
    /// Cancel the intent before discarding any data.
    Abort,
    /// Only an aborted, unprotected, incomplete admission may be discarded.
    Discard,
    /// An independent retirement record accounts for a missing committed manifest.
    Retired,
}

/// Interpret a matching journal and manifest. A missing or ambiguous journal
/// cannot be represented as an affirmative cancellation.
pub fn decide(j: Journal, m: Document, mode: Mode, protected: bool, retired: bool) -> (out: Option<Step>)
    ensures
        (out == Some(Step::Prepare) <==> mode is Publish && j is Preparing && m is Missing && !protected && !retired),
        (out == Some(Step::Commit) <==> mode is Publish && j is Preparing && m is Prepared && !protected && !retired),
        (out == Some(Step::Finalize) <==> j is Committed && m is Prepared && !retired),
        (out == Some(Step::Published) <==> j is Committed && m is Committed),
        (out == Some(Step::Abort) <==> mode is Recover && j is Preparing && !(m is Committed) && !protected && !retired),
        (out == Some(Step::Discard) <==> mode is Recover && j is Aborted && !(m is Committed) && !protected),
        (out == Some(Step::Retired) <==> mode is Recover && j is Committed && m is Missing && retired && !protected),
        out.is_some() ==> !(out.unwrap() is Discard) || (!protected && j is Aborted),
{
    match (j, m) {
        (Journal::Committed, Document::Committed) => Some(Step::Published),
        (Journal::Committed, Document::Prepared) if !retired => Some(Step::Finalize),
        (Journal::Committed, Document::Missing) if retired && !protected && matches!(mode, Mode::Recover) =>
            Some(Step::Retired),
        (_, Document::Committed) => None,
        (Journal::Preparing, _) if !protected && !retired => match mode {
            Mode::Recover => Some(Step::Abort),
            Mode::Publish => match m {
                Document::Missing => Some(Step::Prepare),
                Document::Prepared => Some(Step::Commit),
                Document::Committed => None,
            },
        },
        (Journal::Aborted, _) if !protected && matches!(mode, Mode::Recover) => Some(Step::Discard),
        _ => None,
    }
}

/// Immutable choice of selection and retention for a fresh publication.
pub struct Plan {
    // Generation allocated under the admission lock.
    number: u64,
    // Original selection, including an empty namespace.
    prior: Option<u64>,
    // Whether the writer may select after both commits.
    requested: bool,
    // Initial retention pin.
    retain: bool,
}

impl Plan {
    #[verifier::type_invariant]
    closed spec fn valid(&self) -> bool {
        self.number > 0 && (self.prior.is_none() || 0 < self.prior.unwrap() < self.number)
    }

    /// Requested generation, previous selection, selection intent and retention pin.
    pub closed spec fn intent(&self) -> (u64, Option<u64>, bool, bool) {
        (self.number, self.prior, self.requested, self.retain)
    }

    /// A transfer can only publish a retained inactive generation. The fresh
    /// number must be newer than a valid selection, even for inactive admission.
    pub fn new(number: u64, prior: Option<u64>, transferred: bool, requested: bool, retain: bool) -> (out: Option<Self>)
        ensures out.is_some() == (number > 0 && (prior.is_none() || 0 < prior.unwrap() < number)
                && (!transferred || (!requested && retain))),
            out.is_some() ==> out.unwrap().intent() == (number, prior, requested, retain),
    {
        if number == 0 || (transferred && (requested || !retain)) { return None; }
        if matches!(prior, Some(old) if old == 0 || old >= number) { return None; }
        Some(Self { number, prior, requested, retain })
    }

    /// Number reserved for every effect of this publication.
    pub fn number(&self) -> (out: u64)
        ensures out == self.intent().0,
    { self.number }

    /// Retention chosen before any effects.
    pub fn retained(&self) -> (out: bool)
        ensures out == self.intent().3,
    { self.retain }

    /// Requested activation is only an intent until the pointer is observed.
    pub fn requested(&self) -> (out: bool)
        ensures out == self.intent().2,
    { self.requested }

    /// The original writer may select only after both records commit.
    pub fn selection(&self, j: Journal, m: Document) -> (out: Option<u64>)
        ensures out.is_some() == (self.intent().2 && j is Committed && m is Committed),
            out.is_some() ==> out.unwrap() == self.intent().0,
    {
        if self.requested && matches!(decide(j, m, Mode::Publish, false, false), Some(Step::Published)) {
            Some(self.number)
        } else {
            None
        }
    }

    /// A successful receipt requires an observed match. An inactive admission
    /// must preserve the exact prior selection, including absence.
    pub fn confirm(&self, observed: Option<u64>) -> (out: Option<bool>)
        ensures out.is_some() == (if self.intent().2 { observed == Some(self.intent().0) }
            else { observed == self.intent().1 }),
            out.is_some() ==> out.unwrap() == self.intent().2,
    {
        proof { use_type_invariant(self); }
        if self.requested {
            if selected(self.number, observed) { Some(true) } else { None }
        } else {
            match (self.prior, observed) {
                (None, None) => Some(false),
                (Some(old), Some(now)) if old == now => Some(false),
                _ => None,
            }
        }
    }
}

/// Compare an independent pointer observation for selection or recovery.
/// An absent pointer never confirms activation.
pub fn selected(number: u64, observed: Option<u64>) -> (out: bool)
    ensures out == (number > 0 && observed == Some(number)),
{
    match observed {
        Some(actual) => number > 0 && actual == number,
        None => false,
    }
}

} // verus!
