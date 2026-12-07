//! Restore one boot binding before runtime coordination starts.
//! Decoding, canonical JSON projections, protected files and successful durable writes are
//! adapter obligations. The checked plan returns the exact documents the adapter publishes.
//! No persisted cursor is trusted: every boot rechecks evidence and replays the fixed writes.

use super::Observation;
use vstd::prelude::*;

verus! {

/// A guest's positive generation within its own runtime-store namespace.
pub struct Guest {
    /// Guest VM identity, not a host storage namespace.
    pub domain: String,
    /// Positive storage generation, independent of any other guest's numbering.
    pub generation: u64,
}

/// The decoder supplies sorted entries and their canonical JSON document together.
pub struct Guests {
    /// Complete entries decoded from this document, in canonical domain order.
    pub entries: Vec<Guest>,
    /// Exact canonical JSON bytes to restore, including the empty object.
    pub document: String,
}

/// Selected release and the immutable content captured when its boot binding was saved.
pub struct Selection {
    /// Protected release directory.
    pub release: String,
    /// Original rollback baseline in this transaction.
    pub previous: String,
    /// Original deployment attempt.
    pub attempt: String,
    /// Effective machine profile.
    pub profile: String,
    /// Exact selection document, with extensions retained.
    pub document: String,
    /// Digest of the complete manifest and topology.
    pub fingerprint: String,
}

/// Saved machine state belonging to a single host boot.
pub struct Binding {
    /// Canonical digest of the entire decoded binding, computed by the storage adapter.
    pub digest: String,
    /// Host identity authenticated against the boot storage record.
    pub host: Observation,
    /// A selected deployment, or the initial image's guest snapshot.
    pub selection: Option<Selection>,
    /// Exact guest generations belonging to this boot.
    pub guests: Guests,
}

/// Only committed outcomes permit restoration; selecting permits snapshot publication alone.
#[derive(Clone, Copy)]
pub enum Phase {
    /// Snapshot saved after verification but before final status publication.
    Selecting,
    /// Whole-machine verification completed.
    Complete,
    /// Guest verification completed; the selected host still needs its reboot.
    RebootRequired,
    /// Every other known deployment phase.
    Incomplete,
}

/// Independently loaded transaction evidence, never inferred from selection alone.
pub struct Status {
    /// Exact binding acknowledged by the coordinator after verification; absent in older journals.
    pub approved_binding: Option<String>,
    /// A later recovery transaction has taken ownership of this attempt.
    pub superseded: bool,
    /// The journal includes the coordinator's guest verification timestamp.
    pub verified: bool,
    /// Selected dom0 as encoded in the journal, absent before selection.
    pub selected_host: Option<String>,
    /// Attempt identified by the status content and its filename.
    pub attempt: String,
    /// Release this transaction actually selected.
    pub release: String,
    /// Baseline retained by this transaction.
    pub previous: String,
    /// Persisted progress, not evidence of faithful external execution.
    pub phase: Phase,
    /// Exact status document used to restore latest.json.
    pub document: String,
}

/// Independent release and journal observations loaded from the selected directory.
pub struct Release {
    /// Directory from which the manifest was loaded.
    pub path: String,
    /// Manifest's immutable host system.
    pub host: String,
    /// Manifest's machine profile.
    pub profile: String,
    /// Digest of the complete manifest and topology, not merely the host field.
    pub fingerprint: String,
    /// Manifest's complete declared map; empty is still an exact constraint.
    pub declared: Guests,
    /// Independently loaded staged.json map.
    pub staged: Guests,
    /// Independently loaded status for the selected transaction.
    pub status: Status,
}

/// Every guest has one positive, unambiguous generation.
pub open spec fn valid(guests: Guests) -> bool {
    guests.document@.len() > 0 && forall|i: int| 0 <= i < guests.entries.len() ==>
        guests.entries[i].domain@.len() > 0 && guests.entries[i].generation > 0
            && forall|j: int| 0 <= j < i ==> guests.entries[i].domain@ != #[trigger] guests.entries[j].domain@
}

/// Compare the entire canonical map, including domains and empty declarations.
pub open spec fn same(a: Guests, b: Guests) -> bool {
    a.document@ == b.document@ && a.entries.len() == b.entries.len()
        && forall|i: int| 0 <= i < a.entries.len() ==> a.entries[i].domain@ == b.entries[i].domain@
            && a.entries[i].generation == b.entries[i].generation
}

fn guests_valid(g: &Guests) -> (yes: bool)
    ensures yes == valid(*g),
{
    if g.document.is_empty() { return false; }

    let mut i = 0;
    while i < g.entries.len()
        invariant 0 <= i <= g.entries.len(), g.document@.len() > 0,
            forall|k: int| 0 <= k < i ==> g.entries[k].domain@.len() > 0 && g.entries[k].generation > 0
                && forall|j: int| 0 <= j < k ==> g.entries[k].domain@ != #[trigger] g.entries[j].domain@,
        decreases g.entries.len() - i,
    {
        if g.entries[i].domain.is_empty() || g.entries[i].generation == 0 { return false; }
        let mut j = 0;
        while j < i
            invariant 0 <= j <= i < g.entries.len(),
                forall|k: int| 0 <= k < j ==> g.entries[i as int].domain@ != #[trigger] g.entries[k].domain@,
            decreases i - j,
        {
            if g.entries[i].domain == g.entries[j].domain { return false; }
            j += 1;
        }
        i += 1;
    }
    true
}

fn guests_equal(a: &Guests, b: &Guests) -> (yes: bool)
    ensures yes == same(*a, *b),
{
    if a.document != b.document || a.entries.len() != b.entries.len() { return false; }

    let mut i = 0;
    while i < a.entries.len()
        invariant 0 <= i <= a.entries.len(), a.entries.len() == b.entries.len(), a.document@ == b.document@,
            forall|j: int| 0 <= j < i ==> a.entries[j].domain@ == b.entries[j].domain@
                && a.entries[j].generation == b.entries[j].generation,
        decreases a.entries.len() - i,
    {
        if a.entries[i].domain != b.entries[i].domain || a.entries[i].generation != b.entries[i].generation { return false; }
        i += 1;
    }
    true
}

/// Records must agree on host, complete guest maps, release contents and transaction endpoints.
pub open spec fn compatible(binding: Binding, boot: Observation, release: Option<Release>) -> bool {
    boot.system@.len() > 0 && boot.generation@.len() > 0 && boot.generation@ != "0"@ && boot.record@.len() > 0
        && super::receipt::same(binding.host, boot)
        && valid(binding.guests)
        && match binding.selection {
            None => release.is_none(),
            Some(s) => release.is_some() && {
                let r = release.unwrap();
                s.release@.len() > 0 && s.previous@.len() > 0 && s.attempt@.len() > 0 && s.profile@.len() > 0
                    && s.document@.len() > 0 && r.fingerprint@.len() > 0 && r.status.document@.len() > 0
                    && s.release@ == r.path@ && r.host@ == boot.system@ && s.profile@ == r.profile@
                    && s.fingerprint@ == r.fingerprint@
                    && s.attempt@ == r.status.attempt@ && s.release@ == r.status.release@ && s.previous@ == r.status.previous@
                    && same(binding.guests, r.declared) && same(binding.guests, r.staged)
            },
        }
}

/// Forget only the borrow, preserving every field of independently loaded evidence.
pub open spec fn loaded(release: Option<&Release>) -> Option<Release> {
    match release { Some(r) => Some(*r), None => None }
}

/// Snapshot publication may run immediately before the final committed status is published.
pub fn snapshot(binding: &Binding, boot: &Observation, release: Option<&Release>) -> (yes: bool)
    ensures yes == (compatible(*binding, *boot, loaded(release))
        && (release.is_some() ==> !(release.unwrap().status.phase is Incomplete))),
{
    if boot.system.is_empty() || boot.generation.is_empty() || boot.generation.as_str() == "0" || boot.record.is_empty() { return false; }

    if !super::receipt::equal(&binding.host, boot) || !guests_valid(&binding.guests) { return false; }

    match (&binding.selection, release) {
        (None, None) => true,
        (Some(s), Some(r)) => {
            if s.release.is_empty() || s.previous.is_empty() || s.attempt.is_empty() || s.profile.is_empty()
                || s.document.is_empty() || r.fingerprint.is_empty() || r.status.document.is_empty()
                || s.release != r.path || r.host != boot.system || s.profile != r.profile
                || s.attempt != r.status.attempt || s.release != r.status.release || s.previous != r.status.previous
                || matches!(r.status.phase, Phase::Incomplete) { return false; }

            if s.fingerprint != r.fingerprint { return false; }

            guests_equal(&binding.guests, &r.declared) && guests_equal(&binding.guests, &r.staged)
        },
        _ => false,
    }
}

/// Recovery intent exists only for the exact acknowledged binding, while the journal is selecting.
pub open spec fn armed(binding: Binding, release: Release) -> bool {
    release.status.phase is Selecting && !release.status.superseded && release.status.verified
        && binding.digest@.len() > 0
        && release.status.approved_binding.is_some()
        && release.status.approved_binding.unwrap()@ == binding.digest@
}

/// A boot that actually reached the authorized candidate may finish the interrupted selection.
pub fn authorized_selection(binding: &Binding, boot: &Observation, release: &Release) -> (allowed: bool)
    ensures allowed == (compatible(*binding, *boot, Some(*release)) && armed(*binding, *release)),
{
    let Some(hash) = &release.status.approved_binding else { return false; };
    matches!(release.status.phase, Phase::Selecting) && !release.status.superseded && release.status.verified
        && !binding.digest.is_empty()
        && *hash == binding.digest && snapshot(binding, boot, Some(release))
}

/// A checked publication retains the exact immutable dom0 that may become the loader default.
pub struct PendingSwitch<'a> {
    // Complete acknowledged binding, rechecked against the journal and original request.
    binding: &'a Binding,
}

impl View for PendingSwitch<'_> {
    type V = Binding;

    closed spec fn view(&self) -> Binding { *self.binding }
}

impl<'a> PendingSwitch<'a> {
    /// Authorize publication under the pool lock while the previous snapshot remains intact.
    pub fn check(binding: &'a Binding, boot: &Observation, release: &Release, requested: &str) -> (out: Option<Self>)
        ensures out.is_some() == (requested@ == binding.digest@
            && compatible(*binding, *boot, Some(*release)) && armed(*binding, *release)),
            out.is_some() ==> out.unwrap()@ == *binding,
    {
        if binding.digest.as_str() != requested || !authorized_selection(binding, boot, release) {
            return None;
        }
        Some(Self { binding })
    }

    /// The loader may be changed only after the active file identifies this exact binding.
    pub fn published(self, active: &str) -> (target: Option<&'a str>)
        ensures target.is_some() == (active@ == self@.digest@),
            target.is_some() ==> target.unwrap()@ == self@.host.system@,
    {
        if self.binding.digest.as_str() != active { return None; }
        Some(self.binding.host.system.as_str())
    }
}

/// A repaired history must address the same attempt, release and rollback baseline,
/// select the actually booted dom0, and still require fresh verification.
pub open spec fn repaired(old: Status, next: Status, boot: Observation) -> bool {
    next.phase is RebootRequired && next.document@.len() > 0
        && next.selected_host.is_some() && next.selected_host.unwrap()@ == boot.system@
        && next.attempt@ == old.attempt@ && next.release@ == old.release@ && next.previous@ == old.previous@
}

/// Use the proposed journal only after checking the decoded bytes that will be written.
pub fn finish_selection(binding: &Binding, boot: &Observation, release: &mut Release, next: Status) -> (finished: bool)
    ensures
        finished == (compatible(*binding, *boot, Some(*old(release)))
            && armed(*binding, *old(release)) && repaired(old(release).status, next, *boot)),
        !finished ==> *final(release) == *old(release),
        finished ==> compatible(*binding, *boot, Some(*final(release))) && final(release).status == next,
{
    let Some(host) = &next.selected_host else { return false; };
    if !matches!(next.phase, Phase::RebootRequired) || next.document.is_empty()
        || *host != boot.system || next.attempt != release.status.attempt
        || next.release != release.status.release || next.previous != release.status.previous
        || !authorized_selection(binding, boot, release) {
        return false;
    }
    release.status = next;
    true
}

/// A cut observes whole old or new files. A synced binding precedes the loader switch;
/// the old and new receipts identify the same storage slot only when the whole receipt matches.
/// Before promotion the old set is usable even when no candidate has been authorized yet.
/// Afterwards the actually booted dom0 decides which binding is read, including a reused slot.
pub proof fn selection_crash_prefix(
    old: Binding, previous: Option<Release>, candidate: Binding, next: Release,
    published: bool, switched: bool,
)
    requires
        compatible(old, old.host, previous),
        previous.is_some() ==> matches!(previous.unwrap().status.phase, Phase::Complete | Phase::RebootRequired),
        switched ==> published,
        old.host.generation@ == candidate.host.generation@ ==> super::receipt::same(old.host, candidate.host),
        published ==> compatible(candidate, candidate.host, Some(next)) && armed(candidate, next),
    ensures ({
        let actual = if switched { candidate.host } else { old.host };
        let reads_candidate = published && actual.generation@ == candidate.host.generation@;
        if reads_candidate {
            compatible(candidate, actual, Some(next)) && armed(candidate, next)
        } else {
            compatible(old, actual, previous) && (previous.is_some() ==>
                matches!(previous.unwrap().status.phase, Phase::Complete | Phase::RebootRequired))
        }
    }),
{}

/// Exact writes selected by the checked plan; adapters receive no independent target identities.
pub enum Effect {
    /// Publish the bound selection, or remove a stale selection for an image snapshot.
    Selection(
        /// Exact bound selection document, or absence for an image snapshot.
        Option<String>,
    ),
    /// Publish the corresponding journal, or remove stale latest status.
    Latest(
        /// Exact independently checked status, or absence for an image snapshot.
        Option<String>,
    ),
    /// Publish the complete saved guest map, even when empty.
    Guests(
        /// Complete canonical guest-generation document.
        String,
    ),
    /// Point the controller at the immutable booted host.
    Controller(
        /// Immutable booted host supplying the controller executable.
        String,
    ),
}

/// Each step publishes exactly the accepted binding or its independently checked status.
pub open spec fn requested(effect: Effect, b: Binding, r: Option<Release>, system: Seq<char>, step: nat) -> bool {
    match effect {
        Effect::Selection(doc) => step == 0 && match b.selection { Some(s) => doc.is_some() && doc.unwrap()@ == s.document@, None => doc.is_none() },
        Effect::Latest(doc) => step == 1 && match r { Some(r) => doc.is_some() && doc.unwrap()@ == r.status.document@, None => doc.is_none() },
        Effect::Guests(doc) => step == 2 && doc@ == b.guests.document@,
        Effect::Controller(host) => step == 3 && host@ == system,
    }
}

/// Only a checked restoration can construct a publication request.
/// The filesystem adapter consumes this value instead of accepting an independently built effect.
///
/// ```compile_fail,E0451
/// use airlock_deployment_core::host::boot::{Effect, RestoreRequest};
/// let request = RestoreRequest { effect: Effect::Controller("/wrong-host".into()) };
/// ```
pub struct RestoreRequest {
    // Exact next effect selected by the accepted plan, with no public raw constructor.
    effect: Effect,
}

impl View for RestoreRequest {
    type V = Effect;

    closed spec fn view(&self) -> Effect { self.effect }
}

impl RestoreRequest {
    /// Consume the opaque request and expose its unchanged payload to the filesystem adapter.
    pub fn into_effect(self) -> (out: Effect)
        ensures out == self@,
    { self.effect }
}

/// A validated boot restoration. Repeated boots rebuild this plan from original evidence.
pub struct Restoration<'a> {
    // Original saved binding, retained through every publication request.
    binding: &'a Binding,
    // Independently loaded release and journal; absent only for an image snapshot.
    release: Option<&'a Release>,
    // Exact host system selected by the boot entry and authenticated storage loader.
    boot: &'a Observation,
    // Volatile write cursor; never reconstructed from an incomplete on-disk write set.
    cursor: u8,
}

impl<'a> View for Restoration<'a> {
    type V = (Binding, Observation, Option<Release>, u8);

    closed spec fn view(&self) -> Self::V {
        (*self.binding, *self.boot, loaded(self.release), self.cursor)
    }
}

impl<'a> Restoration<'a> {
    /// Accepted evidence and a finite cursor remain fixed through publication and replay.
    pub closed spec fn invariant(&self) -> bool {
        compatible(*self.binding, *self.boot, loaded(self.release)) && self.cursor <= 4
            && (self.release.is_some() ==> matches!(self.release.unwrap().status.phase, Phase::Complete | Phase::RebootRequired))
    }

    /// Refuse incomplete transactions and any inconsistent evidence before producing a write.
    pub fn reconcile(binding: &'a Binding, boot: &'a Observation, release: Option<&'a Release>) -> (out: Option<Self>)
        ensures out.is_some() == (compatible(*binding, *boot, loaded(release))
            && (release.is_some() ==> matches!(release.unwrap().status.phase, Phase::Complete | Phase::RebootRequired))),
            out.is_some() ==> out.unwrap()@ == (*binding, *boot, loaded(release), 0u8) && out.unwrap().invariant(),
    {
        if !snapshot(binding, boot, release) { return None; }

        let committed = match release { Some(r) => matches!(r.status.phase, Phase::Complete | Phase::RebootRequired), None => true };
        if !committed { return None; }

        Some(Self { binding, release, boot, cursor: 0 })
    }

    /// Request fixed, idempotent publications in order. An I/O error aborts this plan;
    /// restart revalidates all evidence and begins again rather than skipping effects.
    // Explicit matches retain payload equality in Verus; Option::map loses that contract.
    #[allow(clippy::manual_map)]
    pub fn next_effect(&mut self) -> (out: Option<RestoreRequest>)
        ensures old(self).invariant() ==> final(self).invariant(),
            final(self)@.0 == old(self)@.0, final(self)@.1 == old(self)@.1, final(self)@.2 == old(self)@.2,
            out.is_some() == (old(self)@.3 < 4),
            out.is_some() ==> requested(out.unwrap()@, final(self)@.0, final(self)@.2, final(self)@.1.system@, old(self)@.3 as nat),
            final(self)@.3 == (if old(self)@.3 < 4 { old(self)@.3 + 1 } else { old(self)@.3 as int }),
    {
        let effect = match self.cursor {
            0 => Effect::Selection(match &self.binding.selection { Some(s) => Some(s.document.clone()), None => None }),
            1 => Effect::Latest(match self.release { Some(r) => Some(r.status.document.clone()), None => None }),
            2 => Effect::Guests(self.binding.guests.document.clone()),
            3 => Effect::Controller(self.boot.system.clone()),
            _ => return None,
        };

        self.cursor += 1;
        Some(RestoreRequest { effect })
    }
}

}
