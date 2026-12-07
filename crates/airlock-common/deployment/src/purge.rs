//! Explicit maintenance confirmation is separate from reversible deployment authority.
//! Retention, reference discovery and truthful publication remain coordinator adapter duties.

use crate::retirement::{Observation, Receipt, Status};
use airlock_machine_planning::names::owned_contains;
use vstd::prelude::*;

verus! {

/// Only an original retired or interrupted-purge record can admit maintenance deletion.
pub open spec fn eligible(r: Receipt) -> bool {
    r.id@ == r.transaction@ + "-"@ + r.name@ && r.name@.len() > 0 && r.transaction@.len() > 0
        && r.uuid@.len() > 0 && r.resources@.len() > 0 && r.generation@.len() > 0
        && (r.status is Trashed || r.status is Purging)
}

fn is_eligible(r: &Receipt) -> (yes: bool) ensures yes == eligible(*r),
{
    crate::retirement::record_id(r) && !r.name.is_empty() && !r.transaction.is_empty()
        && !r.uuid.is_empty() && !r.resources.is_empty() && !r.generation.is_empty()
        && matches!(r.status, Status::Trashed | Status::Purging)
}

/// Exact registration, complete volume identity and selected storage must still match before deletion.
pub open spec fn same_resources(r: Receipt, o: Observation) -> bool {
    r.name@ == o.name@ && r.uuid@ == o.uuid@ && r.resources@ == o.resources@
        && r.generation@ == o.generation@ && r.system@ == o.system@ && r.manifest@ == o.manifest@
        && o.power@ is Halted
}

/// One registration in dom0's current Qubes inventory.
pub struct Registration {
    /// Current name used for Airlock storage.
    pub name: String,
    /// Persistent Qubes VM identity.
    pub uuid: String,
}

/// Cleanup must preserve a replacement using the old name and the original VM under any name.
pub open spec fn vacant(r: Receipt, rows: Seq<Registration>) -> bool {
    forall |i: int| 0 <= i < rows.len() ==> (#[trigger] rows[i]).name@ != r.name@ && rows[i].uuid@ != r.uuid@
}

/// Exact local operator selection, including whether the retention deadline may be waived.
pub struct AuthorizedPurge<'a> {
    // Identity confirmed at the local command boundary.
    id: &'a str,
    // Early deletion is scoped to this identity.
    before_expiry: bool,
}

impl<'a> AuthorizedPurge<'a> {
    /// Confirmed identifier and expiry choice observed by the coordinator.
    pub closed spec fn selection(&self) -> (Seq<char>, bool) {
        (self.id@, self.before_expiry)
    }

    /// Require the same nonempty identity in both local command arguments.
    pub fn select(id: &'a str, confirm: &str, before_expiry: bool) -> (out: Option<Self>)
        ensures out.is_some() == (id@.len() > 0 && id@ == confirm@),
            out.is_some() ==> out.unwrap().selection() == (id@, before_expiry),
    {
        if id.is_empty() || id != confirm { return None; }
        Some(Self { id, before_expiry })
    }

    /// Record selected under the machine lock.
    pub fn identity(&self) -> (id: &'a str)
        ensures id@ == self.selection().0,
    { self.id }

    /// Whether this specific record may be removed before expiry.
    pub fn early(&self) -> (early: bool)
        ensures early == self.selection().1,
    { self.before_expiry }

    /// Bind this operator selection to the protected original retirement record.
    pub fn bind(self, receipt: Receipt) -> (out: Option<ConfirmedPurge>)
        ensures out.is_some() ==> out.unwrap()@ == receipt && eligible(receipt) && receipt.id@ == self.selection().0,
    {
        if self.id != receipt.id.as_str() || !is_eligible(&receipt) { return None; }
        Some(ConfirmedPurge { receipt })
    }
}

/// Confirmation owns the protected original trash identity; no deployment request can become this type.
pub struct ConfirmedPurge {
    // Original confirmed record, retained unchanged through publication and cleanup.
    receipt: Receipt,
}

impl View for ConfirmedPurge {
    type V = Receipt;

    closed spec fn view(&self) -> Receipt { self.receipt }
}

impl ConfirmedPurge {
    /// A remove intent additionally requires the original UUID/volumes/generation, halted state and retired tag.
    pub fn prepare<'a>(&'a self, observed: &Observation, tags: &[String]) -> (out: Option<PurgeIntent<'a>>)
        ensures out.is_some() ==> eligible(self@) && same_resources(self@, *observed)
            && airlock_machine_planning::names::owned_member(tags@, "airlock-retired"@),
            out.is_some() ==> out.unwrap()@ == self@,
    {
        let r = &self.receipt;
        if !is_eligible(r) || r.name.as_str() != observed.name.as_str() || r.uuid.as_str() != observed.uuid.as_str()
            || r.resources.as_str() != observed.resources.as_str() || r.generation.as_str() != observed.generation.as_str()
            || r.system.as_str() != observed.system.as_str() || r.manifest.as_str() != observed.manifest.as_str()
            || !observed.power.is_halted() || !owned_contains(tags, "airlock-retired") { return None; }
        Some(PurgeIntent { confirmed: self })
    }

    /// A complete inventory is required even when dom0 received a successful removal reply.
    fn cleanup<'a>(&'a self, rows: &[Registration]) -> (out: Option<PurgeCleanup<'a>>)
        ensures out.is_some() == vacant(self@, rows@), out.is_some() ==> out.unwrap()@ == self@,
    {
        let mut i = 0;
        while i < rows.len()
            invariant i <= rows.len(), vacant(self@, rows@.take(i as int)),
            decreases rows.len() - i,
        {
            if rows[i].name.as_str() == self.receipt.name.as_str()
                || rows[i].uuid.as_str() == self.receipt.uuid.as_str() { return None; }
            i += 1;
        }
        assert(rows@.take(i as int) == rows@);
        Some(PurgeCleanup { confirmed: self })
    }

    /// Resume cleanup only for a previously published purge whose registration has disappeared.
    pub fn absent<'a>(&'a self, rows: &[Registration]) -> (out: Option<PurgeCleanup<'a>>)
        ensures out.is_some() ==> eligible(self@) && self@.status is Purging && vacant(self@, rows@),
            out.is_some() ==> out.unwrap()@ == self@,
    {
        if !is_eligible(&self.receipt) || !matches!(self.receipt.status, Status::Purging) { return None; }
        self.cleanup(rows)
    }
}

/// Validated destruction awaiting durable Purging publication; not accepted by the remove adapter.
///
/// ```compile_fail
/// use airlock_deployment_core::purge::{PurgeIntent, RemoveRequest};
/// fn remove(_: RemoveRequest<'_>) {}
/// fn bypass(intent: PurgeIntent<'_>) { remove(intent); }
/// ```
pub struct PurgeIntent<'a> {
    // Explicit confirmation and original resource identity, not caller-selected target parameters.
    confirmed: &'a ConfirmedPurge,
}

impl<'a> View for PurgeIntent<'a> {
    type V = Receipt;

    closed spec fn view(&self) -> Receipt { self.confirmed@ }
}

impl<'a> PurgeIntent<'a> {
    /// Consume the intent only after the adapter durably saves Purging for this same record.
    /// File/parent sync success is a trusted persistence acknowledgment, as for private copying.
    pub fn published(self) -> (out: RemoveRequest<'a>) ensures out@ == self@,
    { RemoveRequest { confirmed: self.confirmed } }
}

/// The privileged remove adapter accepts this value without an independent VM target.
pub struct RemoveRequest<'a> {
    // Canonical original trash authority that passed both selection and publication.
    confirmed: &'a ConfirmedPurge,
}

impl<'a> View for RemoveRequest<'a> {
    type V = Receipt;

    closed spec fn view(&self) -> Receipt { self.confirmed@ }
}

impl<'a> RemoveRequest<'a> {
    /// UUID used by the local Qubes admin socket to resolve the approved VM object.
    pub fn uuid(&self) -> (out: &str)
        ensures out@ == self@.uuid@,
    { self.confirmed.receipt.uuid.as_str() }

    /// Bind the upstream removal method and UUID selector together through serialization.
    pub fn header(&self) -> (out: String)
        ensures out@ == "admin.vm.Remove+ dom0 name uuid:"@ + self@.uuid@,
    {
        let mut header = "admin.vm.Remove+ dom0 name uuid:".to_string();
        header.push_str(self.uuid());
        header
    }

    /// Permit cleanup after Qubes acknowledges removal and the checked name and UUID are vacant.
    pub fn removed(self, rows: &[Registration]) -> (out: Option<PurgeCleanup<'a>>)
        ensures out.is_some() == vacant(self@, rows@), out.is_some() ==> out.unwrap()@ == self@,
    { self.confirmed.cleanup(rows) }
}

/// Cleanup cannot select a new VM, generation or trash retention root after removal.
pub struct PurgeCleanup<'a> {
    // Original confirmed identity, obtained after successful removal or observed interrupted absence.
    confirmed: &'a ConfirmedPurge,
}

impl<'a> View for PurgeCleanup<'a> {
    type V = Receipt;

    closed spec fn view(&self) -> Receipt { self.confirmed@ }
}

impl<'a> PurgeCleanup<'a> {
    /// Exact VM/generation used by the retained-storage cleanup adapter.
    pub fn storage(&self) -> (out: (&str, &str))
        ensures out.0@ == self@.name@ && out.1@ == self@.generation@,
    { (self.confirmed.receipt.name.as_str(), self.confirmed.receipt.generation.as_str()) }

    /// Canonical confirmed identity used for trash retention-root cleanup.
    pub fn identity(&self) -> (out: &str) ensures out@ == self@.id@,
    { self.confirmed.receipt.id.as_str() }
}

}
