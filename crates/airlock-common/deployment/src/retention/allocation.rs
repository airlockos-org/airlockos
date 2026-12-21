//! Plan segment writes and reconciliation from a locked inventory. The adapter
//! binds the observations to one pool file and persists data before accounting.

use super::segments::State;
use vstd::prelude::*;

verus! {

/// Page boundary shared by physical tar fragments.
pub const ALIGNMENT: u64 = 4096;

/// A checked position within either the current segment or its replacement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    /// Start of the fragment, after zero padding.
    pub offset: u64,
    /// Exact published byte length after copying this fragment.
    pub end: u64,
    /// Close the nonempty previous group and begin a new one.
    pub rollover: bool,
    /// A single fragment needs a dedicated segment larger than the target.
    pub oversized: bool,
    /// No subsequent ordinary append is allowed before rollover.
    pub seal: bool,
}

/// Minimal page-aligned position, in unbounded mathematical bytes.
pub open spec fn aligned(used: u64) -> int {
    used as int + (4096 - used as int % 4096) % 4096
}

/// Place exactly one whole tar fragment. A nonrepresentable aligned end
/// rolls over before either addition, including at the u64 boundary.
#[allow(clippy::manual_is_multiple_of, reason = "Verus models remainder in sector proofs")]
pub fn place(used: u64, size: u64, target: u64) -> (out: Option<Placement>)
    ensures out.is_some() == (target >= 512 && size > 0 && size % 512 == 0),
        out.is_some() ==> {
            let p = out.unwrap();
            &&& p.rollover == (used > 0 && aligned(used) + size > target)
            &&& p.offset == (if p.rollover { 0int } else { aligned(used) })
            &&& p.offset % 4096 == 0
            &&& !p.rollover ==> used <= p.offset < used as int + 4096
            &&& p.end == p.offset as int + size
            &&& p.oversized == (size > target)
            &&& p.oversized ==> p.offset == 0 && p.end == size
            &&& !p.oversized ==> p.end <= target
            &&& p.seal == (p.end >= target)
        },
{
    if target < 512 || size == 0 || size % 512 != 0 { return None; }
    let padding = (ALIGNMENT - used % ALIGNMENT) % ALIGNMENT;
    let rollover = used > 0 && (size > target || used > target - size || padding > target - size - used);
    let offset = if rollover { 0 } else { used + padding };
    let end = offset + size;
    Some(Placement { offset, end, rollover, oversized: size > target, seal: end >= target })
}

/// Select a fresh numeric identity from both blob and metadata names.
/// Exhaustion and an invalid capacity authorize no reservation.
pub fn reserve(existing: &[u64], target: u64) -> (out: Option<u64>)
    ensures out.is_some() ==> {
        &&& target >= 512 && out.unwrap() > 0
        &&& forall|i: int| 0 <= i < existing.len() ==> #[trigger] existing@[i] < out.unwrap()
        &&& existing.len() == 0 ==> out.unwrap() == 1
        &&& existing.len() > 0 ==> exists|i: int| 0 <= i < existing.len()
            && #[trigger] existing@[i] as int + 1 == out.unwrap()
    },
{
    if target < 512 { return None; }
    let mut largest = 0u64;
    let mut i = 0;
    while i < existing.len()
        invariant i <= existing.len(),
            i == 0 ==> largest == 0,
            forall|j: int| 0 <= j < i ==> #[trigger] existing@[j] <= largest,
            i > 0 ==> exists|j: int| 0 <= j < i && #[trigger] existing@[j] == largest,
        decreases existing.len() - i,
    {
        let id = existing[i];
        if id >= largest {
            largest = id;
            assert(existing@[i as int] == largest);
        }
        i += 1;
    }
    largest.checked_add(1)
}

/// Physical coordinates of a recorded member.
#[derive(Clone, Copy)]
pub struct Range {
    /// Byte position within the blob.
    pub offset: u64,
    /// Length of the recorded tar fragment.
    pub size: u64,
}

/// Decoded publication evidence. Received segments may contain unused ranges
/// when the receiver discovers already admitted objects after staging.
#[derive(Clone, Copy)]
pub struct Accounting {
    /// Capacity selected when creating the segment.
    pub target: u64,
    /// Last published byte length, excluding any interrupted tail.
    pub used: u64,
    /// Number of recorded members.
    pub count: u64,
    /// Dedicated single fragment larger than the target.
    pub oversized: bool,
    /// Fixed received placement, never a candidate for ordinary append.
    pub received: bool,
}

/// Exclusive end of a validated prefix.
pub open spec fn boundary(rows: Seq<Range>, i: int) -> int {
    if i == 0 { 0 } else { rows[i-1].offset as int + rows[i-1].size }
}

/// Ordered, page-aligned, positive sector ranges within the publication.
pub open spec fn valid(a: Accounting, rows: Seq<Range>, i: int) -> bool {
    let r = rows[i];
    let prior = boundary(rows, i);
    &&& prior <= r.offset
    &&& r.offset % 4096 == 0
    &&& r.size > 0 && r.size % 512 == 0
    &&& boundary(rows, i+1) <= a.used
    &&& !a.received ==> r.offset < prior + 4096
}

/// Complete consistency of physical membership and recorded totals.
pub open spec fn consistent(a: Accounting, rows: Seq<Range>) -> bool {
    &&& a.target >= 512 && a.count == rows.len()
    &&& (a.count == 0 <==> a.used == 0)
    &&& a.used % 512 == 0
    &&& a.oversized == (a.used > a.target)
    &&& a.oversized ==> a.count == 1 && rows[0].offset == 0 && rows[0].size == a.used
    &&& !a.received ==> boundary(rows, rows.len() as int) == a.used
    &&& forall|i: int| 0 <= i < rows.len() ==> #[trigger] valid(a, rows, i)
}

/// Only checked accounting may participate in mutation decisions.
pub struct Inventory {
    // Validated totals from the original record.
    accounting: Accounting,
    // Proof-only prefix retained through append planning without a second runtime copy.
    _members: Ghost<Seq<Range>>,
}

impl Inventory {
    #[verifier::type_invariant]
    closed spec fn checked(&self) -> bool { consistent(self.accounting, self._members@) }

    /// Exact original physical ranges, erased at runtime.
    pub closed spec fn ranges(&self) -> Seq<Range> { self._members@ }

    /// Original recorded totals.
    pub closed spec fn totals(&self) -> Accounting { self.accounting }

    /// Check the complete inventory without reading any package payload.
    #[allow(clippy::manual_is_multiple_of, reason = "Verus models remainder in alignment proofs")]
    pub fn check(a: Accounting, rows: &[Range]) -> (out: Option<Self>)
        ensures out.is_some() ==> consistent(a, rows@) && out.unwrap().totals() == a && out.unwrap().ranges() == rows@,
    {
        if a.target < 512 || a.count != rows.len() as u64 || (a.count == 0) != (a.used == 0)
            || a.used % 512 != 0 || a.oversized != (a.used > a.target)
            || (a.oversized && (a.count != 1 || rows[0].offset != 0 || rows[0].size != a.used)) {
            return None;
        }
        let mut end = 0u64;
        let mut i = 0;
        while i < rows.len()
            invariant i <= rows.len(), end == boundary(rows@, i as int),
                forall|j: int| 0 <= j < i ==> #[trigger] valid(a, rows@, j),
            decreases rows.len() - i,
        {
            let r = rows[i];
            if r.offset < end || r.offset % ALIGNMENT != 0 || r.size == 0 || r.size % 512 != 0
                || r.offset > a.used || r.size > a.used - r.offset
                || (!a.received && r.offset - end >= ALIGNMENT) {
                return None;
            }
            assert(valid(a, rows@, i as int));
            end = r.offset + r.size;
            i += 1;
        }
        if !a.received && end != a.used { return None; }
        Some(Self { accounting: a, _members: Ghost(rows@) })
    }
}

/// Observations made under segment exclusion.
#[derive(Clone, Copy)]
pub struct Snapshot {
    /// Consistently decoded status and seal flag.
    pub state: State,
    /// Actual length, absent only on a confirmed missing path.
    pub length: Option<u64>,
    /// Whether the owner can still write the file.
    pub writable: bool,
    /// Bytes preserved beyond the published prefix by a previous seal.
    pub tail: u64,
    /// The durable pointer names this segment.
    pub selected: bool,
    /// The creating transaction was abandoned.
    pub aborted: bool,
    /// Explicit rollover, compaction, image completion or other seal request.
    pub close_requested: bool,
}

/// Safe disposition of a validated segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Only a complete, selected, ordinary open segment permits appending.
    Appendable,
    /// Metadata was reserved before creation of an empty backing.
    CreateEmpty,
    /// Finish sealing and preserve all bytes outside the last publication.
    Seal(
        /// Unpublished byte count, never added to a member.
        u64,
    ),
    /// Immutable backing agrees with the sealed publication.
    Closed,
    /// Deletion can leave a sealed record after the blob unlink.
    MissingSealed,
}

impl Inventory {
    /// Classify the actual backing without treating an unrecorded suffix as free space.
    pub fn reconcile(&self, s: Snapshot) -> (out: Option<Disposition>)
        ensures out.is_some() ==> {
            let a = self.totals();
            let d = out.unwrap();
            &&& d is Appendable ==> s.state is Open && s.length == Some(a.used)
                && s.writable && s.selected && !s.aborted && !s.close_requested && !a.received
                && s.tail == 0 && a.used < a.target
            &&& d is CreateEmpty ==> s.state is Open && s.length.is_none()
                && a.used == 0 && a.count == 0 && s.tail == 0
            &&& d is Seal ==> s.state is Open && s.length.is_some()
                && s.length.unwrap() == a.used as int + d->Seal_0 && s.tail == 0
            &&& d is Closed ==> s.state is Sealed && !s.writable && s.length.is_some()
                && s.length.unwrap() == a.used as int + s.tail
            &&& d is MissingSealed ==> s.state is Sealed && s.length.is_none()
        },
    {
        let a = self.accounting;
        match s.state {
            State::Sealed => match s.length {
                None => Some(Disposition::MissingSealed),
                Some(n) => if s.writable || n < a.used || n - a.used != s.tail { None }
                    else { Some(Disposition::Closed) },
            },
            State::Open => {
                if s.tail != 0 { return None; }
                match s.length {
                    None => if a.used == 0 && a.count == 0 { Some(Disposition::CreateEmpty) } else { None },
                    Some(n) => {
                        if n < a.used { return None; }
                        if n != a.used || !s.writable || !s.selected || s.aborted || s.close_requested || a.received || a.used >= a.target {
                            Some(Disposition::Seal(n - a.used))
                        } else {
                            Some(Disposition::Appendable)
                        }
                    },
                }
            },
        }
    }
}

/// Which segment may receive the next ordinary or dedicated fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// No selected segment exists. Create and select a fresh one.
    Fresh,
    /// Append to the checked current segment.
    Current,
    /// Seal the previous selection before creating its replacement.
    Rotate,
    /// Create an isolated, immediately sealed segment without changing selection.
    Dedicated,
}

/// Checked preconditions and exact resulting append accounting.
pub struct Append {
    /// Selection and creation effects before writing bytes.
    pub destination: Destination,
    /// Required backing length before any write.
    pub before: u64,
    /// Aligned position, resulting length and sealing requirement.
    pub placement: Placement,
    /// Resulting object count, after exactly one insertion.
    pub count: u64,
}

/// The resulting inventory contains every prior member unchanged and exactly
/// one new range. Its recorded size and count agree with the resulting file.
pub open spec fn published(p: Append, target: u64, size: u64, prior: Seq<Range>) -> bool {
    let a = Accounting {
        target, used: p.placement.end, count: p.count, oversized: p.placement.oversized, received: false,
    };
    consistent(a, prior.push(Range { offset: p.placement.offset, size }))
}

proof fn extend(inv: &Inventory, p: Append, size: u64)
    requires
        inv.checked(), !inv.totals().received,
        inv.totals().used < inv.totals().target,
        p.count == inv.totals().count as int + 1,
        p.placement.offset % 4096 == 0,
        inv.totals().used <= p.placement.offset < inv.totals().used as int + 4096,
        size > 0, size % 512 == 0,
        p.placement.end == p.placement.offset as int + size,
        p.placement.end <= inv.totals().target, !p.placement.oversized,
    ensures published(p, inv.totals().target, size, inv.ranges()),
{
    let prior = inv.ranges();
    let rows = prior.push(Range { offset: p.placement.offset, size });
    let a = Accounting {
        target: inv.totals().target, used: p.placement.end, count: p.count, oversized: false, received: false,
    };
    assert forall|j: int| 0 <= j < rows.len() implies #[trigger] valid(a, rows, j) by {
        if j < prior.len() {
            assert(valid(inv.totals(), prior, j));
        } else {
            assert(boundary(rows, j) == inv.totals().used);
        }
    }
    assert(consistent(a, rows));
}

/// Plan one append. A target change starts a new group, preserving the
/// previous record's capacity. Oversized objects leave normal selection intact.
pub fn append(current: Option<(&Inventory, Snapshot)>, size: u64, target: u64) -> (out: Option<Append>)
    ensures out.is_some() ==> {
        let p = out.unwrap();
        let t = p.placement;
        &&& t.end == t.offset as int + size
        &&& p.before <= t.offset < p.before as int + 4096
        &&& t.offset % 4096 == 0 && size > 0 && size % 512 == 0
        &&& t.seal == (t.end >= target)
        &&& (p.destination is Dedicated <==> size > target)
        &&& t.oversized == (p.destination is Dedicated)
        &&& !(p.destination is Dedicated) ==> t.end <= target
        &&& p.destination is Fresh ==> current.is_none()
        &&& (p.destination is Current || p.destination is Rotate) ==> {
            let (inv, s) = current.unwrap();
            &&& current.is_some() && s.state is Open && s.writable && s.selected && !s.aborted && !s.close_requested
            &&& s.length == Some(inv.totals().used) && s.tail == 0 && !inv.totals().received
            &&& (p.destination is Rotate <==> inv.totals().target != target
                || aligned(inv.totals().used) + size > target)
        }
        &&& published(p, target, size, if p.destination is Current {
            current.unwrap().0.ranges()
        } else { Seq::empty() })
        &&& p.destination is Current ==> p.before == current.unwrap().0.totals().used
            && p.count == current.unwrap().0.totals().count as int + 1
        &&& !(p.destination is Current) ==> p.before == 0 && t.offset == 0 && p.count == 1
    },
{
    let destination = if size > target {
        Destination::Dedicated
    } else if let Some((inv, s)) = current {
        if !matches!(inv.reconcile(s), Some(Disposition::Appendable)) { return None; }
        let a = inv.accounting;
        if target == a.target {
            let placement = place(a.used, size, target)?;
            if !placement.rollover {
                if a.count == u64::MAX { return None; }
                let plan = Append {
                    destination: Destination::Current, before: a.used, placement, count: a.count + 1,
                };
                proof { use_type_invariant(inv); extend(inv, plan, size); }
                return Some(plan);
            }
        }
        Destination::Rotate
    } else {
        Destination::Fresh
    };
    let placement = place(0, size, target)?;
    let plan = Append { destination, before: 0, placement, count: 1 };
    proof {
        let rows = Seq::<Range>::empty().push(Range { offset: placement.offset, size });
        let a = Accounting {
            target, used: placement.end, count: 1, oversized: placement.oversized, received: false,
        };
        assert(valid(a, rows, 0));
        assert(consistent(a, rows));
        assert(published(plan, target, size, Seq::empty()));
    }
    Some(plan)
}

} // verus!
