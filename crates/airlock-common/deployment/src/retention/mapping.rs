//! Translate admitted byte extents to kernel sectors and require exact live evidence.
//! The adapter authenticates the map, resolves paths and supplies truthful stat, loop
//! and mapper observations under pool exclusion. No kernel operation is modeled as atomic.

use super::runtime::{Observation, Phase, Presence};
use vstd::prelude::*;

verus! {

/// Identity of a regular file on one mounted filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    /// Device containing the inode.
    pub device: u64,
    /// Inode within that device.
    pub inode: u64,
}

/// Byte coordinates from an authenticated placement and its resolved backing.
#[derive(Clone, Copy, Debug)]
pub struct Extent {
    /// Byte position in the assembled image.
    pub start: u64,
    /// Number of bytes consumed.
    pub length: u64,
    /// Byte position in the backing file.
    pub offset: u64,
    /// Length measured on the identified file.
    pub capacity: u64,
    /// Identity from the same stat result.
    pub file: FileId,
    /// Index in the distinct backing list.
    pub slot: usize,
}

/// Kernel device number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// Driver number.
    pub major: u32,
    /// Device within the driver.
    pub minor: u32,
}

/// Loop status reported by the kernel.
#[derive(Clone, Copy, Debug)]
pub struct Loop {
    /// Device address used in linear targets.
    pub device: Device,
    /// Kernel backing identity.
    pub file: FileId,
    /// Whether writes are prohibited.
    pub read_only: bool,
    /// Initial byte displacement.
    pub offset: u64,
    /// Optional byte limit, zero for the entire file.
    pub limit: u64,
}

impl Loop {
    /// A read-only, untranslated association with the requested file.
    pub open spec fn matches_file(&self, file: FileId) -> bool {
        self.file == file && self.read_only && self.offset == 0 && self.limit == 0
    }

    /// Check association before refreshing a reused loop.
    pub fn usable(&self, file: FileId) -> (out: bool)
        ensures out == self.matches_file(file),
    {
        self.file.device == file.device && self.file.inode == file.inode
            && self.read_only && self.offset == 0 && self.limit == 0
    }
}

/// Exactly one linear target, in 512-byte sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// First logical sector.
    pub start: u64,
    /// Positive sector count.
    pub length: u64,
    /// Loop device supplying these sectors.
    pub device: Device,
    /// First sector on the loop device.
    pub offset: u64,
}

/// End of a prefix in mathematical bytes, including the empty prefix.
pub open spec fn end(rows: Seq<Extent>, n: int) -> int {
    if n == 0 { 0 } else { rows[n-1].start as int + rows[n-1].length }
}

/// Exact ordered coverage, with both logical and physical sums representable.
pub open spec fn valid(rows: Seq<Extent>, i: int) -> bool {
    let r = rows[i];
    r.start == end(rows, i) && r.length > 0 && end(rows, i+1) <= u64::MAX
        && r.offset as int + r.length <= r.capacity
        && r.start % 512 == 0 && r.length % 512 == 0 && r.offset % 512 == 0
}

/// Checked byte layout retaining the original identities.
pub struct Layout {
    // Immutable admitted order, including repeated uses of the same backing.
    rows: Vec<Extent>,
}

impl Layout {
    #[verifier::type_invariant]
    closed spec fn well_formed(&self) -> bool {
        self.rows.len() > 0 && forall|i: int| 0 <= i < self.rows.len() ==> #[trigger] valid(self.rows@, i)
    }

    /// Original byte coordinates.
    pub closed spec fn extents(&self) -> Seq<Extent> { self.rows@ }

    /// Reject gaps, overlaps, truncation, empty images and partial sectors.
    #[allow(clippy::manual_is_multiple_of, reason = "Verus models remainder directly in the alignment proof")]
    pub fn check(size: u64, rows: Vec<Extent>) -> (out: Option<Self>)
        ensures out.is_some() ==> {
            &&& out.unwrap().extents() == rows@
            &&& rows.len() > 0
            &&& end(rows@, rows.len() as int) == size
            &&& forall|j: int| 0 <= j < rows.len() ==> #[trigger] valid(rows@, j)
        },
    {
        if rows.is_empty() { return None; }
        let mut pos = 0u64;
        let mut i = 0;
        while i < rows.len()
            invariant 0 <= i <= rows.len(), rows.len() > 0, pos == end(rows@, i as int),
                forall|j: int| 0 <= j < i ==> #[trigger] valid(rows@, j),
            decreases rows.len() - i,
        {
            let r = rows[i];
            if r.start != pos || r.length == 0 || r.length > u64::MAX - pos
                || r.offset > r.capacity || r.length > r.capacity - r.offset
                || r.start % 512 != 0 || r.length % 512 != 0 || r.offset % 512 != 0 {
                return None;
            }
            assert(valid(rows@, i as int));
            pos += r.length;
            i += 1;
        }
        if pos != size { return None; }
        Some(Self { rows })
    }

    /// Translate each row once. Unknown inventory cannot yield a plan.
    pub fn bind(&self, observed: Observation, loops: &[Loop]) -> (out: Option<Plan>)
        ensures out.is_some() ==> {
            &&& out.unwrap().observation() == observed
            &&& !(observed.result() is Unknown)
            &&& out.unwrap().instructions().len() == self.extents().len()
            &&& forall|j: int| 0 <= j < self.extents().len() ==>
                represents(self.extents()[j], loops@, #[trigger] out.unwrap().instructions()[j])
        },
    {
        if let Presence::Unknown = observed.presence() { return None; }
        proof { use_type_invariant(self); }
        let mut targets = Vec::with_capacity(self.rows.len());
        let mut i = 0;
        while i < self.rows.len()
            invariant 0 <= i <= self.rows.len(), targets.len() == i, self.well_formed(),
                forall|j: int| 0 <= j < i ==>
                    represents(self.rows@[j], loops@, #[trigger] targets@[j]),
            decreases self.rows.len() - i,
        {
            let r = self.rows[i];
            if r.slot >= loops.len() { return None; }
            let backing = loops[r.slot];
            if !backing.usable(r.file) { return None; }
            let target = Target {
                start: r.start / 512,
                length: r.length / 512,
                device: backing.device,
                offset: r.offset / 512,
            };
            assert(valid(self.rows@, i as int));
            assert(represents(r, loops@, target));
            targets.push(target);
            i += 1;
        }
        Some(Plan { observed, targets })
    }
}

/// The target is derived from this exact extent and its whole-file loop.
pub open spec fn represents(r: Extent, loops: Seq<Loop>, t: Target) -> bool {
    &&& r.slot < loops.len()
    &&& loops[r.slot as int].matches_file(r.file)
    &&& t.device == loops[r.slot as int].device
    &&& t.start as int * 512 == r.start
    &&& t.length > 0 && t.length as int * 512 == r.length
    &&& t.offset as int * 512 == r.offset
}

/// An attachment attempt with immutable expected kernel instructions.
pub struct Plan {
    // Original mapper identity and presence.
    observed: Observation,
    // One linear instruction per original row.
    targets: Vec<Target>,
}

impl Plan {
    /// Inventory that authorized this attempt.
    pub closed spec fn observation(&self) -> Observation { self.observed }

    /// Ordered expected kernel table.
    pub closed spec fn instructions(&self) -> Seq<Target> { self.targets@ }

    /// Expose a create request only for confirmed absence.
    pub fn creation(&self) -> (out: Option<(&str, &[Target])>)
        ensures out.is_some() == (self.observation().result() is Absent),
            out.is_some() ==> out.unwrap().0@ == self.observation().identity()
                && out.unwrap().1@ == self.instructions(),
    {
        match self.observed.presence() {
            Presence::Absent => Some((self.observed.name(), self.targets.as_slice())),
            _ => None,
        }
    }

    /// Activation requires a live read-only mapping and the complete expected table.
    pub fn activate(&self, name: &str, live_read_only: bool, actual: &[Target]) -> (out: Option<Phase>)
        ensures out.is_some() == (live_read_only && name@ == self.observation().identity()
                && actual@ == self.instructions()),
            out.is_some() ==> out.unwrap() is Active,
    {
        if !live_read_only || name != self.observed.name() || actual.len() != self.targets.len() {
            return None;
        }
        let mut i = 0;
        while i < actual.len()
            invariant 0 <= i <= actual.len(), actual.len() == self.targets.len(),
                forall|j: int| 0 <= j < i ==> #[trigger] actual@[j] == self.targets@[j],
            decreases actual.len() - i,
        {
            let a = actual[i];
            let b = self.targets[i];
            if a.start != b.start || a.length != b.length || a.offset != b.offset
                || a.device.major != b.device.major || a.device.minor != b.device.minor {
                assert(actual@[i as int] != self.targets@[i as int]);
                return None;
            }
            i += 1;
        }
        assert(actual@ =~= self.targets@);
        Some(Phase::Active)
    }
}

/// The action allowed before any external effect.
pub enum Setup {
    /// Publish protection before attempting creation.
    Prepare(
        /// Initial lifecycle of the durable reference.
        Phase,
    ),
    /// Inspect the existing consumer without changing its protection.
    Reuse,
}

/// Unique temporary builds cannot adopt an existing name.
pub fn setup(observed: &Observation, exclusive: bool) -> (out: Option<Setup>)
    ensures out.is_some() == (observed.result() is Absent || (!exclusive && observed.result() is Present)),
        out.is_some() ==> (out.unwrap() is Prepare <==> observed.result() is Absent),
        out.is_some() && out.unwrap() is Prepare ==> out.unwrap()->Prepare_0 is Preparing,
{
    match observed.presence() {
        Presence::Absent => Some(Setup::Prepare(Phase::Preparing)),
        Presence::Present if !exclusive => Some(Setup::Reuse),
        _ => None,
    }
}

/// Reconciliation of a previously published matching guest pin after live verification.
pub enum Reuse {
    /// Reuse active protection without another durable write.
    Keep,
    /// Finish an interrupted preparation.
    Complete,
}

/// An outstanding deferred removal precludes reactivation.
pub fn reuse(saved: Phase) -> (out: Option<Reuse>)
    ensures out.is_some() == !(saved is Retiring),
        out.is_some() ==> (out.unwrap() is Keep <==> saved is Active),
        out.is_some() ==> (out.unwrap() is Complete <==> saved is Preparing),
{
    match saved {
        Phase::Active => Some(Reuse::Keep),
        Phase::Preparing => Some(Reuse::Complete),
        Phase::Retiring => None,
    }
}

/// Explicit retirement checks the saved guest owner. A temporary build may
/// remove only its own previously activated mapping.
pub enum Removal {
    /// The guest owner requested a detach.
    Guest,
    /// Current state of an exclusive temporary image build.
    Build(
        /// Phase reached by the current attachment attempt.
        Phase,
    ),
}

/// Bind retirement to the observed name and reject automatic removal after
/// uncertain preparation, including failed creation or failed readback.
pub fn removal(observed: &Observation, intent: Removal) -> (out: Option<(&str, Phase)>)
    ensures out.is_some() == (observed.result() is Present
            && (intent is Guest || intent == Removal::Build(Phase::Active))),
        out.is_some() ==> out.unwrap().0@ == observed.identity() && out.unwrap().1 is Retiring,
{
    match (observed.presence(), intent) {
        (Presence::Present, Removal::Guest | Removal::Build(Phase::Active)) =>
            Some((observed.name(), Phase::Retiring)),
        _ => None,
    }
}

} // verus!
