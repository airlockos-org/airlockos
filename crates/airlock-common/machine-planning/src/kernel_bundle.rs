//! A Qubes kernel name is write-once for its contents. A legacy installation may be
//! exchanged only for the same contents. The adapter compares complete bundles under
//! the directory lock, syncs staging, uses Linux NOREPLACE/EXCHANGE, then syncs both
//! rename parents before returning success. Storage must honor atomic rename and fsync.

use vstd::prelude::*;

verus! {

/// Observation under the installer lock, before considering publication.
#[derive(PartialEq, Eq, Debug)]
pub enum Existing {
    /// No directory entry. A dangling symlink counts as a conflict.
    Absent,
    /// Exact self-contained installation with the current receipt.
    Current,
    /// Same complete files, but requiring adoption or materialization of links.
    EqualLegacy,
    /// Different, incomplete, or unrelated directory entry.
    Conflict,
}

/// The only permitted changes at a kernel name.
#[derive(PartialEq, Eq, Debug)]
pub enum Publication {
    /// Insert a new directory without displacing another entry.
    Create,
    /// Atomically exchange two complete, byte-equivalent directories.
    Adopt,
}

/// The requested contents cannot safely occupy this name.
#[derive(Debug, PartialEq, Eq)]
pub struct Conflict;

/// A catalog entry cannot change meaning while any guest can still select it.
pub open spec fn decision(existing: Existing) -> Result<Option<Publication>, Conflict> {
    match existing {
        Existing::Absent => Ok(Some(Publication::Create)),
        Existing::EqualLegacy => Ok(Some(Publication::Adopt)),
        Existing::Current => Ok(None),
        Existing::Conflict => Err(Conflict),
    }
}

/// Decide whether to stage an installation, reuse the existing one, or reject the request.
pub fn plan(existing: &Existing) -> (out: Result<Option<Publication>, Conflict>)
    ensures out == decision(*existing),
{
    match existing {
        Existing::Absent => Ok(Some(Publication::Create)),
        Existing::EqualLegacy => Ok(Some(Publication::Adopt)),
        Existing::Current => Ok(None),
        Existing::Conflict => Err(Conflict),
    }
}

/// Abstract contents at a Qubes name. Each map entry denotes a complete, selectable bundle of that identity.
pub open spec fn installed(before: Map<int, int>, name: int, id: int) -> Map<int, int> {
    before.insert(name, id)
}

/// Crash recovery may expose either side of the atomic rename before the directory
/// barrier, and only the new state afterwards. Staging is never a selectable name.
/// Every previously selectable name keeps its exact contents in either outcome.
pub proof fn crash_preserves_selections(before: Map<int, int>, name: int, id: int,
    existing: Existing, publication: Publication, barrier: bool, rename_survives: bool)
    requires
        existing == Existing::Absent ==> !before.contains_key(name),
        existing == Existing::EqualLegacy ==> before.contains_key(name) && before[name] == id,
        decision(existing) == Ok(Some(publication)),
    ensures ({
        let recovered = if barrier || rename_survives { installed(before, name, id) } else { before };
        &&& forall |selected: int| before.contains_key(selected) ==>
            recovered.contains_key(selected) && recovered[selected] == before[selected]
        &&& barrier ==> recovered.contains_key(name) && recovered[name] == id
    })
{}
}
