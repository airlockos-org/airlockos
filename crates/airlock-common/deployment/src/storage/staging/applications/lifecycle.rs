//! Decisions under the pool lock. The current symlink is the commit point.
//! Neither a guest reply nor the direction of a recovery attempt selects a disk.

use vstd::prelude::*;

verus! {

/// A journal can describe both sides of a publication until its final write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Committed {
    /// The existing selection is still current.
    Original,
    /// The pointer switched before the session write completed.
    Pending,
}

/// A third generation or a missing pointer must never select either binding.
pub fn committed(original: u64, pending: Option<u64>, current: Option<u64>)
    -> (out: Option<Committed>)
    ensures
        (out == Some(Committed::Original)) <==> (original > 0 && current == Some(original)),
        (out == Some(Committed::Pending)) <==> (original > 0 && current != Some(original)
            && pending == current && current.is_some() && current.unwrap() > 0),
{
    let id = current?;
    if original == 0 || id == 0 { return None; }
    if original == id { return Some(Committed::Original); }
    match pending {
        Some(next) if next == id => Some(Committed::Pending),
        _ => None,
    }
}

/// During rollback an untouched VM still boots the rollback target. A session
/// may keep an older physical boot disk, but its logical selection must agree.
pub fn endpoint(from: u64, to: u64, current: Option<u64>, recorded: Option<u64>)
    -> (out: Option<u64>)
    ensures
        out.is_some() <==> (current.is_some() && from > 0 && to > 0 && from != to
            && (current == Some(from) || current == Some(to))
            && (recorded.is_none() || recorded == current)),
        out.is_some() ==> out == current,
{
    let id = current?;
    if from == 0 || to == 0 || from == to || (id != from && id != to) { return None; }
    match recorded {
        Some(selected) if selected != id => None,
        _ => Some(id),
    }
}

/// A halted pair cannot be reused on the next start until retirement finishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    /// Normal callback on the current boot pair.
    Continue,
    /// Both stop callbacks released their pins. Finish interrupted cleanup.
    Collapse,
    /// A new host boot independently proves the previous guest is gone.
    Release,
}

/// Never infer a halt from missing files alone or retire a partially stopped pair.
pub fn resolve_boot(same_host: bool, stopping: bool, metadata: bool, data: bool)
    -> (out: Option<Boot>)
    ensures
        (out == Some(Boot::Continue)) <==> (same_host && !stopping),
        (out == Some(Boot::Collapse)) <==> (same_host && stopping && !metadata && !data),
        (out == Some(Boot::Release)) <==> !same_host,
        out.is_none() <==> (same_host && stopping && (metadata || data)),
{
    if !same_host { Some(Boot::Release) }
    else if !stopping { Some(Boot::Continue) }
    else if metadata || data { None }
    else { Some(Boot::Collapse) }
}

}
