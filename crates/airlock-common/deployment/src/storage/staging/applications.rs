//! Allow only a new closure on an otherwise identical checked Linux boot pair.
//! Machine topology equality and disk authentication are adapter obligations.

pub mod lifecycle;

#[cfg(verus_keep_ghost)]
use super::Resolution;

use super::{SelectedGeneration, Selection, StagedBackend};
use vstd::prelude::*;

verus! {

/// The only differences are the new retained generation and closure source.
pub open spec fn compatible(a: Selection, b: Selection) -> bool {
    a.generation > 0 && b.generation > 0 && a.generation != b.generation
        && a.source@ != b.source@ && a.domain@ == b.domain@ && a.system@ == b.system@
        && a.root@ == b.root@ && a.kernel@ == b.kernel@ && a.mode@ == b.mode@
        && a.device@ == b.device@ && a.blob_device@ == b.blob_device@
        && a.mountpoint@ == b.mountpoint@ && a.backend@ == b.backend@
}

/// Reject substitutions before any live mount, device attachment or selection.
pub fn compatible_pair(a: &Selection, b: &Selection) -> (out: bool)
    ensures out == compatible(*a, *b),
{
    a.generation > 0 && b.generation > 0 && a.generation != b.generation
        && a.source.as_str() != b.source.as_str() && a.domain.as_str() == b.domain.as_str()
        && a.system.as_str() == b.system.as_str() && a.root.as_str() == b.root.as_str()
        && a.kernel.as_str() == b.kernel.as_str() && a.mode.as_str() == b.mode.as_str()
        && a.device.as_str() == b.device.as_str() && a.blob_device.as_str() == b.blob_device.as_str()
        && a.mountpoint.as_str() == b.mountpoint.as_str() && a.backend.as_str() == b.backend.as_str()
}

/// Borrow the actual staged selection, never a generation supplied at dispatch.
pub struct Update<'a> {
    // Original committed baseline checked by the storage adapter.
    previous: &'a Selection,
    // Borrowing the staged backend also bounds the executing authority's lifetime.
    next: &'a Selection,
}

impl<'a> View for Update<'a> {
    type V = (Selection, Selection);

    closed spec fn view(&self) -> Self::V { (*self.previous, *self.next) }
}

impl<'a> Update<'a> {
    /// Unstaged and unretained backends grant no live-update authority.
    pub fn check(staged: &'a StagedBackend<'_>, prior: &'a SelectedGeneration) -> (out: Option<Self>)
        ensures out.is_some() ==> out.unwrap()@.0 == prior@ && compatible(prior@, out.unwrap()@.1),
            match staged@.1 {
                Resolution::Retained(s) => out.is_some() == compatible(prior@, s@)
                    && (out.is_some() ==> out.unwrap()@.1 == s@),
                _ => out.is_none(),
            },
    {
        let previous = prior.selection();
        let next = staged.selected()?.selection();
        if !compatible_pair(previous, next) { return None; }
        Some(Self { previous, next })
    }

    /// Return only the two checked identities in their original order.
    pub fn pair(&self) -> (out: (&Selection, &Selection))
        ensures *out.0 == self@.0 && *out.1 == self@.1,
    { (self.previous, self.next) }
}

}
