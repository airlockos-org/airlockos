//! Bind a Linux guest's selected system to its freshly mounted read-only EROFS store.
//! Linux supplies block identities and enforces the two-device mount. PID 1 owns the guest
//! mount namespace throughout inspection and handoff. The store contents are trusted deployment inputs.

use crate::linux::GuestBoot;
use vstd::prelude::*;

verus! {

/// Linux device numbers observed for one fresh mount and its executable files.
pub struct MountFacts {
    /// Block device supplied as the EROFS source.
    pub metadata: u64,
    /// Block device supplied as the sole EROFS external data device.
    pub data: u64,
    /// Filesystem device at the published store root.
    pub mounted: u64,
    /// Filesystem device containing the selected executable activation program.
    pub activate: u64,
    /// Filesystem device containing the selected executable init.
    pub init: u64,
    /// Live read-only flag at the published store root.
    pub read_only: bool,
}

/// Kernel adapter for PID 1. Success means a newly created EROFS instance used exactly
/// these block devices, and both executable paths resolved inside that store for this system.
pub trait MountIo {
    /// Mount or observation failure reported to early init.
    type Error;

    /// Last successful fresh mount, including its input paths and observations.
    spec fn last(&self) -> Option<(Seq<char>, Seq<char>, Seq<char>, MountFacts)>;

    /// Establish the mount and inspect its visible root, activation program and init.
    fn mount(&mut self, metadata: &str, data: &str, system: &str) -> (out: Result<MountFacts, Self::Error>)
        ensures out.is_ok() ==> final(self).last() == Some((metadata@, data@, system@, out->Ok_0));
}

/// Evidence retained for the exact system whose activation and init were inspected.
pub struct AcceptedStore<'a> {
    // Borrowing prevents mutation of the selected system through handoff.
    system: &'a str,
}

impl<'a> AcceptedStore<'a> {
    /// Obtain the original system path for activation and the PID 1 handoff.
    pub fn system(&self) -> (out: &'a str)
        ensures out@ == self.system_view(),
    { self.system }

    /// System whose startup executables were accepted.
    pub closed spec fn system_view(&self) -> Seq<char> { self.system@ }
}

/// Require distinct disks and both executable files on the same read-only metadata filesystem.
pub open spec fn matches_store(facts: MountFacts) -> bool {
    facts.read_only && facts.metadata != facts.data && facts.mounted == facts.metadata
        && facts.activate == facts.mounted && facts.init == facts.mounted
}

/// Check the kernel observations used by the boot decision.
fn accepts(facts: &MountFacts) -> (ok: bool)
    ensures ok == matches_store(*facts),
{
    facts.read_only && facts.metadata != facts.data && facts.mounted == facts.metadata
        && facts.activate == facts.mounted && facts.init == facts.mounted
}

impl GuestBoot {
    /// A named metadata device is binding. A legacy boot line can use the discovered candidate.
    pub open spec fn allows_mount(&self, candidate: Seq<char>) -> bool {
        self.format@ == "erofs"@ && self.blob_device@.len() > 0 && candidate.len() > 0
            && (self.device.is_some() ==> self.device.unwrap()@ == candidate)
    }

    /// Try a discovered device only for legacy selections without an explicit metadata device.
    /// A successful result always carries the original selected system. The adapter receives
    /// its exact two paths before any kernel evidence can be accepted.
    pub fn mount_store<'a, I: MountIo>(&'a self, candidate: &str, io: &mut I)
        -> (out: Result<Option<AcceptedStore<'a>>, I::Error>)
        ensures
            !self.allows_mount(candidate@) ==> out == Ok(None) && final(io).last() == old(io).last(),
            self.allows_mount(candidate@) && out.is_ok() ==> final(io).last().is_some()
                && final(io).last().unwrap().0 == candidate@ && final(io).last().unwrap().1 == self.blob_device@
                && final(io).last().unwrap().2 == self.system@
                && out->Ok_0.is_some() == matches_store(final(io).last().unwrap().3),
            out.is_ok() && out->Ok_0.is_some() ==> self.allows_mount(candidate@)
                && out->Ok_0.unwrap().system_view() == self.system@,
    {
        if self.format.as_str() != "erofs" || self.blob_device.is_empty() || candidate.is_empty() {
            return Ok(None);
        }
        match &self.device {
            Some(selected) if selected.as_str() != candidate => return Ok(None),
            _ => {}
        }
        assert(self.format@ == "erofs"@);
        assert(candidate@.len() > 0 && self.blob_device@.len() > 0);
        assert(self.device.is_some() ==> self.device.unwrap()@ == candidate@);
        let facts = io.mount(candidate, self.blob_device.as_str(), self.system.as_str())?;
        assert(io.last() == Some((candidate@, self.blob_device@, self.system@, facts)));
        if accepts(&facts) { Ok(Some(AcceptedStore { system: self.system.as_str() })) }
        else { Ok(None) }
    }
}

}
