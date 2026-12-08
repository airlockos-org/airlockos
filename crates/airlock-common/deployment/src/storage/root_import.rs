//! Recover an interrupted root replacement using Qubes' durable start prohibition.
//! A successful Qubes feature write saves qubes.xml. A successful volume import
//! acknowledges the selected image. Both acknowledgments are external evidence.

#![allow(
    clippy::redundant_static_lifetimes,
    reason = "Verus generates accessor signatures that require explicit return lifetimes"
)]

use vstd::prelude::*;

verus! {

/// Qubes checks this VM feature before starting a halted domain.
pub const FEATURE: &'static str = "prohibit-start";

/// Qubes saves the initiating dom0 boot and attempt UUIDs alongside the start prohibition.
pub const BEGIN: &'static str = "airlock-root-import";

/// Qubes accepts completion only for the same outstanding import attempt.
pub const FINISH: &'static str = "airlock-root-installed";

/// Owned value identifying an incomplete Airlock root replacement across dom0 boots.
pub const PENDING: &'static str = "Airlock root disk replacement pending";

/// Metadata can establish that the selected root is installed only outside an interrupted import.
pub fn reusable(reason: &str, metadata_matches: bool) -> (out: bool)
    ensures out == (reason@ != PENDING@ && metadata_matches),
{
    reason != PENDING && metadata_matches
}

/// The daemon checks this under the Qubes event loop before acknowledging a start prohibition.
pub fn can_mark(reason: &str, starting: bool, halted: bool) -> (out: bool)
    ensures out == ((reason@ == PENDING@ || reason@.len() == 0) && !starting && halted),
{
    (reason == PENDING || reason.is_empty()) && !starting && halted
}

/// A staged file may still be in use until its initiating dom0 boot has ended.
pub fn abandoned(reason: &str, previous: &str, current: &str) -> (out: bool)
    ensures out == (reason@ == PENDING@ && previous@.len() > 0 && previous@ != current@),
{
    reason == PENDING && !previous.is_empty() && previous != current
}

/// A delayed completion can only lift its own outstanding start prohibition.
pub fn owns(reason: &str, pending: &str, completion: &str) -> (out: bool)
    ensures out == (reason@ == PENDING@ && pending@.len() > 0 && pending@ == completion@),
{
    reason == PENDING && !pending.is_empty() && pending == completion
}

/// Qubes acknowledgments trusted by the verified replacement sequence. An import error can
/// follow a disk write, so the start prohibition must survive both outcomes.
pub trait RootIo {
    /// Transport or storage failure returned to the coordinator.
    type Error;

    /// VM and attempt durably marked by the last successful prohibition.
    spec fn prohibited(&self) -> Option<(Seq<char>, Seq<char>)>;

    /// VM and image from the most recent successful import acknowledgment.
    spec fn installed(&self) -> Option<(Seq<char>, Seq<char>)>;

    /// Save the prohibition and confirm that a racing start cannot proceed.
    fn prohibit(&mut self, domain: &str, attempt: &str) -> (out: Result<(), Self::Error>)
        ensures out.is_ok() ==> final(self).prohibited() == Some((domain@, attempt@));

    /// Dispatch the exact import. A failed or lost reply leaves the disk uncertain.
    fn import(&mut self, domain: &str, args: &[String]) -> (out: Result<(), Self::Error>)
        requires old(self).prohibited().is_some(), old(self).prohibited().unwrap().0 == domain@, args.len() == 3,
            args[0]@ == "import"@, args[1]@ == domain@ + ":root"@,
        ensures final(self).prohibited() == old(self).prohibited(),
            out.is_ok() ==> final(self).installed() == Some((domain@, args[2]@));
}

/// Exact VM and selected image retained from the caller's checked import arguments.
pub struct Replacement {
    // The VM whose start prohibition also protects this import.
    domain: String,
    // Fresh dom0 boot and operation UUIDs required again for completion.
    attempt: String,
    // Original arguments to Qubes, including its root-volume target and image.
    args: Vec<String>,
}

impl View for Replacement {
    type V = (String, Vec<String>, String);

    closed spec fn view(&self) -> Self::V { (self.domain, self.args, self.attempt) }
}

/// The Qubes arguments identify exactly the retained VM root.
pub closed spec fn bound(request: &Replacement) -> bool {
    request.args.len() == 3 && request.args[0]@ == "import"@
        && request.args[1]@ == request.domain@ + ":root"@
}

impl Replacement {
    /// Bind the start prohibition to the same VM and image requested by the storage authority.
    pub fn new(domain: &str, image: &str, args: Vec<String>, attempt: String) -> (out: Option<Self>)
        ensures out.is_some() ==> bound(&out.unwrap()) && out.unwrap()@.0@ == domain@
            && out.unwrap()@.2 == attempt && out.unwrap()@.1 == args && args.len() == 3 && args[2]@ == image@
            && args[0]@ == "import"@ && args[1]@ == domain@ + ":root"@,
    {
        let mut volume = domain.to_string();
        volume.push_str(":root");
        if args.len() != 3 || args[0].as_str() != "import" || args[1] != volume
            || args[2].as_str() != image || image.is_empty() || attempt.is_empty() { return None; }
        Some(Self { domain: domain.to_string(), args, attempt })
    }

    /// Drive both Qubes calls in order. Only the success path can create installation evidence.
    pub fn install<I: RootIo>(self, io: &mut I) -> (out: Result<Installed, I::Error>)
        requires bound(&self),
        ensures out is Ok ==> out->Ok_0@ == self@
            && final(io).installed() == Some((self@.0@, self@.1[2]@))
            && final(io).prohibited() == Some((self@.0@, self@.2@)),
    {
        io.prohibit(self.domain.as_str(), self.attempt.as_str())?;
        io.import(self.domain.as_str(), self.args.as_slice())?;
        Ok(Installed { request: self })
    }
}

/// Volatile evidence that Qubes acknowledged this selected image in this attempt.
pub struct Installed {
    // Crash recovery must obtain fresh evidence by repeating the selected import.
    request: Replacement,
}

impl View for Installed {
    type V = (String, Vec<String>, String);

    closed spec fn view(&self) -> Self::V { self.request@ }
}

impl Installed {
    /// VM whose outstanding prohibition must still belong to this import.
    pub fn domain(&self) -> (out: &str)
        ensures out@ == self@.0@,
    { self.request.domain.as_str() }

    /// Release only this VM after its boot metadata was successfully published.
    pub fn release(self, published: bool, reason: &str) -> (out: Option<(String, String)>)
        ensures out.is_some() == (published && reason@ == PENDING@), out.is_some() ==> out.unwrap() == (self@.0, self@.2),
    { if published && reason == PENDING { Some((self.request.domain, self.request.attempt)) } else { None } }
}

}
