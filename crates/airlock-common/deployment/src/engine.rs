//! Deterministic sequencing for one authorized activation, resume or rollback.
//!
//! An engine can only start by consuming a published attempt's readiness. No journal
//! phase can recreate it. Recovery reconciles the endpoints and starts a new attempt.
//! The adapter supplies truthful acknowledgments after its journal barriers and typed
//! effect requests succeed. A command alone grants no permission to run a helper.

use crate::operation::{AttemptId, DurableOperation, IntentBinding};
use vstd::prelude::*;

verus! {

/// Optional work fixed by the preflight intent before the first command.
#[derive(Clone, Copy)]
pub struct Route {
    /// The approved plan includes private-volume transfers.
    pub copies: bool,
    /// Preflight captured windows that must be checked after guest verification.
    pub reconnect: bool,
}

/// The only outstanding command, or the final disposition of this attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Pin the host, controller and guest generations.
    Stage,
    /// Prepare a protected, unselected host boot.
    PrepareBoot,
    /// Prepare retirement records and durably publish the selected release.
    SaveSelection,
    /// Stop planned guests and reobserve quiescence before retirement.
    Stop,
    /// Retire guests using the prepared records.
    Retire,
    /// Reobserve quiescence and require the exact setup completion report.
    Configure,
    /// Reconcile the approved private-volume transfers.
    CopyPrivate,
    /// Restore retained guests under their recorded identities.
    Restore,
    /// Start the approved guest set in dependency order.
    Start,
    /// Collect fresh topology and generation evidence.
    Verify,
    /// Verify preserved GUI sessions.
    Reconnect,
    /// Save the host binding for the verified guests without selecting it.
    BindBoot,
    /// Make the acknowledged binding discoverable to recovery.
    JournalBinding,
    /// Ask storage to select the journaled binding.
    SelectBoot,
    /// Recheck release and boot identity and publish the verified outcome.
    Publish,
    /// Outcome publication succeeded.
    Done,
    /// An interruption before the binding barrier permits a failure record.
    RecordFailure,
    /// The binding or outcome may be durable. Leave the journal untouched.
    PreserveJournal,
}

/// Receipts from the trusted adapter. An error always yields Interrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Host and guest generations checked.
    Staged,
    /// Host boot artifacts sealed and checkpointed.
    BootPrepared,
    /// Retirement records and selected release saved.
    SelectionSaved,
    /// Fresh inventory confirms all required stops.
    Stopped,
    /// Retirements reconciled.
    Retired,
    /// Configuration rechecked and setup result matched.
    Configured,
    /// All planned copies reconciled.
    Copied,
    /// Restoration reconciled.
    Restored,
    /// Start requests returned or guests were already running.
    Started,
    /// Live observations matched this attempt.
    Verified,
    /// Preserved GUI sessions checked.
    Reconnected,
    /// Storage confirmed the expected binding digest.
    Bound,
    /// The deployment journal acknowledged that binding.
    BindingJournaled,
    /// Storage acknowledged boot selection.
    BootSelected,
    /// Verified outcome publication succeeded.
    Published,
    /// No reliable acknowledgment for the outstanding command.
    Interrupted,
}

/// Volatile cursor. Only the executing adapter retains the actual effect capabilities.
pub struct Engine {
    // No later observation may change the approved optional work.
    route: Route,
    // Await exactly one acknowledgment before issuing more work.
    command: Command,
}

impl Engine {
    /// Enter exactly once after matching the complete published intent.
    pub fn begin(
        gate: &mut DurableOperation, attempt: &AttemptId, intent: &IntentBinding, route: Route,
    ) -> (out: Option<Self>)
        ensures
            out.is_some() == (final(gate)@.gate.stage is Executing),
            out.is_some() ==> out.unwrap().current() is Stage,
            out.is_some() ==> out.unwrap().path() == route,
            final(gate)@.authority == old(gate)@.authority,
    {
        if gate.begin(attempt, intent) {
            Some(Self { route, command: Command::Stage })
        } else {
            None
        }
    }

    /// Command awaiting evidence.
    pub closed spec fn current(&self) -> Command { self.command }

    /// Required optional work remains fixed across every transition.
    pub closed spec fn path(&self) -> Route { self.route }

    /// Inspect the outstanding command without acknowledging it.
    pub fn command(&self) -> (out: Command)
        ensures out == self.current(),
    { self.command }

    /// Check the intended acknowledgment before running its adapter. This leaves the
    /// cursor untouched until the caller has the actual result of the requested effect.
    pub fn expects(&self, evidence: Evidence) -> (ok: bool)
        ensures
            ok ==> !(evidence is Interrupted),
            forall|next: Command| #[trigger] valid_step(self.current(), evidence, self.path(), next)
                ==> (ok == (!(next is RecordFailure) && !(next is PreserveJournal))),
    {
        let next = transition(self.command, evidence, self.route);
        !matches!(next, Command::RecordFailure | Command::PreserveJournal)
    }

    /// Invalid, repeated and interrupted acknowledgments cannot dispatch another effect.
    pub fn observe(&mut self, evidence: Evidence)
        ensures
            final(self).path() == old(self).path(),
            valid_step(old(self).current(), evidence, old(self).path(), final(self).current()),
    {
        self.command = transition(self.command, evidence, self.route);
    }
}

/// Every effect has one required predecessor, except for explicitly optional work.
/// A lost journal acknowledgment is already uncertain, even before boot selection.
pub open spec fn valid_step(c: Command, e: Evidence, r: Route, n: Command) -> bool {
    &&& !(n is Stage)
    &&& (n is PrepareBoot) == (c is Stage && e is Staged)
    &&& (n is SaveSelection) == (c is PrepareBoot && e is BootPrepared)
    &&& (n is Stop) == (c is SaveSelection && e is SelectionSaved)
    &&& (n is Retire) == (c is Stop && e is Stopped)
    &&& (n is Configure) == (c is Retire && e is Retired)
    &&& (n is CopyPrivate) == (c is Configure && e is Configured && r.copies)
    &&& (n is Restore) == ((c is Configure && e is Configured && !r.copies)
        || (c is CopyPrivate && e is Copied))
    &&& (n is Start) == (c is Restore && e is Restored)
    &&& (n is Verify) == (c is Start && e is Started)
    &&& (n is Reconnect) == (c is Verify && e is Verified && r.reconnect)
    &&& (n is BindBoot) == ((c is Verify && e is Verified && !r.reconnect)
        || (c is Reconnect && e is Reconnected))
    &&& (n is JournalBinding) == (c is BindBoot && e is Bound)
    &&& (n is SelectBoot) == (c is JournalBinding && e is BindingJournaled)
    &&& (n is Publish) == (c is SelectBoot && e is BootSelected)
    &&& (n is Done) == (c is Publish && e is Published)
    &&& (n is RecordFailure || n is PreserveJournal ==> ((n is PreserveJournal) ==
        (c is JournalBinding || c is SelectBoot || c is Publish || c is Done || c is PreserveJournal)))
}

fn transition(c: Command, e: Evidence, r: Route) -> (n: Command)
    ensures valid_step(c, e, r, n),
{
    match (c, e) {
        (Command::Stage, Evidence::Staged) => Command::PrepareBoot,
        (Command::PrepareBoot, Evidence::BootPrepared) => Command::SaveSelection,
        (Command::SaveSelection, Evidence::SelectionSaved) => Command::Stop,
        (Command::Stop, Evidence::Stopped) => Command::Retire,
        (Command::Retire, Evidence::Retired) => Command::Configure,
        (Command::Configure, Evidence::Configured) =>
            if r.copies { Command::CopyPrivate } else { Command::Restore },
        (Command::CopyPrivate, Evidence::Copied) => Command::Restore,
        (Command::Restore, Evidence::Restored) => Command::Start,
        (Command::Start, Evidence::Started) => Command::Verify,
        (Command::Verify, Evidence::Verified) =>
            if r.reconnect { Command::Reconnect } else { Command::BindBoot },
        (Command::Reconnect, Evidence::Reconnected) => Command::BindBoot,
        (Command::BindBoot, Evidence::Bound) => Command::JournalBinding,
        (Command::JournalBinding, Evidence::BindingJournaled) => Command::SelectBoot,
        (Command::SelectBoot, Evidence::BootSelected) => Command::Publish,
        (Command::Publish, Evidence::Published) => Command::Done,
        (Command::JournalBinding | Command::SelectBoot | Command::Publish
            | Command::Done | Command::PreserveJournal, _) => Command::PreserveJournal,
        _ => Command::RecordFailure,
    }
}

} // verus!
