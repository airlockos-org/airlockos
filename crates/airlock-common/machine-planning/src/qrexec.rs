//! Required calls between the controller, dom0 and the physical input receiver.

use vstd::prelude::*;

verus! {

/// A required call identifies both the protocol and which endpoint initiates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// The controller manages the machine through dom0.
    Controller,
    /// The development CLI manages the machine through dom0.
    Assistant,
    /// Dom0 polls the configured input receiver.
    Receiver,
    /// Dom0 releases the receiver's graphical login.
    Ready,
    /// Dom0 reports that input initialization is being retried.
    Retrying,
}

impl Call {
    /// Qubes service name used by both callers and installed handlers.
    pub fn service(self) -> (name: &'static str)
        ensures name@ == match self {
            Self::Controller | Self::Assistant => "airlock.Ctrl.MachineControl"@,
            Self::Receiver => "airlock.InputReceiverReady"@,
            Self::Ready | Self::Retrying => "airlock.InputInitialization"@,
        },
    {
        match self {
            Self::Controller | Self::Assistant => "airlock.Ctrl.MachineControl",
            Self::Receiver => "airlock.InputReceiverReady",
            Self::Ready | Self::Retrying => "airlock.InputInitialization",
        }
    }

    /// Service argument without the Qubes separator.
    pub fn argument(self) -> (arg: &'static str)
        ensures arg@ == match self { Self::Ready => "ready"@, Self::Retrying => "retrying"@, _ => ""@ },
    {
        match self {
            Self::Ready => "ready",
            Self::Retrying => "retrying",
            _ => "",
        }
    }

    /// Source of a policy-mediated call. Dom0 contacts input receivers directly.
    pub fn caller(self) -> (name: Option<&'static str>)
        ensures match self {
            Self::Controller => name == Some("sys-ctrl"),
            Self::Assistant => name == Some("usr-assistant"),
            _ => name.is_none(),
        },
    {
        match self {
            Self::Controller => Some("sys-ctrl"),
            Self::Assistant => Some("usr-assistant"),
            _ => None,
        }
    }
}

/// Calls supported by observed handlers and their corresponding Qubes transport.
pub struct CheckedRoutes {
    // Each entry represents a successful observation for exactly this route.
    routes: Vec<Call>,
}

impl CheckedRoutes {
    /// Calls already accepted for this machine.
    pub closed spec fn routes(&self) -> Seq<Call> { self.routes@ }

    /// Start with no handler or policy evidence.
    pub fn empty() -> (result: Self)
        ensures result.routes() == Seq::<Call>::empty(),
    { Self { routes: Vec::new() } }

    /// Record an installed handler. Machine-control routes also require an affirmative policy decision.
    pub fn observe(&mut self, call: Call, executable: bool, policy: Option<bool>) -> (accepted: bool)
        ensures accepted == (executable && match call {
            Call::Controller | Call::Assistant => policy == Some(true),
            _ => policy.is_none(),
        }),
        final(self).routes() == (if accepted { old(self).routes().push(call) } else { old(self).routes() }),
    {
        let permitted = match call {
            Call::Controller | Call::Assistant => matches!(policy, Some(true)),
            _ => policy.is_none(),
        };
        if executable && permitted {
            self.routes.push(call);
            true
        } else { false }
    }

    fn contains(&self, call: Call) -> (found: bool)
        ensures found == self.routes().contains(call),
    {
        let mut i = 0;
        while i < self.routes.len()
            invariant i <= self.routes.len(), forall|j: int| 0 <= j < i ==> #[trigger] self.routes@[j] != call,
            decreases self.routes.len() - i,
        {
            if self.routes[i] as u8 == call as u8 { return true; }
            i += 1;
        }
        false
    }

    /// Success requires every enabled source and every required direct input call.
    pub fn complete(&self, controller: bool, assistant: bool, input: bool) -> (ok: bool)
        ensures ok == ((controller ==> self.routes().contains(Call::Controller))
            && (assistant ==> self.routes().contains(Call::Assistant))
            && (input ==> self.routes().contains(Call::Receiver) && self.routes().contains(Call::Ready)
                && self.routes().contains(Call::Retrying))),
    {
        (!controller || self.contains(Call::Controller)) && (!assistant || self.contains(Call::Assistant))
        && (!input || (self.contains(Call::Receiver) && self.contains(Call::Ready) && self.contains(Call::Retrying)))
    }
}

}
