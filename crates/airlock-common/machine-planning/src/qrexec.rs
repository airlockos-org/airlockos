//! Authorize machine observations and check installed routes between guests and dom0.

use vstd::prelude::*;

verus! {

/// Operations that a guest may ask dom0 to inspect. Only a prune plan carries a target.
pub enum Observation<R, T> {
    /// Current deployment state.
    Status,
    /// Retired data and expiry dates.
    TrashList,
    /// Recorded releases and their retention state.
    ReleaseList,
    /// References that would block pruning this release under the supplied expiry exceptions.
    PrunePlan(R, Vec<T>),
}

/// Classification of a decoded machine-control request before the guest transport can use it.
pub enum GuestControl<R, T> {
    /// The original observation, including any release and exception identities.
    Observe(Observation<R, T>),
    /// Complete verification, resume or roll back the current operation.
    Recovery,
    /// Change release retention or destroy recorded data.
    Maintenance,
}

impl<R, T> GuestControl<R, T> {
    /// Select the qrexec argument a client must request.
    pub fn argument(&self) -> (arg: &'static str)
        ensures arg@ == match self {
            Self::Observe(_) => "status"@, Self::Recovery => "recovery"@,
            Self::Maintenance => "maintenance"@,
        },
    {
        match self {
            Self::Observe(_) => "status", Self::Recovery => "recovery",
            Self::Maintenance => "maintenance",
        }
    }

    /// Guests have observation authority only. Bind the original target to the authenticated route.
    pub fn authorize(self, caller: &str, argument: &str) -> (result: Option<Observation<R, T>>)
        ensures result == match self {
            Self::Observe(obs) if (caller@ == "sys-ctrl"@ || caller@ == "usr-assistant"@)
                && argument@ == "status"@ => Some(obs),
            _ => None,
        },
    {
        match self {
            Self::Observe(obs) if (caller == "sys-ctrl" || caller == "usr-assistant")
                && argument == "status" => Some(obs),
            _ => None,
        }
    }
}

/// A required call identifies both the protocol and which endpoint initiates it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// The controller observes dom0 deployment state.
    Controller,
    /// The development CLI observes dom0 deployment state.
    Assistant,
    /// Dom0 streams physical device events to the configured input receiver.
    InputDevice,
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
            Self::InputDevice => "airlock.InputDevice"@,
            Self::Receiver => "airlock.InputReceiverReady"@,
            Self::Ready | Self::Retrying => "airlock.InputInitialization"@,
        },
    {
        match self {
            Self::Controller | Self::Assistant => "airlock.Ctrl.MachineControl",
            Self::InputDevice => "airlock.InputDevice",
            Self::Receiver => "airlock.InputReceiverReady",
            Self::Ready | Self::Retrying => "airlock.InputInitialization",
        }
    }

    /// Service argument without the Qubes separator.
    pub fn argument(self) -> (arg: &'static str)
        ensures arg@ == match self { Self::Controller | Self::Assistant => "status"@, Self::Ready => "ready"@, Self::Retrying => "retrying"@, _ => ""@ },
    {
        match self {
            Self::Controller | Self::Assistant => "status",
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
            && (input ==> self.routes().contains(Call::InputDevice) && self.routes().contains(Call::Receiver) && self.routes().contains(Call::Ready)
                && self.routes().contains(Call::Retrying))),
    {
        (!controller || self.contains(Call::Controller)) && (!assistant || self.contains(Call::Assistant))
        && (!input || (self.contains(Call::InputDevice) && self.contains(Call::Receiver) && self.contains(Call::Ready) && self.contains(Call::Retrying)))
    }
}

}
