//! Restart a native firewall through ordinary Qubes lifecycle operations when
//! its upstream incarnation changes. Asyncio supplies tasks and locks; the
//! verified planner supplies consuming transition tickets. No guest transport
//! is reopened, no client is reassigned and no independent daemon is added.
//!
//! One task per VM remains owned until its Qubes operation settles. Explicit
//! shutdown/kill requests revoke intent but do not cancel uncertain effects.
//! Qubes' startup lock prevents replacing the domain while an automatic stop
//! is outstanding. Its start/pre-spawn/XML/unpause boundaries recheck queued
//! activation, including cancellation and a changed reviewed generation.

mod task;

use super::{artifact, network};
use airlock_machine_planning::network_recovery::{Binding, Power, Recovery, Stage, Ticket};
use airlock_nix_core::hermit_artifact::Descriptor;
use pyo3::{prelude::*, types::PyType};
use task::{Complete, Effect, Pending, own_task, schedule};

/// Private runtime state, separate from persistent Qubes features and policy.
const ATTRIBUTE: &str = "_airlock_native_network_recovery";

/// Snapshot observations accompanying the verified transition, never standalone permission.
struct Context {
    /// Exact registered guest identity in the reviewed topology.
    name: String,
    /// Authenticated executable/capability selected by that generation.
    image: Descriptor,
    /// Protected topology path selecting the original relationships.
    generation: String,
    /// Weak reference prevents retaining a removed provider through the VM collection.
    provider: Py<PyAny>,
    /// Protected original challenge distinguishes reuse of a numeric domain ID.
    challenge: String,
}

impl Context {
    /// Copy observations for one owned asynchronous attempt, without copying its ticket.
    fn snapshot(&self, py: Python<'_>) -> Self {
        Self {
            name: self.name.clone(),
            image: self.image.clone(),
            generation: self.generation.clone(),
            provider: self.provider.clone_ref(py),
            challenge: self.challenge.clone(),
        }
    }

    /// Recheck registration, generation, artifact and exact provider object at an effect boundary.
    fn peer(&self, vm: &Bound<'_, PyAny>) -> PyResult<u16> {
        let provider = self.provider.bind(vm.py()).call0()?;
        if provider.is_none()
            || vm.getattr("name")?.extract::<String>()? != self.name
            || !vm
                .getattr("app")?
                .getattr("domains")?
                .get_item(&self.name)?
                .is(vm)
            || !vm.getattr("netvm")?.is(&provider)
            || generation(vm)? != self.generation
            || artifact(vm)? != self.image
        {
            return Ok(0);
        }
        network::validate_provider(vm, &self.image)?;
        Ok(match power(&provider)? {
            Power::Running { xid } => xid,
            _ => 0,
        })
    }

    /// A live domain must still carry the original protected challenge before it is stopped.
    fn original_power(&self, vm: &Bound<'_, PyAny>) -> PyResult<Power> {
        let observed = power(vm)?;
        if let Power::Running { xid } = observed {
            let boot = airlock_dom0_hermit::running_network_boot(
                &self.name,
                &self.image,
                &self.generation,
                u32::from(xid),
            )
            .map_err(|error| crate::exception(vm.py(), "QubesException", error))?;
            if boot.is_none_or(|boot| boot.challenge != self.challenge) {
                return Ok(Power::Unavailable);
            }
        }
        Ok(observed)
    }
}

/// Per-VM event-loop state; a weak VM reference avoids a permanent Python reference cycle.
#[pyclass(module = "airlock_qubes")]
struct Coordinator {
    /// Original Qubes VM object, accessed only on its owning asyncio thread.
    vm: Py<PyAny>,
    /// Last authenticated boot, or no inferred running intent.
    context: Option<Context>,
    /// Verified running intent, replay prevention and restart sequencing.
    state: Recovery,
    /// At most one task, retained even after explicit cancellation of intent.
    pending: Option<Pending>,
}

/// Translate the current Qubes state without treating pause or uncertainty as halt.
fn power(vm: &Bound<'_, PyAny>) -> PyResult<Power> {
    match vm
        .call_method0("get_power_state")?
        .extract::<String>()?
        .as_str()
    {
        "Halted" => Ok(Power::Halted),
        "Running" => {
            let xid = vm.getattr("xid")?.extract::<u16>()?;
            Ok(if xid > 0 && xid < 0x7ff0 {
                Power::Running { xid }
            } else {
                Power::Unavailable
            })
        }
        _ => Ok(Power::Unavailable),
    }
}

/// Read the same protected-generation feature used by normal native boot preparation.
fn generation(vm: &Bound<'_, PyAny>) -> PyResult<String> {
    vm.getattr("features")?
        .get_item("airlock-hermit-generation")?
        .extract()
}

/// Obtain existing state without manufacturing running intent for a halted VM.
fn coordinator(vm: &Bound<'_, PyAny>) -> PyResult<Option<Py<Coordinator>>> {
    if !vm.hasattr(ATTRIBUTE)? {
        return Ok(None);
    }
    Ok(Some(vm.getattr(ATTRIBUTE)?.extract()?))
}

/// Record bounded diagnostic detail without introducing another string codec.
fn report(vm: &Bound<'_, PyAny>, outcome: &str, detail: impl std::fmt::Display) -> PyResult<()> {
    let message = detail.to_string();
    vm.getattr("log")?.call_method1(
        "info",
        (
            "airlock-hermit recovery=%s detail=%s",
            outcome,
            format!("{message:.512}"),
        ),
    )?;
    Ok(())
}

/// Restore running intent only from this host boot's protected execution record.
pub(super) fn observe_running(vm: &Bound<'_, PyAny>, image: &Descriptor) -> PyResult<()> {
    if !image.application.networking() {
        return Ok(());
    }
    if let Some(owner) = coordinator(vm)? {
        // The completion callback authenticates and arms its own new boot.
        if own_task(&owner, vm.py())? {
            return Ok(());
        }
    }
    arm(vm, image)
}

/// Capture the original upstream, including when loading an already-running domain.
fn arm(vm: &Bound<'_, PyAny>, image: &Descriptor) -> PyResult<()> {
    let py = vm.py();
    let Power::Running { xid } = power(vm)? else {
        return Ok(());
    };
    let name = vm.getattr("name")?.extract::<String>()?;
    let generation = generation(vm)?;
    let Some(boot) =
        airlock_dom0_hermit::running_network_boot(&name, image, &generation, u32::from(xid))
            .map_err(|error| crate::exception(py, "QubesException", error))?
    else {
        return Ok(());
    };
    let Some(binding) = Binding::new(xid, boot.upstream) else {
        return Ok(());
    };
    network::validate_provider(vm, image)?;
    let owner = match coordinator(vm)? {
        Some(owner) => owner,
        None => {
            let weak = py.import("weakref")?.call_method1("ref", (vm,))?;
            let owner = Py::new(
                py,
                Coordinator {
                    vm: weak.unbind(),
                    context: None,
                    state: Recovery::inactive(),
                    pending: None,
                },
            )?;
            vm.setattr(ATTRIBUTE, owner.bind(py))?;
            owner
        }
    };
    let provider = py
        .import("weakref")?
        .call_method1("ref", (vm.getattr("netvm")?,))?;
    {
        let mut state = owner.borrow_mut(py);
        state.context = Some(Context {
            name,
            image: image.clone(),
            generation,
            provider: provider.unbind(),
            challenge: boot.challenge,
        });
        state.state.arm(binding);
    }
    drive(&owner, py)
}

/// Explicit shutdown/kill requests revoke intent; upstream's internal cleanup keeps its ticket.
pub(super) fn requested_stop(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    if let Some(owner) = coordinator(vm)?
        && !own_task(&owner, vm.py())?
    {
        owner.borrow_mut(vm.py()).state.cancel();
    }
    Ok(())
}

/// Recheck after a lifecycle observation without aborting Qubes' own event.
/// A broken recovery observation or log sink must not kill a healthy upstream.
pub(super) fn check(vm: &Bound<'_, PyAny>) {
    let checked = (|| -> PyResult<()> {
        if let Some(owner) = coordinator(vm)? {
            drive(&owner, vm.py())?;
        }
        Ok(())
    })();
    if let Err(error) = checked
        && let Err(logging) = report(vm, "blocked", error)
    {
        logging.print(vm.py());
    }
}

/// Reject a queued automatic activation after stop, replacement, or another upstream change.
/// Normal requested starts cancel stale recovery intent and retain Qubes' usual validation.
pub(super) fn guard(vm: &Bound<'_, PyAny>, manual_start: bool) -> PyResult<()> {
    let Some(owner) = coordinator(vm)? else {
        return Ok(());
    };
    if !own_task(&owner, vm.py())? {
        if manual_start {
            owner.borrow_mut(vm.py()).state.cancel();
        }
        return Ok(());
    }
    // Peer checks execute Python. Recheck the pending identity afterwards without
    // holding a coordinator borrow across potentially reentrant Qubes callbacks.
    let snapshot = owner.borrow(vm.py()).pending.as_ref().map(|pending| {
        (
            pending.task.clone_ref(vm.py()),
            pending.context.snapshot(vm.py()),
        )
    });
    let allowed = if let Some((task, context)) = snapshot {
        let peer = context.peer(vm)?;
        let state = owner.borrow(vm.py());
        peer != 0
            && state.pending.as_ref().is_some_and(|pending| {
                pending.task.bind(vm.py()).is(task.bind(vm.py()))
                    && state
                        .state
                        .permits(&pending.ticket, pending.effect.stage(), peer)
            })
    } else {
        false
    };
    if !allowed {
        return Err(crate::exception(
            vm.py(),
            "QubesException",
            "native network recovery was revoked or superseded",
        ));
    }
    Ok(())
}

/// Check a provider's reviewed native downstreams after its ordinary domain-start event.
pub(super) fn upstream_started(
    provider: &Bound<'_, PyAny>,
    hermit_type: &Bound<'_, PyType>,
) -> PyResult<()> {
    if !provider.getattr("provides_network")?.is_truthy()? {
        return Ok(());
    }
    for client in provider.getattr("connected_vms")?.try_iter()? {
        let client = client?;
        if client.is_instance(hermit_type)? {
            check(&client);
        }
    }
    Ok(())
}

/// Queue one lock acquisition; completion rechecks the VM rather than trusting this snapshot.
fn drive(owner: &Py<Coordinator>, py: Python<'_>) -> PyResult<()> {
    let weak = owner.borrow(py).vm.clone_ref(py);
    let vm = weak.bind(py).call0()?;
    if vm.is_none() || owner.borrow(py).pending.is_some() {
        return Ok(());
    }
    // qubesd loads running VM objects before starting its existing event loop.
    let event_loop = py.import("asyncio")?.call_method0("get_event_loop")?;
    if !event_loop.call_method0("is_running")?.is_truthy()? {
        let check = Py::new(
            py,
            Complete {
                owner: owner.clone_ref(py),
            },
        )?;
        event_loop.call_method1("call_soon", (check,))?;
        return Ok(());
    }
    let context = match owner.borrow(py).context.as_ref() {
        Some(context) => context.snapshot(py),
        None => return Ok(()),
    };
    let peer = context.peer(&vm)?;
    let observed = context.original_power(&vm)?;
    let ticket = owner.borrow_mut(py).state.begin(observed, peer);
    let Some(ticket) = ticket else {
        return Ok(());
    };
    let serial = ticket.sequence();
    let queued = (|| {
        let lock = vm.getattr("startup_lock")?;
        report(&vm, "queued", peer)?;
        schedule(owner, &vm, context, ticket, Effect::Acquire(lock.unbind()))
    })();
    if queued.is_err() {
        owner.borrow_mut(py).state.fail_active(serial);
    }
    queued
}

/// Recheck live observations before consuming the planner ticket. No scheduling or
/// lock manipulation is allowed until this step has selected the next operation.
fn advance(
    owner: &Py<Coordinator>,
    vm: &Bound<'_, PyAny>,
    context: &Context,
    ticket: Ticket,
    stage: Stage,
    result: PyResult<()>,
) -> PyResult<Option<(Ticket, Stage)>> {
    let py = vm.py();
    let peer = context.peer(vm)?;
    match stage {
        Stage::Lock => {
            result?;
            let observed = context.original_power(vm)?;
            let next = owner.borrow_mut(py).state.locked(ticket, observed, peer);
            if matches!(next, Some((_, Stage::Stop))) {
                report(vm, "stopping", peer)?;
            }
            Ok(next)
        }
        Stage::Stop => {
            if let Err(error) = result {
                let missing = py.import("qubes.exc")?.getattr("QubesVMNotStartedError")?;
                if !error.value(py).is_instance(&missing)? {
                    return Err(error);
                }
            }
            let halted = matches!(power(vm)?, Power::Halted);
            Ok(owner
                .borrow_mut(py)
                .state
                .stopped(ticket, halted, peer)
                .map(|ticket| (ticket, Stage::Start)))
        }
        Stage::Start => {
            result?;
            verify_start(owner, vm, context, ticket, peer)?;
            Ok(None)
        }
    }
}

/// A returned start only counts when a new protected boot names the expected upstream.
fn verify_start(
    owner: &Py<Coordinator>,
    vm: &Bound<'_, PyAny>,
    context: &Context,
    ticket: Ticket,
    peer: u16,
) -> PyResult<()> {
    let py = vm.py();
    let Power::Running { xid } = power(vm)? else {
        return Err(crate::exception(
            py,
            "QubesException",
            "recovery start did not produce a running domain",
        ));
    };
    let boot = airlock_dom0_hermit::running_network_boot(
        &context.name,
        &context.image,
        &context.generation,
        u32::from(xid),
    )
    .map_err(|error| crate::exception(py, "QubesException", error))?;
    let Some(boot) = boot else {
        return Err(crate::exception(
            py,
            "QubesException",
            "recovery start has no protected boot evidence",
        ));
    };
    if boot.challenge == context.challenge || boot.upstream != peer {
        return Err(crate::exception(
            py,
            "QubesException",
            "recovery start is stale",
        ));
    }
    let Some(binding) = Binding::new(xid, boot.upstream) else {
        return Err(crate::exception(
            py,
            "QubesException",
            "invalid recovery domain identity",
        ));
    };
    if owner.borrow_mut(py).state.complete(ticket, binding) {
        let mut context = context.snapshot(py);
        context.challenge = boot.challenge;
        owner.borrow_mut(py).context = Some(context);
        report(vm, "started", xid)?;
    }

    Ok(())
}
