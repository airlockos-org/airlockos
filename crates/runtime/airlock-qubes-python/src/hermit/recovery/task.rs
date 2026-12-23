//! Own one deferred asyncio task until its exact callback settles. Only a successful
//! acquisition can transfer a startup lock to shutdown. Start always acquires its own.

use super::{Context, Coordinator, Stage, Ticket, advance, drive, report};
use pyo3::{exceptions::PyRuntimeError, prelude::*, types::PyDict};

#[cfg(test)]
mod tests;

/// A single release obligation. Waiting on a lock does not confer ownership.
pub(super) struct StartupLock(
    // The exact lock returned by the original VM before the acquisition was queued.
    Py<PyAny>,
);

impl StartupLock {
    fn release(self, py: Python<'_>) -> PyResult<()> {
        self.0.bind(py).call_method0("release")?;
        Ok(())
    }
}

/// Distinguish waiting for a lock from actually owning one through teardown.
pub(super) enum Effect {
    /// Asyncio has not yet transferred ownership of this startup lock.
    Acquire(
        /// Qubes startup lock whose acquisition is owned by the pending standard Task.
        Py<PyAny>,
    ),
    /// This exact lock remains held until Qubes finishes its stop operation.
    Stop(
        /// Successfully acquired lock released only after this stop operation settles.
        StartupLock,
    ),
    /// Qubes' own start owns the startup lock and checks the activation guards.
    Start,
}

/// One retained operation; callback identity, ticket and lock ownership cannot drift apart.
pub(super) struct Pending {
    /// Exact stdlib asyncio Task completing this operation.
    pub(super) task: Py<PyAny>,
    /// Sole consuming permission for the verified transition.
    pub(super) ticket: Ticket,
    /// Original generation/provider/boot observations for this attempt.
    pub(super) context: Context,
    /// Actual resource ownership appropriate to the operation.
    pub(super) effect: Effect,
}

/// Native callback registered on a standard asyncio Task.
#[pyclass(module = "airlock_qubes")]
pub(super) struct Complete {
    /// Own the coordinator until its dispatched effect has settled.
    pub(super) owner: Py<Coordinator>,
}

/// Identify callbacks inside the owned Qubes operation, including upstream's failure cleanup.
pub(super) fn own_task(owner: &Py<Coordinator>, py: Python<'_>) -> PyResult<bool> {
    let task = owner
        .borrow(py)
        .pending
        .as_ref()
        .map(|pending| pending.task.clone_ref(py));
    let Some(task) = task else {
        return Ok(false);
    };
    let current = match py.import("asyncio")?.call_method0("current_task") {
        Ok(current) => current,
        Err(error) if error.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py) => {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    Ok(task.bind(py).is(&current))
}

/// Use Qubes' base coroutine while keeping explicit user-facing methods cancellative.
fn lifecycle(
    vm: &Bound<'_, PyAny>,
    name: &str,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    Ok(vm
        .py()
        .import("qubes.vm.qubesvm")?
        .getattr("QubesVM")?
        .getattr(name)?
        .call((vm,), kwargs)?
        .unbind())
}

impl Effect {
    pub(super) fn stage(&self) -> Stage {
        match self {
            Self::Acquire(_) => Stage::Lock,
            Self::Stop(_) => Stage::Stop,
            Self::Start => Stage::Start,
        }
    }

    fn coroutine(&self, vm: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let py = vm.py();
        let args = PyDict::new(py);
        match self {
            Self::Acquire(lock) => {
                let wait = py.import("asyncio")?.getattr("wait_for")?;
                let acquire = lock.bind(py).call_method0("acquire")?;
                match wait.call1((&acquire, 30)) {
                    Ok(waiting) => Ok(waiting.unbind()),
                    Err(error) => {
                        acquire.call_method0("close")?;
                        Err(error)
                    }
                }
            }
            Self::Stop(_) => {
                args.set_item("force", true)?;
                args.set_item("wait", true)?;
                args.set_item("timeout", 30)?;
                lifecycle(vm, "shutdown", Some(&args))
            }
            Self::Start => {
                args.set_item("start_guid", false)?;
                lifecycle(vm, "start", Some(&args))
            }
        }
    }

    /// A failed or cancelled stop still owns its lock. A failed acquisition never does.
    fn settle(self, result: PyResult<Bound<'_, PyAny>>) -> (Option<StartupLock>, PyResult<()>) {
        match self {
            Self::Acquire(lock) => match result.and_then(|value| value.extract::<bool>()) {
                Ok(true) => (Some(StartupLock(lock)), Ok(())),
                Ok(false) => (
                    None,
                    Err(PyRuntimeError::new_err("startup lock was not acquired")),
                ),
                Err(error) => (None, Err(error)),
            },
            Self::Stop(lock) => (Some(lock), result.map(drop)),
            Self::Start => (None, result.map(drop)),
        }
    }
}

/// Direct construction bypasses eager task factories. Install the callback before
/// returning control to the event loop, so an untracked task can never run.
fn deferred(
    owner: &Py<Coordinator>,
    vm: &Bound<'_, PyAny>,
    effect: &Effect,
) -> PyResult<Py<PyAny>> {
    let py = vm.py();
    let asyncio = py.import("asyncio")?;
    let args = PyDict::new(py);
    args.set_item("loop", asyncio.call_method0("get_running_loop")?)?;
    let callback = Py::new(
        py,
        Complete {
            owner: owner.clone_ref(py),
        },
    )?;
    let constructor = asyncio.getattr("Task")?;
    let coroutine = effect.coroutine(vm)?;
    let task = match constructor.call((coroutine.bind(py),), Some(&args)) {
        Ok(task) => task,
        Err(error) => {
            coroutine.bind(py).call_method0("close")?;
            return Err(error);
        }
    };
    if let Err(error) = task.call_method1("add_done_callback", (callback,)) {
        task.call_method0("cancel")?;
        return Err(error);
    }
    Ok(task.unbind())
}

pub(super) fn schedule(
    owner: &Py<Coordinator>,
    vm: &Bound<'_, PyAny>,
    context: Context,
    ticket: Ticket,
    effect: Effect,
) -> PyResult<()> {
    let py = vm.py();
    match deferred(owner, vm, &effect) {
        Ok(task) => {
            owner.borrow_mut(py).pending = Some(Pending {
                task,
                ticket,
                context,
                effect,
            });
            Ok(())
        }
        Err(error) => {
            if let Effect::Stop(lock) = effect {
                lock.release(py)?;
            }
            Err(error)
        }
    }
}

impl Coordinator {
    /// Ignore duplicate callbacks and callbacks for an earlier operation.
    fn take_pending(&mut self, task: &Bound<'_, PyAny>) -> Option<Pending> {
        self.pending
            .take_if(|pending| pending.task.bind(task.py()).is(task))
    }
}

impl Pending {
    fn finish(
        self,
        owner: &Py<Coordinator>,
        vm: Option<&Bound<'_, PyAny>>,
        py: Python<'_>,
    ) -> PyResult<()> {
        let stage = self.effect.stage();
        let (held, result) = self
            .effect
            .settle(self.task.bind(py).call_method0("result"));
        let Some(vm) = vm else {
            owner.borrow_mut(py).state.fail(self.ticket);
            if let Some(lock) = held {
                lock.release(py)?;
            }
            return Ok(());
        };
        let next = advance(owner, vm, &self.context, self.ticket, stage, result);

        // Only shutdown inherits the lock. Every other exit, including a missing
        // VM, failed observation or revoked ticket, releases it here.
        if let Ok(Some((ticket, Stage::Stop))) = next {
            let lock =
                held.ok_or_else(|| PyRuntimeError::new_err("missing recovery startup lock"))?;
            return schedule(owner, vm, self.context, ticket, Effect::Stop(lock));
        }
        if let Some(lock) = held {
            lock.release(py)?;
        }
        if let Some((ticket, Stage::Start)) = next? {
            schedule(owner, vm, self.context, ticket, Effect::Start)?;
        }
        Ok(())
    }
}

#[pymethods]
impl Complete {
    /// Deferred initial checks have no task. Other calls consume exactly one matching task.
    #[pyo3(signature = (task=None))]
    fn __call__(&self, py: Python<'_>, task: Option<&Bound<'_, PyAny>>) -> PyResult<()> {
        let Some(task) = task else {
            return drive(&self.owner, py);
        };
        let Some(pending) = self.owner.borrow_mut(py).take_pending(task) else {
            return Ok(());
        };
        let serial = pending.ticket.sequence();
        let weak = self.owner.borrow(py).vm.clone_ref(py);
        let vm = weak.bind(py).call0();
        let live = vm.as_ref().ok().filter(|vm| !vm.is_none());
        let finished = pending.finish(&self.owner, live, py);
        if finished.is_err() {
            self.owner.borrow_mut(py).state.fail_active(serial);
        }

        let vm = vm?;
        if vm.is_none() {
            return finished;
        }
        if let Err(error) = finished {
            report(&vm, "failed", error)?;
        }
        drive(&self.owner, py)
    }
}
