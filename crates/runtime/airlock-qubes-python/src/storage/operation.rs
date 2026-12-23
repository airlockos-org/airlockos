//! Await owned storage work without occupying Qubes' asyncio thread.
//! A per-object completion future survives cancellation and retains Python updates until the worker settles.

mod executor;

use executor::Completion;
use pyo3::{
    exceptions::{PyAttributeError, PyRuntimeError, PyStopIteration, PyTypeError},
    prelude::*,
};
use std::{mem, path::PathBuf};

#[cfg(test)]
mod tests;

const PENDING: &str = "_airlock_storage_pending";

/// Filesystem/device work captures owned Rust inputs, never a Qubes Python object.
pub(super) struct Work {
    /// Trusted operation/volume identity included in bounded diagnostic records.
    pub(super) label: String,
    /// The existing engine owns its locks and cleanup for the entire call.
    pub(super) run: Box<dyn FnOnce() -> anyhow::Result<Option<PathBuf>> + Send + Sync>,
}

/// Read upstream fields on the event-loop thread immediately before dispatch.
type Prepare = for<'py> fn(&Bound<'py, PyAny>, &str) -> PyResult<Work>;

/// Apply an owned result to upstream objects on the event-loop thread.
type Finish =
    for<'py> fn(&Bound<'py, PyAny>, &str, Result<Option<PathBuf>, String>) -> PyResult<Py<PyAny>>;

/// Distinguish waiting for a predecessor from a worker this coroutine has already started.
enum WaitingFor {
    // Cancelling before dispatch must not start another native operation.
    Predecessor,
    // Cancellation must drain the operation and its Python completion first.
    Dispatched,
    // Reshield the same completion after each cancellation and propagate the first error.
    Draining(
        // Interruption received after the worker was dispatched.
        PyErr,
    ),
}

/// One shielded iterator can be replaced after cancellation without cancelling the shared future.
struct Waiting {
    // Uncancelled completion barrier retained independently of the shield.
    future: Py<PyAny>,
    // Standard asyncio Future iterator, preserving its scheduling protocol.
    iterator: Py<PyAny>,
    // Whether native work has already been dispatched for this coroutine.
    kind: WaitingFor,
}

/// An unawaited call has no filesystem or device effects.
enum State {
    // Inputs are read only when first resumed on the owning event loop.
    Fresh,
    // Asyncio owns the suspension; no Rust thread waits on the event-loop thread.
    Waiting(Waiting),
    // Success, failure or explicit close prevents reuse.
    Finished,
}

/// Native coroutine consumed by Qubes' existing coro_maybe/asyncio task machinery.
#[pyclass(module = "airlock_qubes")]
struct Operation {
    // Only this coroutine and its main-thread completion callback access the Qubes object.
    target: Py<PyAny>,
    // Official lifecycle method retained through deferred preparation and finalization.
    name: String,
    // Main-thread snapshot adapter.
    prepare: Prepare,
    // Main-thread result adapter.
    finish: Finish,
    // Current suspension or terminal state.
    state: State,
}

impl Operation {
    /// Queue behind a previous callback, taking a fresh snapshot only after its Python updates complete.
    fn begin(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let target = self.target.bind(py);
        if let Some(previous) = pending(target)? {
            return self.wait(py, previous.unbind(), WaitingFor::Predecessor);
        }

        let work = (self.prepare)(target, &self.name)?;
        let completed = executor::dispatch(target, &self.name, work, self.finish)?;
        self.wait(py, completed, WaitingFor::Dispatched)
    }

    /// Yield a standard shield so task cancellation cannot cancel the native completion barrier.
    fn wait(&mut self, py: Python<'_>, future: Py<PyAny>, kind: WaitingFor) -> PyResult<Py<PyAny>> {
        let iterator = py
            .import("asyncio")?
            .call_method1("shield", (future.bind(py),))?
            .call_method0("__await__")?
            .unbind();

        self.poll(
            py,
            Waiting {
                future,
                iterator,
                kind,
            },
            py.None(),
        )
    }

    /// Advance asyncio's own iterator and apply the completed callback's return contract.
    fn poll(&mut self, py: Python<'_>, waiting: Waiting, value: Py<PyAny>) -> PyResult<Py<PyAny>> {
        match waiting.iterator.bind(py).call_method1("send", (value,)) {
            Ok(value) => {
                self.state = State::Waiting(waiting);
                Ok(value.unbind())
            }
            Err(error) if error.is_instance_of::<PyStopIteration>(py) => match waiting.kind {
                WaitingFor::Predecessor => self.begin(py),
                WaitingFor::Draining(error) => Err(error),
                WaitingFor::Dispatched => {
                    let result = waiting.future.bind(py).call_method0("result")?;
                    let completion = result.extract::<PyRef<'_, Completion>>()?;
                    let value = completion
                        .value
                        .as_ref()
                        .map(|value| value.clone_ref(py))
                        .map_err(|error| error.clone_ref(py))?;
                    Err(PyStopIteration::new_err((value,)))
                }
            },
            Err(error) => Err(error),
        }
    }
}

#[pymethods]
impl Operation {
    /// Return the coroutine iterator used by await and Qubes' coroutine adapter.
    fn __await__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    /// Preserve Python's coroutine iterator protocol.
    fn __iter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    /// Resume with the initial None value.
    fn __next__(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        self.send(py, py.None())
    }

    /// Start lazily or resume the standard asyncio future without blocking its event loop.
    fn send(&mut self, py: Python<'_>, value: Py<PyAny>) -> PyResult<Py<PyAny>> {
        match mem::replace(&mut self.state, State::Finished) {
            State::Fresh => {
                if !value.bind(py).is_none() {
                    return Err(PyTypeError::new_err(
                        "cannot send a non-None value to a new coroutine",
                    ));
                }
                self.begin(py)
            }
            State::Waiting(waiting) => self.poll(py, waiting, value),
            State::Finished => Err(PyRuntimeError::new_err(
                "cannot reuse an awaited storage coroutine",
            )),
        }
    }

    /// Cancel undispatched work immediately; drain dispatched work before propagating interruption.
    #[pyo3(signature = (error, value=None, _traceback=None))]
    fn throw(
        &mut self,
        py: Python<'_>,
        error: Bound<'_, PyAny>,
        value: Option<Bound<'_, PyAny>>,
        _traceback: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        let error = if error.is_callable() {
            match value {
                Some(value) => error.call1((value,))?,
                None => error.call0()?,
            }
        } else {
            error
        };
        let error = PyErr::from_value(error);

        match mem::replace(&mut self.state, State::Finished) {
            State::Waiting(waiting) => match waiting.kind {
                WaitingFor::Predecessor => Err(error),
                WaitingFor::Dispatched => {
                    self.wait(py, waiting.future, WaitingFor::Draining(error))
                }
                WaitingFor::Draining(first) => {
                    self.wait(py, waiting.future, WaitingFor::Draining(first))
                }
            },
            _ => Err(error),
        }
    }

    /// Close the awaiter; any dispatched work retains its target and completion barrier until settled.
    fn close(&mut self) {
        self.state = State::Finished;
    }
}

/// Existing synchronous getters must not attach a mapper or wait on a worker's pool lock.
pub(super) fn pending<'py>(target: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
    match target.getattr(PENDING) {
        Ok(future) => Ok(Some(future)),
        Err(error) if error.is_instance_of::<PyAttributeError>(target.py()) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Construct a lazy callback; only owned Rust data crosses into the executor.
pub(super) fn call(
    target: Bound<'_, PyAny>,
    name: &str,
    prepare: Prepare,
    finish: Finish,
) -> PyResult<Py<PyAny>> {
    let py = target.py();
    py.import("collections.abc")?
        .getattr("Coroutine")?
        .call_method1("register", (py.get_type::<Operation>(),))?;

    Ok(Py::new(
        py,
        Operation {
            target: target.unbind(),
            name: name.into(),
            prepare,
            finish,
            state: State::Fresh,
        },
    )?
    .into_any())
}
