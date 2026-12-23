//! Submit owned native work and finish Python updates independently of the awaiter.

use super::{Finish, PENDING, Work, pending};
use airlock_nix_core::admission::CheckStatus;
use pyo3::{exceptions::PyRuntimeError, prelude::*};
use serde::Serialize;
use std::{path::PathBuf, time::Instant};

/// Keep diagnostics single-line and bounded even when an external tool reports an error.
fn detail(value: impl std::fmt::Display) -> String {
    value
        .to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}

/// Native result crossing from the executor; it contains no Qubes/Python references.
#[pyclass(module = "airlock_qubes")]
struct WorkerResult {
    // Typed engine output or bounded error, interpreted on the event-loop thread.
    result: Result<Option<PathBuf>, String>,
}

/// Python's existing executor owns and joins this callable's thread.
#[pyclass(module = "airlock_qubes")]
struct Worker {
    // Taken exactly once, after submission to asyncio's executor.
    work: Option<Work>,
    // Queue time is distinct from time spent waiting for engine locks and I/O.
    queued: Instant,
}

#[pymethods]
impl Worker {
    /// Execute only owned Rust work, releasing the GIL for the complete engine operation.
    fn __call__(&mut self, py: Python<'_>) -> PyResult<WorkerResult> {
        let work = self
            .work
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("storage worker reused"))?;

        let queue_ms = self.queued.elapsed().as_millis();
        let started = Instant::now();
        let result = py
            .detach(work.run)
            .map_err(|error| detail(format!("{error:#}")));

        #[derive(Serialize)]
        struct OperationEvent<'a> {
            /// Trace event identifier shared by storage workers.
            event: &'static str,
            /// Operation label with controls removed and length bounded.
            operation: String,
            /// Milliseconds spent in the executor queue.
            queue_ms: u128,
            /// Milliseconds spent running the storage operation.
            elapsed_ms: u128,
            /// Whether the engine operation succeeded.
            status: CheckStatus,
            /// Bounded failure description, or null on success.
            error: Option<&'a String>,
        }

        let record = OperationEvent {
            event: "airlock.storage-operation",
            operation: detail(work.label),
            queue_ms,
            elapsed_ms: started.elapsed().as_millis(),
            status: if result.is_ok() {
                CheckStatus::Passed
            } else {
                CheckStatus::Failed
            },
            error: result.as_ref().err(),
        };
        if let Ok(line) = serde_json::to_string(&record) {
            eprintln!("{line}");
        }
        Ok(WorkerResult { result })
    }
}

/// Future values retain errors without generating unobserved-Future exception warnings after close.
#[pyclass(module = "airlock_qubes")]
pub(super) struct Completion {
    /// Upstream return value or exception, created only after main-thread finalization.
    pub(super) value: PyResult<Py<PyAny>>,
}

/// The executor's completion callback retains its target even when the original awaiter is closed.
#[pyclass(module = "airlock_qubes")]
struct Finalize {
    // Upstream pool/volume whose fields are updated before releasing its pending marker.
    target: Py<PyAny>,
    // Official Qubes callback whose return contract must be preserved.
    name: String,
    // Main-thread adapter for the completed native result.
    finish: Finish,
    // Shared completion barrier used by this call and later callbacks on the same object.
    completed: Py<PyAny>,
}

impl Finalize {
    fn apply(&self, future: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let result = future.call_method0("result")?;
        let result = result.extract::<PyRef<'_, WorkerResult>>()?.result.clone();
        (self.finish)(self.target.bind(future.py()), &self.name, result)
    }
}

/// Clear only our own completion marker, even on failed dispatch or finalization.
fn clear(target: &Bound<'_, PyAny>, completed: &Bound<'_, PyAny>) -> PyResult<()> {
    if pending(target)?.is_some_and(|future| future.is(completed)) {
        target.delattr(PENDING)?;
    }
    Ok(())
}

#[pymethods]
impl Finalize {
    /// Apply Python updates before releasing the next callback on this object.
    fn __call__(&self, py: Python<'_>, future: &Bound<'_, PyAny>) -> PyResult<()> {
        let value = self.apply(future);
        let completed = self.completed.bind(py);
        let value = clear(self.target.bind(py), completed).and(value);
        if let Err(error) = &value {
            eprintln!(
                "airlock storage completion {name}: {error}",
                name = self.name,
                error = detail(error)
            );
        }
        completed.call_method1("set_result", (Completion { value },))?;
        Ok(())
    }
}

/// Publish the barrier before dispatch. The callback retains the target until it resolves.
pub(super) fn dispatch(
    target: &Bound<'_, PyAny>,
    name: &str,
    work: Work,
    finish: Finish,
) -> PyResult<Py<PyAny>> {
    let py = target.py();
    let event_loop = py.import("asyncio")?.call_method0("get_running_loop")?;
    let completed = event_loop.call_method0("create_future")?;
    let worker = Py::new(
        py,
        Worker {
            work: Some(work),
            queued: Instant::now(),
        },
    )?;
    let finalize = Py::new(
        py,
        Finalize {
            target: target.clone().unbind(),
            name: name.into(),
            finish,
            completed: completed.clone().unbind(),
        },
    )?;

    target.setattr(PENDING, &completed)?;
    let future = match event_loop.call_method1("run_in_executor", (py.None(), worker)) {
        Ok(future) => future,
        Err(error) => {
            clear(target, &completed)?;
            return Err(error);
        }
    };
    future.call_method1("add_done_callback", (finalize,))?;

    Ok(completed.unbind())
}
