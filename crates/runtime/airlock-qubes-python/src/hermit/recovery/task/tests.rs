//! Exercise task identity and lock ownership on a real asyncio loop, without a Xen domain.

use super::*;
use airlock_machine_planning::network_recovery::{Binding, Power, Recovery};

/// Simulate removal of the VM after dispatch. The callback still owes cleanup.
fn removed_vm(py: Python<'_>) -> PyResult<(Py<Coordinator>, Context, Ticket)> {
    let gone = py
        .import("weakref")?
        .call_method1("ref", (py.import("asyncio")?.call_method0("Lock")?,))?;
    let mut state = Recovery::inactive();
    state.arm(Binding::new(7, 8).unwrap());
    let ticket = state.begin(Power::Running { xid: 7 }, 9).unwrap();
    let owner = Py::new(
        py,
        Coordinator {
            vm: gone.clone().unbind(),
            context: None,
            state,
            pending: None,
        },
    )?;
    let context = Context {
        name: "sys-firewall".into(),
        image: serde_json::from_value(serde_json::json!({
            "schema":"airlock.hermit-pvh.v1", "application":"firewall",
            "executable":"/nix/store/00000000000000000000000000000000-test/kernel.elf",
            "sha256":"a".repeat(64), "bytes":1, "source_revision":"b".repeat(40),
            "integration_revision":"c".repeat(40), "build_lock":"d".repeat(64),
            "authority":"disconnected"
        }))
        .unwrap(),
        generation: "test".into(),
        provider: gone.unbind(),
        challenge: "removed".into(),
    };
    Ok((owner, context, ticket))
}

/// A duplicate completion cannot release a subsequent owner's lock.
#[test]
fn only_the_original_acquisition_releases_once_after_vm_removal() -> PyResult<()> {
    Python::initialize();
    Python::attach(|py| {
        let asyncio = py.import("asyncio")?;
        let event_loop = asyncio.call_method0("new_event_loop")?;
        let lock = asyncio.call_method0("Lock")?;
        let (owner, context, ticket) = removed_vm(py)?;
        let effect = Effect::Acquire(lock.clone().unbind());
        let task = event_loop.call_method1("create_task", (effect.coroutine(&lock)?,))?;
        owner.borrow_mut(py).pending = Some(Pending {
            task: task.clone().unbind(),
            ticket,
            context,
            effect,
        });
        let callback = Complete { owner };
        event_loop.call_method1("run_until_complete", (&task,))?;
        callback.__call__(py, Some(&lock))?;
        assert!(callback.owner.borrow(py).pending.is_some());
        assert!(lock.call_method0("locked")?.is_truthy()?);
        callback.owner.borrow_mut(py).state.cancel();
        callback.__call__(py, Some(&task))?;
        assert!(!lock.call_method0("locked")?.is_truthy()?);
        assert!(callback.owner.borrow(py).pending.is_none());

        event_loop.call_method1("run_until_complete", (lock.call_method0("acquire")?,))?;
        callback.__call__(py, Some(&task))?;
        assert!(lock.call_method0("locked")?.is_truthy()?);
        lock.call_method0("release")?;
        event_loop.call_method0("close")?;
        Ok(())
    })
}

/// Failed waits leave another owner's lock alone. Cancelled teardown retains its release duty.
#[test]
fn interrupted_acquisition_and_stop_have_distinct_ownership() -> PyResult<()> {
    Python::initialize();
    Python::attach(|py| {
        let asyncio = py.import("asyncio")?;
        let event_loop = asyncio.call_method0("new_event_loop")?;
        let lock = asyncio.call_method0("Lock")?;
        event_loop.call_method1("run_until_complete", (lock.call_method0("acquire")?,))?;
        let cancelled = event_loop.call_method0("create_future")?;
        cancelled.call_method0("cancel")?;
        for result in [
            cancelled.call_method0("result"),
            Ok(pyo3::types::PyBool::new(py, false).to_owned().into_any()),
        ] {
            let (held, result) = Effect::Acquire(lock.clone().unbind()).settle(result);
            assert!(held.is_none() && result.is_err());
        }
        assert!(lock.call_method0("locked")?.is_truthy()?);
        let (held, result) = Effect::Stop(StartupLock(lock.clone().unbind()))
            .settle(cancelled.call_method0("result"));
        assert!(result.is_err());
        held.unwrap().release(py)?;
        assert!(!lock.call_method0("locked")?.is_truthy()?);
        event_loop.call_method0("close")?;
        Ok(())
    })
}

/// No running loop means task setup fails before a stop can be dispatched.
#[test]
fn setup_failure_releases_the_transferred_lock() -> PyResult<()> {
    Python::initialize();
    Python::attach(|py| {
        let asyncio = py.import("asyncio")?;
        let event_loop = asyncio.call_method0("new_event_loop")?;
        let lock = asyncio.call_method0("Lock")?;
        event_loop.call_method1("run_until_complete", (lock.call_method0("acquire")?,))?;
        let (owner, context, ticket) = removed_vm(py)?;
        let effect = Effect::Stop(StartupLock(lock.clone().unbind()));
        assert!(schedule(&owner, &lock, context, ticket, effect).is_err());
        assert!(!lock.call_method0("locked")?.is_truthy()?);
        assert!(owner.borrow(py).pending.is_none());
        event_loop.call_method0("close")?;
        Ok(())
    })
}
