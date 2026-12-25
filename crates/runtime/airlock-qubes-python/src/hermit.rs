//! Hermit lifecycle with an optional, explicitly admitted encrypted scratch disk.
//! The feature holding the executable is installed by the checked configuration plan.
//! For networking guests, the root-controlled `airlock-hermit-log-filter` feature
//! supplies an upstream `RUST_LOG`/kernel filter at next boot, for example
//! `info,airlock_sys_firewall=debug,xen_transport=debug`. Omission defaults to info;
//! trace includes packet lengths, never payloads. Logging grants no control rights.

use crate::argument;
use airlock_nix_core::hermit_artifact::{AuthorityMode, Descriptor, ScratchDisk};
use airlock_qubes::descriptor;
use airlock_qubes_network::{READY_PATH, config::MAX_CLIENTS};
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};

mod boot;
mod control;
mod network;
mod recovery;
mod scratch;

/// Decode the exact image identity retained in the VM's approved configuration.
fn artifact(vm: &Bound<'_, PyAny>) -> PyResult<Descriptor> {
    let value = vm
        .getattr("features")?
        .get_item("airlock-hermit-artifact")?
        .extract::<String>()?;
    serde_json::from_str(&value).map_err(|error| crate::exception(vm.py(), "QubesException", error))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Stopped,
    StartFailed,
}

fn stopped(vm: &Bound<'_, PyAny>, event: Stop) -> PyResult<Py<PyAny>> {
    let py = vm.py();
    let vm_name = vm.getattr("name")?.extract::<String>()?;
    airlock_dom0_hermit::stopped(&vm_name)
        .map_err(|error| crate::exception(py, "QubesException", error))?;
    if event == Stop::Stopped {
        recovery::check(vm);
    }
    vm.getattr("log")?.call_method1(
        "info",
        ("airlock-hermit state=stopped execution-evidence=removed",),
    )?;
    match event {
        Stop::Stopped => Ok(py.None()),
        Stop::StartFailed => scratch::cleanup(vm),
    }
}

/// Implement only the guest ABI differences; upstream Qubes owns lifecycle execution.
fn invoke(
    name: &str,
    args: &Bound<'_, PyTuple>,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    let py = args.py();
    let vm = argument(args, 0)?;
    match name {
        "shutdown" | "kill" => {
            recovery::requested_stop(&vm)?;
            return Ok(py
                .import("qubes.vm.qubesvm")?
                .getattr("QubesVM")?
                .getattr(name)?
                .call(args, kwargs)?
                .unbind());
        }
        "_prepare_scratch" => {
            scratch::initialize(&vm)?;
        }
        "__init__" => {
            vm.setattr("volume_config", PyDict::new(py))?;
            vm.setattr("_airlock_scratch_dirty", false)?;
            py.import("qubes.vm.qubesvm")?
                .getattr("QubesVM")?
                .getattr("__init__")?
                .call(args, kwargs)?;
            // Upstream installs/reinstalls this watch before resuming the guest.
            // Registration also works when loading an already-running domain.
            vm.call_method1("watch_qdb_path", (READY_PATH,))?;
        }
        "kernel_path" => {
            return Ok(artifact(&vm)?
                .executable
                .as_str()
                .into_pyobject(py)?
                .into_any()
                .unbind());
        }
        "initramfs_path" => return Ok(py.None()),

        "on_qdb_create" => control::publish_parameters(&vm)?,
        "on_pre_start" => boot::pre_start(&vm)?,
        "on_pre_spawn" => boot::pre_spawn(&vm)?,
        "create_config_file" => return boot::config(&vm),
        "on_started" => control::started(&vm)?,
        "on_control_ready" => control::refresh_control_policies(&vm)?,
        "on_lifecycle_guard" => recovery::guard(&vm, false)?,
        "on_stopped" => return stopped(&vm, Stop::Stopped),
        "on_start_failed" => return stopped(&vm, Stop::StartFailed),
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    }
    Ok(py.None())
}

/// Register a QubesVM subclass with no Linux volumes and optional encrypted scratch.
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    let namespace = PyDict::new(py);
    namespace.set_item(
        "__init__",
        descriptor::method(py, "__init__", invoke, false)?,
    )?;
    namespace.set_item(
        "_prepare_scratch",
        descriptor::method(py, "_prepare_scratch", invoke, false)?,
    )?;
    namespace.set_item(
        "create_config_file",
        descriptor::method(py, "create_config_file", invoke, false)?,
    )?;
    for name in ["shutdown", "kill"] {
        let method = descriptor::method(py, name, invoke, false)?;
        py.import("inspect")?
            .call_method1("markcoroutinefunction", (&method,))?;
        namespace.set_item(name, method)?;
    }
    for name in ["kernel_path", "initramfs_path"] {
        namespace.set_item(name, descriptor::property(py, name, invoke)?)?;
    }
    let ready_event = format!("domain-qdb-change:{READY_PATH}");
    for (name, events) in [
        ("on_pre_start", vec!["domain-pre-start"]),
        ("on_pre_spawn", vec!["domain-pre-spawn"]),
        // Qubes 4.3.44 calls create_qdb_entries before resuming the paused guest.
        // See qubes/vm/qubesvm.py start() in the pinned qubes-core-admin source.
        ("on_qdb_create", vec!["domain-qdb-create"]),
        ("on_started", vec!["domain-start"]),
        (
            "on_lifecycle_guard",
            vec!["domain-pre-shutdown", "domain-pre-unpaused"],
        ),
        ("on_stopped", vec!["domain-stopped"]),
        ("on_start_failed", vec!["domain-start-failed"]),
        (
            "on_control_ready",
            vec![ready_event.as_str(), "domain-load"],
        ),
    ] {
        let method = descriptor::method(py, name, invoke, false)?;
        if name == "on_start_failed" {
            // Return the original Python storage coroutine, letting Qubes await
            // it on its existing event loop. Native code performs no async I/O.
            py.import("inspect")?
                .call_method1("markcoroutinefunction", (&method,))?;
        }
        let decorate = py
            .import("qubes.events")?
            .getattr("handler")?
            .call(PyTuple::new(py, events)?, None)?;
        namespace.set_item(name, decorate.call1((method,))?)?;
    }
    let base = py.import("qubes.vm.qubesvm")?.getattr("QubesVM")?;
    module.add(
        "HermitVM",
        descriptor::subclass(py, "HermitVM", base, &namespace)?,
    )?;
    Ok(())
}

/// Register reviewed relationship guards and bounded network recovery on Qubes events.
pub(super) fn register_network(module: &Bound<'_, PyModule>) -> PyResult<()> {
    network::register(module)
}
