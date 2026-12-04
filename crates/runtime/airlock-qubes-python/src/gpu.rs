//! Preserve Qubes lifecycle ordering while calling native GPU validation and firmware code.

use crate::argument;
use airlock_dom0_service::gpu as firmware;
use airlock_nix_core::identity::GuestName;
use airlock_qubes::{descriptor, gpu, values};
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};

/// Rust-owned preparation kept on the Qubes VM until its startup hook consumes it.
#[pyclass(frozen, module = "airlock_qubes")]
struct PreparedFirmwareHandle {
    /// The same preparation used for rendering and the final native configuration check.
    report: std::sync::Arc<firmware::PreparedFirmware>,
}

/// Execute a native GPU operation with Qubes-compatible errors and no subprocess protocol.
fn call<T: Send>(py: Python<'_>, run: impl FnOnce() -> anyhow::Result<T> + Send) -> PyResult<T> {
    py.detach(run)
        .map_err(|error| crate::exception(py, "QubesException", format!("AMD VFCT: {error:#}")))
}

/// Observe inherited feature and assignment values without changing upstream objects.
fn snapshot(vm: &Bound<'_, PyAny>) -> PyResult<gpu::FirmwareVm> {
    gpu::vm(vm).map_err(|error| crate::exception(vm.py(), "QubesException", error))
}

/// Read Rust-validated settings for this VM; ordinary VMs have no GPU override.
fn settings(vm: &Bound<'_, PyAny>) -> PyResult<Option<firmware::FirmwareSettings>> {
    let name = guest_name(vm)?;
    call(vm.py(), || firmware::firmware_settings(&name))
}

/// Read the same guest identity used by the storage and firmware authority checks.
fn guest_name(vm: &Bound<'_, PyAny>) -> PyResult<GuestName> {
    let name: String = vm.getattr("name")?.extract()?;
    call(vm.py(), || Ok(name.parse()?))
}

/// Dispatch methods bound to Qubes' own Extension base class.
fn invoke(
    name: &str,
    args: &Bound<'_, PyTuple>,
    _kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    let py = args.py();
    let extension = argument(args, 0)?;
    if name == "render" {
        let xml: String = argument(args, 1)?.extract()?;
        let vm = argument(args, 2)?;
        let xml = if let Some(settings) = settings(&vm)? {
            let prepared = values::optional(&vm, "_airlock_amd_vbios")?;
            if prepared.is_none() {
                return Err(crate::exception(
                    py,
                    "QubesException",
                    "AMD VFCT is not prepared; start the VM through Qubes",
                ));
            }
            let report = prepared
                .extract::<PyRef<'_, PreparedFirmwareHandle>>()
                .map_err(|error| crate::exception(py, "QubesException", error))?
                .report
                .clone();
            let vm = snapshot(&vm)?;
            call(py, || {
                firmware::render_firmware(&vm, settings.slot(), &report, &xml)
            })?
        } else {
            xml
        };
        return Ok(py
            .import("markupsafe")?
            .getattr("Markup")?
            .call1((xml,))?
            .unbind());
    }

    let vm = argument(args, 1)?;
    match name {
        "settings" => {
            let Some(settings) = settings(&vm)? else {
                return Ok(py.None());
            };
            let value = PyDict::new(py);
            value.set_item("guestSlot", settings.slot())?;
            return Ok(value.into_any().unbind());
        }
        "on_load" => {
            vm.getattr("app")?
                .getattr("env")?
                .getattr("filters")?
                .set_item("airlock_amd_vbios", extension.getattr("render")?)?;
            // Instance pre-events run before the upstream PCI extension's class handlers.
            for (event, method) in [
                ("domain-pre-start", "on_pre_start"),
                ("device-pre-attach:pci", "on_hotplug"),
                ("device-pre-detach:pci", "on_hotplug"),
            ] {
                vm.call_method1("add_handler", (event, extension.getattr(method)?))?;
            }
        }
        "on_pre_start" => {
            vm.setattr("_airlock_amd_vbios", py.None())?;
            if let Some(settings) = settings(&vm)? {
                let observed = snapshot(&vm)?;
                call(py, || {
                    firmware::validate_startup(&observed, settings.slot())
                })?;
            }
        }
        "on_pre_spawn" => {
            let Some(settings) = settings(&vm)? else {
                return Ok(py.None());
            };
            let prepare = || -> PyResult<()> {
                let observed = snapshot(&vm)?;
                let report = call(py, || {
                    firmware::prepare_firmware(&observed, settings.slot())
                })?;
                let report = std::sync::Arc::new(report);
                let handle = Py::new(
                    py,
                    PreparedFirmwareHandle {
                        report: report.clone(),
                    },
                )?;
                vm.setattr("_airlock_amd_vbios", handle)?;
                let xml = vm.call_method0("create_config_file")?;
                let native = vm
                    .getattr("app")?
                    .getattr("vmm")?
                    .getattr("libvirt_conn")?
                    .call_method1("domainXMLToNative", ("xen-xl", xml, 0))?
                    .extract::<String>()?;
                let current = snapshot(&vm)?;
                call(py, || {
                    firmware::verify_firmware(&current, settings.slot(), &report, &native)
                })?;
                let diagnostic = call(py, || Ok(serde_json::to_string(report.as_ref())?))?;
                vm.getattr("log")?
                    .call_method1("info", ("airlock-amd-vbios prepared %s", diagnostic))?;
                Ok(())
            };
            if let Err(error) = prepare() {
                vm.setattr("_airlock_amd_vbios", py.None())?;
                return Err(crate::exception(
                    py,
                    "QubesException",
                    format!("AMD VFCT preparation failed: {error}"),
                ));
            }
        }
        "on_stop" => vm.setattr("_airlock_amd_vbios", py.None())?,
        "on_hotplug" => {
            let guest = guest_name(&vm)?;
            let running = vm.call_method0("is_running")?.is_truthy()?;
            call(py, || firmware::check_hotplug(&guest, running))?;
        }
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    }
    Ok(py.None())
}

/// Register lifecycle metadata through Qubes' own decorators on native method descriptors.
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    let extension = py.import("qubes.ext")?;
    let namespace = PyDict::new(py);
    for name in ["settings", "render", "on_pre_start", "on_hotplug"] {
        namespace.set_item(name, descriptor::method(py, name, invoke, false)?)?;
    }
    for (name, events) in [
        ("on_load", vec!["domain-init", "domain-load"]),
        ("on_pre_spawn", vec!["domain-pre-spawn"]),
        ("on_stop", vec!["domain-start-failed", "domain-stopped"]),
    ] {
        let method = descriptor::method(py, name, invoke, false)?;
        let decorate = extension
            .getattr("handler")?
            .call(PyTuple::new(py, events)?, None)?;
        namespace.set_item(name, decorate.call1((method,))?)?;
    }
    module.add(
        "AMDVBIOS",
        descriptor::subclass(py, "AMDVBIOS", extension.getattr("Extension")?, &namespace)?,
    )?;
    Ok(())
}
