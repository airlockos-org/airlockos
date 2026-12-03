//! Observe PCI assignments through upstream Qubes objects without changing ownership.

use super::values::{optional, plain};
pub use airlock_machine_core::gpu::FirmwareVm;
use airlock_machine_core::gpu::{
    AssignedPciDevice, FirmwareAssignment, FirmwareFeatures, Inventory, InventoryAssignment,
    InventoryDomain,
};
use anyhow::Result;
use pyo3::prelude::*;
use serde_json::Value;

/// Read template-inherited graphics features and assignments at a lifecycle boundary.
pub fn vm(vm: &Bound<'_, PyAny>) -> Result<FirmwareVm> {
    let features = vm.getattr("features")?;
    let feature = |name, default| features.call_method1("check_with_template", (name, default));
    let mut assignments = Vec::new();
    for item in vm
        .getattr("devices")?
        .get_item("pci")?
        .call_method0("get_assigned_devices")?
        .try_iter()?
    {
        let item = item?;
        let mut devices = Vec::new();
        for device in item.getattr("devices")?.try_iter()? {
            let device = device?;
            let text =
                |name| -> PyResult<String> { Ok(device.getattr(name)?.str()?.to_str()?.into()) };
            let segment = text("segment")?;
            let bus = text("bus")?;
            let slot = text("device")?;
            let function = text("function")?;
            devices.push(AssignedPciDevice {
                host_bdf: format!("{segment}:{bus}:{slot}.{function}").parse()?,
                port_id: device.getattr("port_id")?.extract()?,
            });
        }
        assignments.push(FirmwareAssignment {
            required: item.getattr("required")?.is_truthy()?,
            backend_qid: item.getattr("backend_domain")?.getattr("qid")?.extract()?,
            devices,
        });
    }

    let py = vm.py();
    let video_model =
        feature("video-model", "".into_pyobject(py)?.into_any())?.extract::<String>()?;
    let uefi = feature("uefi", false.into_pyobject(py)?.to_owned().into_any())?.is_truthy()?;
    let linux_stubdom = feature(
        "linux-stubdom",
        true.into_pyobject(py)?.to_owned().into_any(),
    )?
    .is_truthy()?;
    let qemu_extra_args =
        feature("qemu-extra-args", "".into_pyobject(py)?.into_any())?.extract::<String>()?;

    Ok(FirmwareVm {
        name: vm.getattr("name")?.extract::<String>()?.parse()?,
        uuid: vm.getattr("uuid")?.str()?.to_str()?.to_owned(),
        virt_mode: vm.getattr("virt_mode")?.extract()?,
        features: FirmwareFeatures {
            video_model,
            uefi,
            linux_stubdom,
            qemu_extra_args,
        },
        assignments,
    })
}

/// Observe all VMs through the upstream Admin client, including resolved PCI port identity.
pub fn inventory(port: &str) -> Result<Inventory> {
    Python::attach(|py| {
        let app = py.import("qubesadmin")?.getattr("Qubes")?.call0()?;
        observe_inventory(&app, port)
    })
}

/// Read an existing Admin client object, also used by read-only upstream regression probes.
pub fn observe(app: &Bound<'_, PyAny>, port: &str) -> Result<Value> {
    Ok(serde_json::to_value(observe_inventory(app, port)?)?)
}

fn observe_inventory(app: &Bound<'_, PyAny>, port: &str) -> Result<Inventory> {
    let domains = app.getattr("domains")?;
    let resolved = if port.is_empty() {
        None
    } else {
        domains
            .get_item("dom0")?
            .getattr("devices")?
            .get_item("pci")?
            .get_item(port)?
            .getattr("data")?
            .call_method1("get", ("sbdf",))?
            .extract::<Option<String>>()?
            .map(|address| address.parse())
            .transpose()?
    };
    let mut records = Vec::new();
    for vm in domains.try_iter()? {
        let vm = vm?;
        let pci = vm.getattr("devices")?.get_item("pci")?;
        let collect = |method| -> Result<Vec<InventoryAssignment>> {
            pci.call_method0(method)?
                .try_iter()?
                .map(|item| {
                    let item = item?;
                    let mode = optional(&item, "mode")?;
                    Ok(InventoryAssignment {
                        backend: item.getattr("backend_domain")?.getattr("name")?.extract()?,
                        port: item.getattr("port_id")?.extract()?,
                        mode: if mode.is_none() {
                            None
                        } else {
                            optional(&mode, "value")?.extract()?
                        },
                        device_id: optional(&item, "device_id")?.extract()?,
                        options: plain(&item.getattr("options")?)?,
                    })
                })
                .collect()
        };
        records.push(InventoryDomain {
            name: vm.getattr("name")?.extract()?,
            running: vm.call_method0("is_running")?.is_truthy()?,
            assignments: collect("get_assigned_devices")?,
            attached: collect("get_attached_devices")?,
        });
    }
    Ok(Inventory {
        resolved,
        domains: records,
    })
}
