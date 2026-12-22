//! Publish boot settings and complete the QubesDB readiness handoff.
use super::*;

/// Complete the native control startup handoff on Qubes' own event loop.
/// Guest readiness selects no clients or rules: the protected boot record and
/// current upstream NetVM relationships determine the normal policy rewrites.
/// Calls are synchronous, bounded by the supported client count and idempotent
/// within a boot. A qubesd restart may safely repeat the upstream replacement.
pub(super) fn refresh_control_policies(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = vm.py();
    if !artifact(vm)?.application.networking()
        || !vm.getattr("provides_network")?.is_truthy()?
        || !vm.call_method0("is_running")?.is_truthy()?
    {
        return Ok(());
    }
    let value = vm
        .getattr("untrusted_qdb")?
        .call_method1("read", (READY_PATH,))?
        .extract::<Option<Vec<u8>>>()?;
    let Some(value) = value else {
        return Ok(());
    };
    let Ok(challenge) = String::from_utf8(value) else {
        return Ok(());
    };
    if challenge.len() != 36 {
        return Ok(());
    }
    let xid = vm.getattr("xid")?.extract::<u32>()?;
    if vm.hasattr("_airlock_hermit_control_refreshed")? {
        let previous = vm.getattr("_airlock_hermit_control_refreshed")?;
        if !previous.is_none() && previous.extract::<(u32, String)>()? == (xid, challenge.clone()) {
            return Ok(());
        }
    }
    let name = vm.getattr("name")?.extract::<String>()?;
    let image = artifact(vm)?;
    if !airlock_dom0_hermit::control_boot_matches(&name, &image, xid, challenge.as_bytes())
        .map_err(|error| crate::exception(py, "QubesException", error))?
    {
        return Ok(());
    }

    // Bound collection before the first rewrite. Never select an arbitrary
    // subset when the configured topology exceeds the guest's capacity.
    let mut clients = Vec::new();
    for client in vm.getattr("connected_vms")?.try_iter()? {
        let client = client?;
        if clients.len() == MAX_CLIENTS {
            return Err(crate::exception(
                py,
                "QubesException",
                "native Hermit firewall client capacity exceeded",
            ));
        }
        clients.push(client);
    }
    for client in clients {
        if client.getattr("netvm")?.is(vm) && client.call_method0("is_running")?.is_truthy()? {
            vm.call_method1("reload_firewall_for_vm", (client,))?;
        }
    }
    vm.setattr("_airlock_hermit_control_refreshed", (xid, challenge))?;
    vm.getattr("log")?.call_method1(
        "info",
        ("airlock-hermit native-control=synchronized policies=refreshed",),
    )?;
    Ok(())
}

pub(super) fn publish_parameters(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = vm.py();
    let image = artifact(vm)?;
    if image.application.networking() {
        let name = vm.getattr("name")?.extract::<String>()?;
        let generation = vm
            .getattr("features")?
            .get_item("airlock-hermit-generation")?
            .extract::<String>()?;
        let parameters = py
            .detach(|| airlock_dom0_hermit::parameters_for_boot(&name, &image, &generation))
            .map_err(|error| crate::exception(py, "QubesException", error))?;
        if let Some(parameters) = parameters {
            let encoded = airlock_firewall_parameters::encode(parameters).map_err(|error| {
                crate::exception(
                    py,
                    "QubesException",
                    format!("invalid firewall startup settings: {error:?}"),
                )
            })?;
            vm.getattr("untrusted_qdb")?.call_method1(
                "write",
                (airlock_qubes_network::FIREWALL_PARAMETERS_PATH, encoded),
            )?;
        }
    }

    Ok(())
}

pub(super) fn started(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = vm.py();
    let name = vm.getattr("name")?.extract::<String>()?;
    let xid = vm.getattr("xid")?.extract::<u32>()?;
    airlock_dom0_hermit::started(&name, xid)
        .map_err(|error| crate::exception(py, "QubesException", error))?;
    recovery::observe_running(vm, &artifact(vm)?)?;
    vm.getattr("log")?
        .call_method1("info", ("airlock-hermit state=started xid=%s", xid))?;
    // A fast guest can notify before domain-start records its xid. The
    // read here closes that race without another guest request/replay.
    refresh_control_policies(vm)?;

    Ok(())
}
