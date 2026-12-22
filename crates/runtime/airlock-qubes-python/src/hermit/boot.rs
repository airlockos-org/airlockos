//! Validate start prerequisites and bind the generated XML to the live boot.
use super::*;

/// Resolve the admitted GUI reference through live upstream Qubes objects.
fn authority(vm: &Bound<'_, PyAny>, image: &Descriptor) -> PyResult<Option<u16>> {
    if image.authority != AuthorityMode::Normal {
        return Ok(None);
    }
    let name = vm
        .getattr("features")?
        .get_item("airlock-clipboard-authority")?
        .extract::<String>()?;
    name.parse::<airlock_nix_core::identity::GuestName>()
        .map_err(|e| crate::exception(vm.py(), "QubesException", e))?;
    let gui = vm.getattr("app")?.getattr("domains")?.get_item(&name)?;
    if !gui.call_method0("is_running")?.is_truthy()? {
        return Err(crate::exception(
            vm.py(),
            "QubesException",
            "clipboard GUI authority must be running",
        ));
    }
    let domain = gui.getattr("xid")?.extract::<u16>()?;
    if domain == 0 || domain >= 0x7ff0 {
        return Err(crate::exception(
            vm.py(),
            "QubesException",
            "invalid clipboard GUI domain",
        ));
    }
    Ok(Some(domain))
}

/// Bind one boot to the live relationships appropriate to its application.
/// Qubes 4.3.44 starts netvm between pre-start and pre-spawn, so a network
/// application captures its upstream only at pre-spawn. Clipboard keeps its
/// existing earlier authority/scratch preparation ordering.
fn prepare_boot(vm: &Bound<'_, PyAny>, image: &Descriptor) -> PyResult<()> {
    let py = vm.py();
    let name = vm.getattr("name")?.extract::<String>()?;
    let generation = vm
        .getattr("features")?
        .get_item("airlock-hermit-generation")?
        .extract::<String>()?;
    let authority = authority(vm, image)?;
    let upstream = network::attachment(vm, image)?;
    let nonce = py
        .detach(|| {
            if let Some(upstream) = upstream {
                airlock_dom0_hermit::preparing_with_network(&name, image, &generation, upstream)
            } else {
                airlock_dom0_hermit::preparing_with_authority(&name, image, &generation, authority)
            }
        })
        .map_err(|error| crate::exception(py, "QubesException", error))?;
    vm.setattr("_airlock_hermit_nonce", nonce)?;
    vm.setattr("_airlock_hermit_authority", authority)?;
    vm.getattr("log")?.call_method1(
        "info",
        (
            "airlock-hermit state=verified artifact=%s source=%s generation=%s",
            image.sha256.as_str(),
            image.source_revision.as_str(),
            generation,
        ),
    )?;
    Ok(())
}

pub(super) fn pre_start(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    let py = vm.py();
    recovery::guard(vm, true)?;
    // A failed preflight must not reuse a previous boot's cleanup authority.
    vm.setattr("_airlock_hermit_scratch", "")?;
    vm.setattr("_airlock_hermit_control_refreshed", py.None())?;
    let image = artifact(vm)?;
    network::validate_provider(vm, &image)?;
    let memory = vm.getattr("memory")?.extract::<u64>()?;
    let valid = vm.getattr("virt_mode")?.extract::<String>()? == "pvh"
        && vm.getattr("vcpus")?.extract::<u64>()? == 1
        && vm.getattr("maxmem")?.extract::<u64>()? == memory
        && vm.getattr("kernel")?.extract::<String>()?.is_empty()
        && (image.application.networking() != vm.getattr("netvm")?.is_none())
        && (image.application.networking() == vm.getattr("provides_network")?.is_truthy()?)
        && vm.getattr("guivm")?.is_none()
        && vm.getattr("audiovm")?.is_none()
        && !vm
            .getattr("features")?
            .call_method1("get", ("qrexec", false))?
            .is_truthy()?
        && !vm
            .getattr("features")?
            .call_method1("get", ("gui", false))?
            .is_truthy()?;
    if !valid {
        return Err(crate::exception(
            py,
            "QubesException",
            "incompatible Hermit guest configuration",
        ));
    }
    py.detach(|| airlock_dom0_hermit::verify(&image, memory))
        .map_err(|error| crate::exception(py, "QubesException", error))?;
    scratch::capture(vm)?;
    vm.setattr("_airlock_hermit_nonce", "")?;
    if !image.application.networking() {
        prepare_boot(vm, &image)?;
    }

    Ok(())
}

pub(super) fn pre_spawn(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    recovery::guard(vm, false)?;
    let image = artifact(vm)?;
    if image.application.networking() {
        prepare_boot(vm, &image)?;
    }

    Ok(())
}

pub(super) fn config(vm: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = vm.py();
    recovery::guard(vm, false)?;
    let disk = scratch::checked(vm)?;
    let xml = py
        .import("qubes.vm.qubesvm")?
        .getattr("QubesVM")?
        .getattr("create_config_file")?
        .call1((vm,))?
        .extract::<String>()?;
    let image = artifact(vm)?;
    let memory = vm.getattr("memory")?.extract::<u64>()?;
    let nonce = vm.getattr("_airlock_hermit_nonce")?.extract::<String>()?;
    let authority = authority(vm, &image)?;
    if image.authority == AuthorityMode::Normal
        && authority
            != vm
                .getattr("_airlock_hermit_authority")?
                .extract::<Option<u16>>()?
    {
        return Err(crate::exception(
            py,
            "QubesException",
            "clipboard authority restarted during boot",
        ));
    }
    let name: airlock_nix_core::identity::GuestName = vm
        .getattr("name")?
        .extract::<String>()?
        .parse()
        .map_err(|e| crate::exception(py, "QubesException", e))?;
    let upstream = network::attachment(vm, &image)?;
    let xml = if let Some(upstream) = upstream {
        if !airlock_dom0_hermit::network_boot_matches(name.as_str(), &image, &nonce, &upstream)
            .map_err(|error| crate::exception(py, "QubesException", error))?
        {
            return Err(crate::exception(
                py,
                "QubesException",
                "upstream changed during firewall startup",
            ));
        }
        let log_filter = vm
            .getattr("features")?
            .call_method1("get", ("airlock-hermit-log-filter",))?
            .extract::<Option<String>>()?;
        airlock_dom0_hermit::boot_xml_with_network(
            &xml,
            &image,
            memory,
            &nonce,
            &upstream,
            log_filter.as_deref(),
        )
    } else {
        airlock_dom0_hermit::boot_xml_with_scratch(
            &xml,
            &image,
            memory,
            &nonce,
            authority,
            disk.as_ref().map(|disk| (disk, &name)),
        )
    }
    .map_err(|error| crate::exception(py, "QubesException", error))?;
    recovery::guard(vm, false)?;
    Ok(xml.into_pyobject(py)?.into_any().unbind())
}
