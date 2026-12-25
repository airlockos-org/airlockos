//! Scratch metadata initialization, immutable boot checks and failed-start cleanup.
use super::*;

#[derive(PartialEq, Eq)]
enum Phase {
    Initialize,
    CheckOnly,
}

/// Decode only the scratch feature derived from an admitted backend by setup.
fn scratch(vm: &Bound<'_, PyAny>) -> PyResult<Option<ScratchDisk>> {
    let value = vm
        .getattr("features")?
        .call_method1("get", ("airlock-hermit-scratch", ""))?
        .extract::<String>()?;
    if value.is_empty() {
        return Ok(None);
    }
    let disk: ScratchDisk =
        serde_json::from_str(&value).map_err(|e| crate::exception(vm.py(), "QubesException", e))?;
    disk.validate()
        .map_err(|e| crate::exception(vm.py(), "QubesException", e))?;
    Ok(Some(disk))
}

/// Admit one reset-on-start, freshly encrypted volume through upstream storage.
/// Initialization creates metadata only; Qubes' authorized start performs I/O.
fn prepare_scratch(vm: &Bound<'_, PyAny>, disk: Option<ScratchDisk>, phase: Phase) -> PyResult<()> {
    let py = vm.py();
    let volumes = vm.getattr("volumes")?;
    if volumes.len()? != 0 {
        // Reconcile only our canonical ephemeral metadata, after upstream stop
        // has removed both its file and encryption mapping. No disk is deleted
        // here, and active/exported volumes cannot be replaced during rollback.
        validate_scratch(vm, None)?;
        let volume = volumes.get_item("volatile")?;
        let current = volume.getattr("size")?.extract::<u64>()?;
        if disk.is_none_or(|disk| disk.bytes != current) {
            let name: airlock_nix_core::identity::GuestName = vm
                .getattr("name")?
                .extract::<String>()?
                .parse()
                .map_err(|e| crate::exception(py, "QubesException", e))?;
            let source = ScratchDisk { bytes: current }.device_path(&name);
            let path = volume.getattr("path")?.extract::<String>()?;
            let inactive = phase == Phase::Initialize
                && vm.call_method0("is_halted")?.is_truthy()?
                && !volume.call_method0("is_running")?.is_truthy()?
                && !std::path::Path::new(&path).try_exists()?
                && !std::path::Path::new(&source).try_exists()?;
            if !inactive {
                return Err(crate::exception(
                    py,
                    "QubesException",
                    "scratch contract may change only after storage cleanup",
                ));
            }
            // FilePool's public list exposes its metadata cache. Retire the
            // same object without invoking remove(), which performs disk I/O.
            vm.setattr("_airlock_scratch_dirty", true)?;
            volume
                .getattr("pool")?
                .call_method0("list_volumes")?
                .call_method1("remove", (&volume,))?;
            volumes.del_item("volatile")?;
            vm.getattr("volume_config")?.del_item("volatile")?;
        }
    }
    let Some(disk) = disk else {
        return Ok(());
    };
    if volumes.len()? == 0 {
        if phase != Phase::Initialize || !vm.call_method0("is_halted")?.is_truthy()? {
            return Err(crate::exception(
                py,
                "QubesException",
                "scratch may only be initialized before an authorized start",
            ));
        }
        let config = PyDict::new(py);
        for (key, value) in [
            ("rw", true),
            ("snap_on_start", false),
            ("save_on_stop", false),
            ("ephemeral", true),
        ] {
            config.set_item(key, value)?;
        }
        config.set_item("size", disk.bytes)?;
        config.set_item("revisions_to_keep", 0)?;
        vm.setattr("_airlock_scratch_dirty", true)?;
        vm.getattr("storage")?
            .call_method1("init_volume", ("volatile", &config))?;
        vm.getattr("volume_config")?.set_item("volatile", config)?;
    }
    validate_scratch(vm, Some(disk.bytes))
}

/// Validate identity and flags before querying paths or size from a volume.
fn validate_scratch(vm: &Bound<'_, PyAny>, bytes: Option<u64>) -> PyResult<()> {
    let py = vm.py();
    let volumes = vm.getattr("volumes")?;
    if volumes.len()? != 1 || !volumes.contains("volatile")? {
        return Err(crate::exception(
            py,
            "QubesException",
            "Hermit requires its sole declared scratch volume",
        ));
    }
    let volume = volumes.get_item("volatile")?;
    let name = vm.getattr("name")?.extract::<String>()?;
    // Hermit is not a TemplateVM: upstream FilePool owns this canonical VID.
    let expected_vid = format!("appvms/{name}/volatile");
    let valid = volume.getattr("name")?.extract::<String>()? == "volatile"
        && volume.getattr("vid")?.extract::<String>()? == expected_vid
        && volume
            .getattr("pool")?
            .getattr("driver")?
            .extract::<String>()?
            == "file"
        && volume.getattr("source")?.is_none()
        && volume.getattr("domain")?.is_none()
        && volume.getattr("rw")?.is_truthy()?
        && volume.getattr("ephemeral")?.is_truthy()?
        && !volume.getattr("save_on_stop")?.is_truthy()?
        && !volume.getattr("snap_on_start")?.is_truthy()?
        && volume.getattr("revisions_to_keep")?.extract::<u64>()? == 0
        && {
            let size = volume.getattr("size")?.extract::<u64>()?;
            ScratchDisk { bytes: size }.validate().is_ok()
                && bytes.is_none_or(|bytes| bytes == size)
        };
    if !valid {
        return Err(crate::exception(
            py,
            "QubesException",
            "Hermit scratch volume differs from the admitted ephemeral contract",
        ));
    }
    Ok(())
}

fn encode(vm: &Bound<'_, PyAny>, disk: Option<ScratchDisk>) -> PyResult<String> {
    serde_json::to_string(&disk).map_err(|e| crate::exception(vm.py(), "QubesException", e))
}

pub(super) fn initialize(vm: &Bound<'_, PyAny>) -> PyResult<Option<ScratchDisk>> {
    let disk = scratch(vm)?;
    prepare_scratch(vm, disk, Phase::Initialize)?;
    // Offline Qubes readers must see the same backing references as qubesd.
    // Keep the flag set across a failed save, even when retrying removal.
    if vm.getattr("_airlock_scratch_dirty")?.is_truthy()? {
        vm.getattr("app")?.call_method0("save")?;
        vm.setattr("_airlock_scratch_dirty", false)?;
    }
    Ok(disk)
}

pub(super) fn capture(vm: &Bound<'_, PyAny>) -> PyResult<()> {
    let disk = initialize(vm)?;
    vm.setattr("_airlock_hermit_scratch", encode(vm, disk)?)
}

pub(super) fn checked(vm: &Bound<'_, PyAny>) -> PyResult<Option<ScratchDisk>> {
    let disk = scratch(vm)?;
    if vm.getattr("_airlock_hermit_scratch")?.extract::<String>()? != encode(vm, disk)? {
        return Err(crate::exception(
            vm.py(),
            "QubesException",
            "scratch contract changed during boot",
        ));
    }
    prepare_scratch(vm, disk, Phase::CheckOnly)?;
    Ok(disk)
}

/// Return a coroutine to Qubes even when no disk was initialized by this attempt.
pub(super) fn cleanup(vm: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    let py = vm.py();
    // Qubes does not stop storage when start_encrypted fails before
    // domain creation. Await its own cleanup before allowing a retry;
    // otherwise FileVolume retains its running/export lock. Never
    // operate on a live domain or metadata outside this boot's contract.
    let captured = if vm.hasattr("_airlock_hermit_scratch")? {
        vm.getattr("_airlock_hermit_scratch")?.extract::<String>()?
    } else {
        String::new()
    };
    if !captured.is_empty() && vm.call_method0("is_halted")?.is_truthy()? {
        let disk: Option<ScratchDisk> = serde_json::from_str(&captured)
            .map_err(|e| crate::exception(py, "QubesException", e))?;
        if let Some(disk) = disk {
            validate_scratch(vm, Some(disk.bytes))?;
            return Ok(vm.getattr("storage")?.call_method0("stop")?.unbind());
        }
    }
    Ok(py.import("asyncio")?.call_method1("sleep", (0,))?.unbind())
}
