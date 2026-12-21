//! Keep a VM stopped across root import, Qubes database publication and dom0 reboot.
//! These synchronous feature pre-events run inside qubesd before its atomic database save.

use airlock_deployment_core::storage::root_import::{
    BEGIN, FEATURE, FINISH, PENDING, abandoned, can_mark, owns,
};
use airlock_nix_core::identity::BootId;
use airlock_qubes::descriptor;
use pyo3::{
    prelude::*,
    types::{PyDict, PyTuple},
};
use std::{fs::File, path::PathBuf};

/// Get the installed file volume for Airlock's plain file pool. Other pools own their commit protocol.
fn file_root<'py>(vm: &Bound<'py, PyAny>) -> PyResult<Option<Bound<'py, PyAny>>> {
    let root = vm.getattr("volumes")?.get_item("root")?;
    let pool = vm
        .getattr("app")?
        .call_method1("get_pool", (root.getattr("pool")?,))?;
    Ok((pool.getattr("driver")?.extract::<String>()? == "file").then_some(root))
}

/// Validate both UUIDs before using a recorded earlier boot as permission to discard staging.
fn attempt_boot(py: Python<'_>, value: &str) -> PyResult<BootId> {
    let (boot, nonce) = value
        .split_once('/')
        .ok_or_else(|| crate::exception(py, "QubesException", "invalid root import attempt"))?;
    let _: BootId = nonce
        .parse()
        .map_err(|e| crate::exception(py, "QubesException", e))?;
    boot.parse()
        .map_err(|e| crate::exception(py, "QubesException", e))
}

fn handle(
    name: &str,
    args: &Bound<'_, PyTuple>,
    kwargs: Option<&Bound<'_, PyDict>>,
) -> PyResult<Py<PyAny>> {
    let py = args.py();
    let vm = crate::argument(args, 1)?;
    let features = vm.getattr("features")?;
    let reason: String = features.call_method1("get", (FEATURE, ""))?.extract()?;
    match name {
        "begin" => {
            let value: String = crate::keyword(kwargs, "value")?.extract()?;
            let boot = attempt_boot(py, &value)?;
            let current = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
            let starting = vm
                .getattr("startup_lock")?
                .call_method0("locked")?
                .is_truthy()?;
            let halted = vm.call_method0("is_halted")?.is_truthy()?;
            if boot.as_str() != current.trim() || !can_mark(&reason, starting, halted) {
                return Err(crate::exception(
                    py,
                    "QubesException",
                    "root import requires the current dom0 boot, a halted VM and no conflicting start prohibition",
                ));
            }
            let previous: String = features.call_method1("get", (BEGIN, ""))?.extract()?;
            if reason == PENDING
                && abandoned(
                    &reason,
                    attempt_boot(py, &previous)?.as_str(),
                    boot.as_str(),
                )
                && let Some(root) = file_root(&vm)?
            {
                let staging: PathBuf = root.getattr("path_import")?.extract()?;
                if staging.try_exists()? {
                    root.call_method1("import_data_end", (false,))?;
                }
            }
            features.set_item(FEATURE, PENDING)?;
        }
        "finish" => {
            let attempt: String = crate::keyword(kwargs, "value")?.extract()?;
            let previous: String = features.call_method1("get", (BEGIN, ""))?.extract()?;
            if !owns(&reason, &previous, &attempt) {
                return Err(crate::exception(
                    py,
                    "QubesException",
                    "root import no longer owns the start prohibition",
                ));
            }
            if let Some(root) = file_root(&vm)? {
                // The file driver renames the imported image. Persist both bytes and directory
                // entry before the database save that permits the next VM start.
                let staging: PathBuf = root.getattr("path_import")?.extract()?;
                if staging.try_exists()? {
                    return Err(crate::exception(
                        py,
                        "QubesException",
                        "root volume still has an unfinished import",
                    ));
                }
                let path: PathBuf = root.getattr("path")?.extract()?;
                File::open(&path)?.sync_all()?;
                File::open(path.parent().ok_or_else(|| {
                    crate::exception(py, "QubesException", "root disk has no parent directory")
                })?)?
                .sync_all()?;
            }
            features.del_item(BEGIN)?;
            features.del_item(FEATURE)?;
        }
        "protect" => {
            let value: String = crate::keyword(kwargs, "value")?.extract()?;
            if reason == PENDING && value != PENDING {
                return Err(crate::exception(
                    py,
                    "QubesException",
                    "root disk replacement pending",
                ));
            }
        }
        _ => return Err(pyo3::exceptions::PyAttributeError::new_err(name.to_owned())),
    }
    Ok(py.None())
}

/// Both feature changes are included in the originating Qubes feature operation's database save.
pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = module.py();
    let ext = py.import("qubes.ext")?;
    let namespace = PyDict::new(py);
    for (name, key) in [("begin", BEGIN), ("finish", FINISH), ("protect", FEATURE)] {
        let method = descriptor::method(py, name, handle, false)?;
        let handler = ext
            .getattr("handler")?
            .call1((format!("domain-feature-pre-set:{key}"),))?;
        namespace.set_item(name, handler.call1((method,))?)?;
    }
    module.add(
        "RootImport",
        descriptor::subclass(py, "RootImport", ext.getattr("Extension")?, &namespace)?,
    )
}
