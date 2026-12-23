//! Finite nested-VM replies exercise staged boot orchestration without starting a VM.

use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

/// Publish only fixture reports and record the exact image/overlay reuse environment supplied by the real flow script.
pub(crate) fn execute(root: &Path, name: &str) -> Result<()> {
    let phase = match name {
        "nix" => {
            println!("{image}", image = root.join("image").display());
            "resolve"
        }
        "run-nested-gui-smoke.sh"
            if std::env::var("AIRLOCK_BASELINE_REFRESH").is_ok()
                && std::env::var("AIRLOCK_RUN_SETUP_CONFIG").as_deref() == Ok("1")
                && std::env::var("AIRLOCK_RUN_CONFIG_VMS_SMOKE").as_deref() == Ok("0") =>
        {
            for key in [
                "AIRLOCK_KEEP_VM",
                "AIRLOCK_REUSE_WARM_VM",
                "AIRLOCK_VM_MANAGED",
            ] {
                anyhow::ensure!(
                    std::env::var(key)? == "0",
                    "unexpected baseline launch mode"
                );
            }
            let directory = std::path::PathBuf::from(std::env::var_os("AIRLOCK_VM_DIR").unwrap());
            let logs = std::path::PathBuf::from(std::env::var_os("AIRLOCK_LOG_DIR").unwrap());
            for name in ["test.qcow2", "test-OVMF_VARS.fd"] {
                let file = directory.join(name);
                if file.try_exists()? {
                    fs::remove_file(&file)?;
                }
                fs::write(file, name)?;
            }
            fs::write(
                logs.join("vm-gui-setup-config.json"),
                serde_json::to_vec(&json!({"schema":"airlock.setup-config.v1","status":"passed"}))?,
            )?;
            "baseline"
        }
        "run-nested-gui-smoke.sh" => {
            let phase = if std::env::var("AIRLOCK_RUN_CONFIG_BOOT_VERIFY").as_deref() == Ok("1") {
                "verify"
            } else {
                "stage"
            };
            let mut call = json!({"phase": phase});
            for key in [
                "AIRLOCK_VM_DIR",
                "AIRLOCK_VM_IMAGE_ATTR",
                "AIRLOCK_VM_SKIP_BASE_BUILD",
                "AIRLOCK_VM_FRESH",
            ] {
                call[key] = json!(std::env::var(key)?);
            }
            writeln!(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(root.join("calls.jsonl"))?,
                "{call}"
            )?;
            let reports: Value = serde_json::from_slice(&fs::read(root.join("reports.json"))?)?;
            let dir = std::path::PathBuf::from(std::env::var("AIRLOCK_VM_DIR")?);
            let attr = std::env::var("AIRLOCK_VM_IMAGE_ATTR")?;
            let disk = dir.join(format!("{attr}.qcow2"));
            if phase == "stage" {
                fs::write(&disk, b"guest")?;
                fs::write(dir.join(format!("{attr}-OVMF_VARS.fd")), b"firmware")?;
            } else if reports["replace_disk"] == true {
                fs::remove_file(&disk)?;
                fs::write(&disk, b"guest")?;
            }
            let name = if phase == "verify" {
                "vm-gui-config-boot-verify.json"
            } else {
                "vm-gui-config-vms-smoke.json"
            };
            fs::write(
                root.join("logs").join(name),
                serde_json::to_vec(&reports[phase])?,
            )?;
            phase
        }
        _ => bail!("unexpected boot flow peer: {name}"),
    };
    writeln!(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("events"))?,
        "{phase}"
    )?;
    Ok(())
}
