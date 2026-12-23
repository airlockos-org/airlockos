//! Inert setup outcomes, native report finalization and boot readiness.

use super::{option, qubes, target};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::process::Command;
use std::{fs, path::Path};

pub(super) fn configure(root: &Path, data: &mut Value, arguments: &[String]) -> Result<()> {
    let path = Path::new(option(arguments, "--topology")?);
    {
        let topology: Value = serde_json::from_slice(&fs::read(path)?)?;
        for (name, domain) in topology["domains"].as_object().context("fixture domains")? {
            if domain["backend"]["type"] == "hermit" {
                let artifact: airlock_nix_core::hermit_artifact::Descriptor =
                    serde_json::from_value(domain["backend"]["artifact"].clone())?;
                data["features"][name] = json!({
                    "airlock-system-source":domain["backend"]["system"]["source"],
                    "airlock-hermit-artifact":serde_json::to_string(&artifact)?
                });
            }
        }
    }
    let output = std::env::var_os("AIRLOCK_LOG_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| root.join("log"));
    let phase = if arguments.iter().any(|a| a == "--prepare-only") {
        "prepare-only"
    } else if arguments.iter().any(|a| a == "--finish-only") {
        "finish-only"
    } else {
        "all"
    };
    if phase == "prepare-only"
        && let Some(mapping) = data["staged_after_prepare"].as_object()
    {
        // Simulate a changed compatibility file after checked staging was captured.
        fs::write(
            output
                .parent()
                .context("transaction directory")?
                .join("staged.json"),
            serde_json::to_vec(mapping)?,
        )?;
    }

    if phase == "finish-only"
        && let Some(mapping) = data["selected_after_setup"].as_object().cloned()
    {
        // External selection can drift after setup succeeded but before final verification.
        for (name, generation) in mapping {
            data["selected"][&name] = generation.clone();
            data["features"][&name]["airlock-store-generation"] = json!(generation.to_string());
        }
    }

    // Qubes may save guest changes after the coordinator's initial cache comparison.
    if let Some(xml) = data["xml_during_setup"].as_str() {
        fs::write(root.join("qubes.xml"), xml)?;
    }
    setup_report(
        &output,
        path,
        phase,
        Path::new(&std::env::var_os("AIRLOCK_FIXTURE_DOM0_BINARY").context("native dom0 binary")?),
        data,
    )?;

    Ok(())
}

pub(super) fn systemctl(data: &mut Value, arguments: &[String]) -> Result<()> {
    if arguments.first().map(String::as_str) == Some("show")
        && let Some(name) = target(arguments)?
            .strip_prefix("airlock-boot-guest@")
            .and_then(|name| name.strip_suffix(".service"))
    {
        let states = data["boot_unit_states"][name]
            .as_array_mut()
            .context("supply boot unit states for the scoped boot fixture")?;
        let state = states
            .first()
            .and_then(Value::as_str)
            .context("boot unit state")?
            .to_owned();
        if states.len() > 1 {
            states.remove(0);
        }
        println!("ActiveState={state}");
        // An inactive unit may still have its submitted start job queued.
        println!(
            "Job={job}",
            job = if state == "inactive" {
                "1 /fixture/job/1"
            } else {
                ""
            }
        );
        if state == "active" {
            qubes::start(data, name)?;
        }
    }
    Ok(())
}

pub(super) fn boot(data: &mut Value, arguments: &[String]) -> Result<()> {
    let topology: Value =
        serde_json::from_slice(&fs::read(arguments.get(1).context("boot topology")?)?)?;
    let domain = &topology["domains"][&arguments[0]];
    if domain["backend"]["artifact"]["authority"] == "normal" {
        let gui = domain["features"]["airlock-clipboard-authority"]
            .as_str()
            .context("clipboard GUI authority")?;
        ensure!(
            qubes::running(data, gui)?,
            "clipboard GUI authority must be running"
        );
    }
    qubes::start(data, &arguments[0])?;
    if data["restart_gui_after_start"] == arguments[0] {
        data["xid_observations"] = json!({"sys-gui":[2]});
    }

    Ok(())
}

/// Build an inert task set and let the production finalizer assemble the helper receipt.
pub(crate) fn setup_report(
    output: &Path,
    path: &Path,
    phase: &str,
    program: &Path,
    data: &Value,
) -> Result<()> {
    fs::create_dir_all(output)?;
    let topology: Value = serde_json::from_slice(&fs::read(path)?)?;
    let run = std::env::var("AIRLOCK_SETUP_RUN_ID")?;
    let topology_hash = format!(
        "{hash:x}",
        hash = Sha256::digest(serde_json::to_vec(&topology)?)
    );
    if matches!(phase, "prepare-only" | "all") {
        fs::write(output.join("rust-vm-actions.jsonl"), "")?;
        fs::write(output.join("rust-setup-helpers.jsonl"), "")?;
        fs::write(
            output.join("task-preparation.json"),
            serde_json::to_vec(&json!({
                "task":"preparation", "run_id":run, "topology_hash":topology_hash,
                "scope":"all", "mode":"apply", "status":"passed", "pending":false, "unsupported":0
            }))?,
        )?;
    }
    if phase == "all" {
        // Scoped boot supplies an effective topology containing just the applicable VMs.
        for domain in topology["domains"]
            .as_object()
            .context("fixture domains")?
            .keys()
        {
            for kind in ["configuration", "backend", "devices"] {
                fs::write(
                    output.join(format!("task-{domain}-{kind}.json")),
                    serde_json::to_vec(&json!({
                        "task":{"vm":{"domain":domain, "kind":kind}},
                        "run_id":run, "topology_hash":topology_hash, "scope":"single",
                        "mode":"apply", "status":"passed", "pending":false, "unsupported":0
                    }))?,
                )?;
            }
        }
    }
    let mut report = json!({
        "schema":"airlock.setup-config.v1", "status":"passed", "topology":path,
        "restart_required":false, "unsupported_domains_count":0,
        "mode":"apply", "scope":"all", "phase":phase,
        "run_id":run, "topology_hash":topology_hash,
        "reason":"fixture completed", "live_actions":[], "restart_actions":[], "unsupported_domains":[]
    });
    for counter in [
        "templates_changed",
        "kernels_changed",
        "domains_changed",
        "prefs_changed",
        "features_changed",
        "services_changed",
        "devices_changed",
        "qrexec_policy_changed",
        "root_images_changed",
        "store_volumes_changed",
        "state_volumes_changed",
        "store_views_changed",
        "qubesd_restarts",
    ] {
        report[counter] = json!(0);
    }
    fs::write(
        output.join("setup-config.json"),
        serde_json::to_vec(&report)?,
    )?;
    let result = Command::new(program)
        .args(["setup-config", "finalize", "--result"])
        .arg(output.join("setup-config.json"))
        .output()?;
    ensure!(
        result.status.success(),
        "native report finalization: {error}",
        error = String::from_utf8_lossy(&result.stderr)
    );
    if let Some(overrides) = data["setup_report_override"].as_object() {
        let path = output.join("setup-config.json");
        let mut report: Value = serde_json::from_slice(&fs::read(&path)?)?;
        for (key, value) in overrides {
            report[key] = value.clone();
        }
        fs::write(path, serde_json::to_vec(&report)?)?;
    }
    Ok(())
}
