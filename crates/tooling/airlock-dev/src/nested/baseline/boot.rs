//! Compare the staged host generation against the running system after reboot.

use super::*;

#[derive(serde::Deserialize)]
struct BootStage {
    // Configuration smoke report version.
    schema: String,
    // Outcome of the disposable configuration run.
    status: BaselineStatus,
    // Host activation requested during the first boot.
    dom0_system_apply: HostApply,
    // Machine observation taken before reboot.
    config_status: BootStatus,
}

#[derive(serde::Deserialize)]
struct HostApply {
    // Activation outcome.
    status: BaselineStatus,
    // Selected candidate system.
    host_system_source: String,
    // NixOS activation operation requested by the scenario.
    host_system_switch_action: String,
    // Whether activation requires a reboot.
    reboot_required: bool,
}

#[derive(serde::Deserialize)]
struct Reboot {
    // Whether outstanding actions require rebooting.
    required: bool,
}

#[derive(serde::Deserialize)]
struct HostGeneration {
    // Whether the selected host generation is running.
    active: bool,
    // Source selected for next boot, when reported.
    staged_source: Option<String>,
    // Source currently running, when reported.
    current_source: Option<String>,
    // Pending reboot observed for the selected generation.
    pending_reboot: Reboot,
}

#[derive(serde::Deserialize)]
struct BootStatus {
    // Configuration-wide pending reboot evidence when supplied by the stage.
    pending_reboot: Option<Reboot>,
    // Selected and running generation evidence.
    host_generation: HostGeneration,
}

#[derive(serde::Deserialize)]
struct BootVerification {
    // Boot verification report version.
    schema: String,
    // Outcome of comparing selected and running systems.
    status: BaselineStatus,
    // Candidate system expected to run.
    expected_host_system_source: String,
    // System selected in the persistent profile.
    host_system_profile_resolved_target: String,
    // System running after reboot.
    run_current_system_resolved_target: String,
    // Pending reboot evidence after the second boot.
    pending_reboot: Reboot,
    // Complete configuration observation after reboot.
    status_json: BootStatus,
}

fn staged_source(document: &RawValue) -> Result<String> {
    let evidence: BootStage = serde_json::from_str(document.get())?;
    let apply = evidence.dom0_system_apply;
    let expected = apply.host_system_source;
    ensure!(!expected.is_empty(), "stage omitted host system source");
    let status = evidence.config_status;
    let host = status.host_generation;
    ensure!(
        evidence.schema == "airlock.config-vms-smoke.v1"
            && evidence.status == BaselineStatus::Passed
            && apply.status == BaselineStatus::Passed
            && apply.host_system_switch_action == "boot"
            && apply.reboot_required
            && status.pending_reboot.is_some_and(|reboot| reboot.required)
            && !host.active
            && host.staged_source.as_deref() == Some(expected.as_str())
            && host.pending_reboot.required,
        "stage did not leave the expected pending boot generation"
    );
    Ok(expected)
}

fn verify_boot(document: &RawValue, expected: &str) -> Result<()> {
    let evidence: BootVerification = serde_json::from_str(document.get())?;
    let host = evidence.status_json.host_generation;
    ensure!(
        evidence.schema == "airlock.config-boot-verify.v1"
            && evidence.status == BaselineStatus::Passed
            && evidence.expected_host_system_source == expected
            && evidence.host_system_profile_resolved_target == expected
            && evidence.run_current_system_resolved_target == expected
            && !evidence.pending_reboot.required
            && host.active
            && host.current_source.as_deref() == Some(expected)
            && !host.pending_reboot.required,
        "verify did not boot the staged generation"
    );
    Ok(())
}

/// Stage and boot the exact same overlay; a rebuilt base cannot erase the staged profile.
pub(super) fn execute(context: &Context) -> Result<()> {
    let attribute = setting("AIRLOCK_VM_IMAGE_ATTR", "airlock-vm-gui-config-dev-image");
    let directory = path("AIRLOCK_VM_DIR", airlock_dev_paths::root()?.join("vm"));
    fs::create_dir_all(&directory)?;
    let mut lock = baseline_lock(&directory)?;
    lock.try_lock().context("VM directory is already in use")?;
    ensure!(
        !directory.join("baseline.json").try_exists()?,
        "cannot boot a published baseline in place"
    );
    for part in ["flow", "stage", "verify"] {
        invalidate(
            &context
                .logs
                .join(format!("vm-config-boot-activate-{part}.json")),
        )?;
    }
    let mut stage: Option<Box<RawValue>> = None;
    let mut verify: Option<Box<RawValue>> = None;
    let mut expected = String::new();
    let result: Result<()> = (|| {
        let source = image::resolve(
            context,
            Some(&attribute),
            Some(&directory.join(format!("{attribute}-result"))),
        )?;
        support::atomic(
            &context.logs.join("vm-config-boot-activate-image-path.txt"),
            format!("{source}\n", source = source.display()).as_bytes(),
        )?;
        let mut common = quiet();
        common.extend([
            ("AIRLOCK_VM_IMAGE_ATTR", attribute.clone()),
            ("AIRLOCK_VM_DIR", directory.to_string_lossy().into()),
            ("AIRLOCK_REQUIRE_CLEAN_SHUTDOWN", "1".into()),
        ]);
        let mut first = common.clone();
        first.extend([
            ("AIRLOCK_AUTO_GC_AFTER_RUN", "0".into()),
            ("AIRLOCK_VM_FRESH", "1".into()),
            ("AIRLOCK_RUN_SETUP_CONFIG", "1".into()),
            ("AIRLOCK_RUN_CONFIG_VMS_SMOKE", "1".into()),
            ("AIRLOCK_CONFIG_DOM0_SYSTEM_SWITCH_ACTION", "boot".into()),
        ]);
        invalidate(&context.logs.join("vm-gui-config-vms-smoke.json"))?;
        launch(context, &mut lock, first)?;
        let document = stage.insert(support::json(
            &context.logs.join("vm-gui-config-vms-smoke.json"),
        )?);
        context.save("vm-config-boot-activate-stage.json", &*document)?;
        expected = staged_source(document)?;

        let files = [
            directory.join(format!("{attribute}.qcow2")),
            directory.join(format!("{attribute}-OVMF_VARS.fd")),
        ];
        let original = [support::regular(&files[0])?, support::regular(&files[1])?];
        let mut second = common;
        second.extend([
            ("AIRLOCK_AUTO_GC_AFTER_RUN", "1".into()),
            ("AIRLOCK_VM_FRESH", "0".into()),
            ("AIRLOCK_RUN_SETUP_CONFIG", "0".into()),
            ("AIRLOCK_RUN_CONFIG_BOOT_VERIFY", "1".into()),
            ("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", expected.clone()),
        ]);
        invalidate(&context.logs.join("vm-gui-config-boot-verify.json"))?;
        launch(context, &mut lock, second)?;
        let document = verify.insert(support::json(
            &context.logs.join("vm-gui-config-boot-verify.json"),
        )?);
        context.save("vm-config-boot-activate-verify.json", &*document)?;
        for (path, previous) in files.iter().zip(original) {
            ensure!(
                artifacts::same_file(&previous, &support::regular(path)?)?,
                "boot verification used different VM files"
            );
        }
        verify_boot(document, &expected)
    })();
    #[derive(serde::Serialize)]
    struct ActivationReport {
        /// Two-boot activation report format.
        schema: &'static str,
        /// Overall outcome of staging and verifying the expected system.
        status: BaselineStatus,
        /// Human-readable outcome of the complete flow.
        reason: String,
        /// Staged NixOS generation expected to boot.
        expected_host_system_source: String,
        /// Full first-boot report, retained for failure diagnosis.
        stage: Option<Box<RawValue>>,
        /// Full second-boot report, retained for failure diagnosis.
        verify: Option<Box<RawValue>>,
    }

    let record = ActivationReport {
        schema: "airlock.config-boot-activate-flow.v1",
        status: if result.is_ok() {
            BaselineStatus::Passed
        } else {
            BaselineStatus::Failed
        },
        reason: result
            .as_ref()
            .map(|()| "staged dom0 generation became the running boot generation".to_owned())
            .unwrap_or_else(|error| format!("{error:#}")),
        expected_host_system_source: expected,
        stage,
        verify,
    };
    context.save("vm-config-boot-activate-flow.json", &record)?;
    println!("{record}", record = serde_json::to_string(&record)?);
    result
}
