//! Verify the selected and running host independently of informational status labels.

use super::*;

#[derive(Serialize)]
struct BootVerification<'a> {
    /// Version of the boot verification receipt.
    schema: &'static str,
    /// Whether the running system passed all checks.
    status: CheckStatus,
    /// Human-readable check outcome.
    reason: String,
    /// System path expected by the boot verification.
    expected_host_system_source: &'a Path,
    /// Source named in the last apply receipt.
    last_apply_host_system_source: &'a Path,
    /// Canonical target of the selected host profile.
    host_system_profile_resolved_target: &'a Path,
    /// Canonical target of the running system link.
    run_current_system_resolved_target: &'a Path,
    /// Outstanding reboot work when status was available.
    pending_reboot: Option<&'a PendingReboot>,
    /// Complete configuration status if observation succeeded.
    status_json: Option<&'a StatusDocument>,
    /// Boot marker contents, when readable.
    marker: Option<&'a str>,
}

/// An explicit operator expectation is independent of prior activation. In its
/// absence only a successful host activation can supply the expected source.
fn expected_source(generation: &HostGeneration) -> Result<&Path> {
    let last = &generation.last_apply;
    ensure!(
        last.status == Some(ApplyStatus::Passed)
            && matches!(last.host_system_status, None | Some(ApplyStatus::Passed)),
        "expected host requires a successful activation receipt"
    );
    Ok(&last.source)
}

fn check(
    generation: &HostGeneration,
    expected: &Path,
    message: &str,
    marker: Option<&str>,
) -> Result<()> {
    ensure!(
        !expected.as_os_str().is_empty(),
        "expected host system source is empty"
    );
    ensure!(
        generation.profile.resolved_target.as_os_str() == expected.as_os_str(),
        "host system profile does not point at expected generation"
    );
    ensure!(
        generation.running.resolved_target.as_os_str() == expected.as_os_str(),
        "running system does not point at expected generation"
    );
    ensure!(
        !generation.pending_reboot.required,
        "config status still reports a pending reboot"
    );
    ensure!(
        message.is_empty()
            || marker.is_some_and(|marker| marker.lines().any(|line| line == message)),
        "inside-config marker did not match expected message"
    );
    Ok(())
}

/// Check selected, running and pending-reboot state without mutating the machine.
pub(in crate::config) fn boot_verify() -> Result<()> {
    let logs = path("AIRLOCK_LOG_DIR", "/var/log/airlock");
    fs::create_dir_all(&logs)?;
    let mut observation = None;
    let mut expected = path("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", "");
    let marker = fs::read_to_string("/etc/airlock/inside-config-applied-message").ok();
    if let Some(marker) = &marker {
        fs::write(logs.join("config-boot-verify-marker.log"), marker)?;
    }
    let result: Result<()> = (|| {
        let status = observation.insert(observe()?);
        report::save(
            &logs.join("config-boot-verify-status.json"),
            &serde_json::to_value(&*status)?,
        )?;

        if expected.as_os_str().is_empty() {
            expected = expected_source(&status.host_generation)?.to_owned();
        }
        let message = match std::env::var("AIRLOCK_EXPECTED_APPLIED_MESSAGE") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => String::new(),
            Err(error) => return Err(error.into()),
        };
        check(
            &status.host_generation,
            &expected,
            &message,
            marker.as_deref(),
        )
    })();
    let status = observation.as_ref();
    let generation = status.map(|status| &status.host_generation);
    let empty = Path::new("");
    let record = serde_json::to_value(BootVerification {
        schema: "airlock.config-boot-verify.v1",
        status: if result.is_ok() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        reason: result
            .as_ref()
            .map(|()| "running dom0 booted into the staged NixOS generation".to_owned())
            .unwrap_or_else(|error| format!("{error:#}")),
        expected_host_system_source: &expected,
        last_apply_host_system_source: generation
            .map_or(empty, |generation| &generation.last_apply.source),
        host_system_profile_resolved_target: generation
            .map_or(empty, |generation| &generation.profile.resolved_target),
        run_current_system_resolved_target: generation
            .map_or(empty, |generation| &generation.running.resolved_target),
        pending_reboot: status.map(|status| &status.pending_reboot),
        status_json: status,
        marker: marker.as_deref(),
    })?;
    report::save(&logs.join("config-boot-verify.json"), &record)?;
    println!("{record}");
    result
}
