//! Apply declared host profiles and service actions through existing NixOS and systemd interfaces.

use super::{
    build::{physical, safe},
    control,
    io::{self, Operation},
};
use airlock_nix_core::{
    admission::CheckStatus,
    configuration::system::{
        ActivationAction, ActivationEvidence, ApplyPaths, ApplyReceipt, ApplySchema, ApplyStatus,
        AttemptedService, Dom0, ServiceAction, ServiceActions, SystemConfiguration, SystemPlan,
        activation_path,
    },
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Initialize a report before attempting any service operations.
fn skipped_service_actions(reason: &str) -> ServiceActions {
    ServiceActions {
        schema: "airlock.systemd-actions.v1".into(),
        status: ApplyStatus::Skipped,
        reason: reason.into(),
        actions: Vec::new(),
    }
}

/// Require an existing executable activation entry point before changing its profile selection.
fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Install through Nix's profile manager for the host store, or an exact link for other sources.
fn profile(operation: &mut Operation, source: &str, target: &Path) -> Result<()> {
    let physical = physical(Path::new(source));
    fs::create_dir_all(target.parent().context("profile directory")?)?;

    if source.starts_with("/nix/store/") && physical == Path::new(source) {
        operation.text(
            "nix-env",
            &[
                "-p",
                target.to_str().context("profile path")?,
                "--set",
                source,
            ],
        )?;
    } else {
        control::link(&physical, target)?;
    }
    Ok(())
}

/// Apply each explicitly declared service action and preserve a failed action before stopping.
fn services(operation: &mut Operation, dom0: &Dom0) -> Result<ServiceActions> {
    let mut receipt = skipped_service_actions("no systemd live actions declared");
    let summary = operation.file("config-system-systemd-actions.log");
    fs::write(&summary, [])?;
    let result: Result<()> = (|| {
        if let Some(services) = dom0
            .systemd
            .as_ref()
            .and_then(|systemd| systemd.services.as_ref())
        {
            for (name, service) in services {
                if service.action == ServiceAction::None {
                    continue;
                }
                let action = service.action.as_str();
                let log = operation.file(&format!(
                    "config-system-systemd-{name}-{action}.log",
                    name = safe(name),
                    action = safe(action)
                ));
                let result = operation.logged(
                    "systemctl",
                    &[action.into(), "--".into(), name.into()],
                    &log,
                    &[],
                );
                receipt.actions.push(AttemptedService {
                    name: name.clone(),
                    action: service.action,
                    reason: service.reason.as_deref().unwrap_or("null").into(),
                    status: if result.is_ok() {
                        CheckStatus::Passed
                    } else {
                        CheckStatus::Failed
                    },
                    log: log.clone(),
                });
                if log.is_file() {
                    use std::io::Write;
                    fs::OpenOptions::new()
                        .append(true)
                        .open(&summary)?
                        .write_all(&fs::read(&log)?)?;
                }
                result?;
                receipt.status = ApplyStatus::Passed;
                receipt.reason = "systemd live actions applied".into();
            }
        }
        Ok(())
    })();
    if let Err(error) = &result {
        receipt.status = ApplyStatus::Failed;
        receipt.reason = format!("{error:#}");
    }
    io::save(
        &operation.file("config-system-systemd-actions.json"),
        &receipt,
    )?;
    result?;
    Ok(receipt)
}

/// Replace prior host evidence before setup or activation so an interrupted attempt cannot inherit success.
pub(super) fn pending(system_path: &Path, started: bool) -> Result<()> {
    let operation = Operation::new("config-system")?;
    let system: SystemConfiguration = crate::state::configuration(system_path)?;
    publish_pending(&operation, &system.plan, started)
}

/// Clear previous evidence using the same decoded plan that the activation will consume.
fn publish_pending(operation: &Operation, plan: &SystemPlan, started: bool) -> Result<()> {
    io::save(&operation.file("config-apply-system-plan.json"), plan)?;
    let status = if started {
        ApplyStatus::Unknown
    } else {
        ApplyStatus::Skipped
    };
    let reason = if started {
        "host activation has not reported an outcome"
    } else {
        "host activation has not been attempted"
    };
    io::save(
        &operation.file(super::Generation::System.receipt()),
        &ApplyReceipt {
            schema: ApplySchema::V1,
            status,
            reason: Some(reason.into()),
            activation: Default::default(),
            reboot: Default::default(),
            paths: ApplyPaths::default(),
            systemd_actions_result: None,
            details: BTreeMap::new(),
        },
    )?;
    io::save(
        &operation.file("config-system-systemd-actions.json"),
        &skipped_service_actions("service actions have not been attempted"),
    )?;
    for name in [
        "config-system-apply.log",
        "config-system-profile-activation.log",
        "config-system-host-activation.log",
        "config-system-systemd-actions.log",
    ] {
        fs::write(operation.file(name), [])?;
    }
    Ok(())
}

/// Apply a host contract and persist a compatible result on both activation success and failure.
pub(super) fn execute(system_path: &Path) -> Result<()> {
    let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    execute_locked(system_path, &super::writer(&state)?)
}

/// A full apply keeps the shared writer through archival.
pub(super) fn execute_locked(system_path: &Path, _guard: &fs::File) -> Result<()> {
    let mut operation = Operation::new("config-system")?;
    let document: Value = crate::state::configuration(system_path)?;
    let system = SystemConfiguration::deserialize(&document)?;
    let plan = &system.plan;
    publish_pending(&operation, plan, true)?;
    let state = io::path("AIRLOCK_SYSTEM_STATE_DIR", "/var/lib/airlock/system");
    let etc = io::path("AIRLOCK_SYSTEM_ETC_DIR", "/etc/airlock");
    let profile_path = io::path(
        "AIRLOCK_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/airlock-system",
    );
    let host_profile = io::path(
        "AIRLOCK_HOST_SYSTEM_PROFILE",
        "/nix/var/nix/profiles/system",
    );
    let current_link = io::path("AIRLOCK_HOST_CURRENT_SYSTEM_LINK", "/run/current-system");
    fs::create_dir_all(&state)?;
    super::Generation::System.advance(&state)?;
    fs::create_dir_all(&etc)?;
    io::save(&operation.file("config-apply-system-plan.json"), plan)?;
    io::save(&state.join("last-system.json"), &document)?;
    io::save(&state.join("last-plan.json"), plan)?;
    let profile_declaration = system.dom0.profile.as_ref();
    let host = system
        .dom0
        .nixos
        .as_ref()
        .and_then(|nixos| nixos.system.as_ref());
    let source = profile_declaration
        .and_then(|profile| profile.artifact.source.as_deref())
        .unwrap_or("");
    let host_source = host
        .and_then(|host| host.artifact.source.as_deref())
        .unwrap_or("");
    let switch_action = host.and_then(|host| host.switch_action).unwrap_or_default();
    let action = switch_action.as_str();
    let activation_log = operation.file("config-system-profile-activation.log");
    let host_log = operation.file("config-system-host-activation.log");
    let mut receipt = ApplyReceipt {
        schema: ApplySchema::V1,
        status: ApplyStatus::Passed,
        reason: Some("system plan applied".into()),
        activation: ActivationEvidence {
            profile_status: Some(ApplyStatus::Skipped),
            host_system_status: Some(ApplyStatus::Skipped),
            systemd_status: Some(ApplyStatus::Skipped),
            host_system_source: Some(host_source.into()),
            host_system_source_physical: Some(PathBuf::new()),
            host_system_switch_action: Some(switch_action),
        },
        reboot: plan.into(),
        paths: ApplyPaths {
            profile_source: Some(Some(source.to_owned())),
            profile_source_physical: Some(Some(if source.is_empty() {
                PathBuf::new()
            } else {
                physical(Path::new(source))
            })),
            profile: Some(Some(profile_path.clone())),
            host_system_profile: Some(Some(host_profile.clone())),
            host_current_system_link: Some(Some(current_link.clone())),
            host_current_system: Some(Some(PathBuf::new())),
            state_dir: Some(Some(state.clone())),
            etc_dir: Some(Some(etc.clone())),
            system: Some(Some(system_path.to_owned())),
            plan: Some(Some(operation.file("config-apply-system-plan.json"))),
            build_log: Some(Some(operation.file("config-apply-system-builds.log"))),
            activation_log: Some(Some(activation_log.clone())),
            host_system_activation_log: Some(Some(host_log.clone())),
            systemd_actions: Some(Some(operation.file("config-system-systemd-actions.json"))),
            systemd_actions_log: Some(Some(operation.file("config-system-systemd-actions.log"))),
        },
        systemd_actions_result: None,
        details: BTreeMap::new(),
    };
    // Both skipped and failed activations retain an initialized service-action receipt.
    io::save(
        &operation.file("config-system-systemd-actions.json"),
        &skipped_service_actions("no systemd live actions declared"),
    )?;
    let result: Result<()> = (|| {
        for (component, artifact) in system.dom0.sources() {
            ensure!(
                artifact.source_ref.is_none(),
                "unresolved host source for {component}"
            );
        }
        if !source.is_empty() {
            let source_path = physical(Path::new(source));
            let declaration = profile_declaration.context("missing profile declaration")?;
            let activation =
                activation_path(&source_path, declaration.activation_command.as_deref())?;
            ensure!(
                source_path.is_dir() && executable(&activation),
                "dom0 profile activation command is missing or not executable: {activation}",
                activation = activation.display()
            );
            profile(&mut operation, source, &profile_path)
                .context("installing dom0 profile failed")?;
            if declaration.activation_action.unwrap_or_default() == ActivationAction::Run {
                operation
                    .logged(
                        activation.to_str().context("profile activation path")?,
                        &[],
                        &activation_log,
                        &[
                            (
                                "AIRLOCK_SYSTEM_JSON".into(),
                                system_path.as_os_str().to_owned(),
                            ),
                            (
                                "AIRLOCK_SYSTEM_PLAN_JSON".into(),
                                operation
                                    .file("config-apply-system-plan.json")
                                    .into_os_string(),
                            ),
                            (
                                "AIRLOCK_SYSTEM_STATE_DIR".into(),
                                state.as_os_str().to_owned(),
                            ),
                            ("AIRLOCK_SYSTEM_ETC_DIR".into(), etc.as_os_str().to_owned()),
                            (
                                "AIRLOCK_SYSTEM_PROFILE".into(),
                                profile_path.as_os_str().to_owned(),
                            ),
                        ],
                    )
                    .context("dom0 profile activation failed")?;
            } else {
                fs::write(&activation_log, "profile activation not requested\n")?;
            }
            receipt.activation.profile_status = Some(ApplyStatus::Passed);
        } else {
            fs::write(&activation_log, "no dom0 profile source declared\n")?;
        }
        if host.and_then(|host| host.enable) == Some(true) {
            ensure!(
                !host_source.is_empty(),
                "dom0 NixOS system is enabled but source is empty"
            );
            let source_path = physical(Path::new(host_source));
            let switch = source_path.join("bin/switch-to-configuration");
            ensure!(
                source_path.is_dir() && executable(&switch),
                "dom0 NixOS switch-to-configuration is missing or not executable"
            );
            receipt.activation.host_system_source_physical = Some(source_path.clone());

            // Save the rollback target before switching. A retry of the same
            // generation must retain the earlier target.
            let previous = state.join("previous-host-system");
            let current = match fs::symlink_metadata(&host_profile) {
                Ok(_) => {
                    Some(fs::canonicalize(&host_profile).context("resolve previous host profile")?)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ensure!(
                        !previous.try_exists()?,
                        "missing host profile with existing rollback evidence"
                    );
                    None
                }
                Err(error) => return Err(error.into()),
            };
            if let Some(current) = current
                && current != source_path
            {
                crate::store::replace_record(
                    &previous,
                    format!("{current}\n", current = current.display()).as_bytes(),
                    0o600,
                )?;
            }

            profile(&mut operation, host_source, &host_profile)
                .context("installing dom0 NixOS system profile failed")?;
            operation
                .logged(
                    switch.to_str().context("host switch path")?,
                    &[action.into()],
                    &host_log,
                    &[],
                )
                .with_context(|| format!("dom0 NixOS switch-to-configuration {action} failed"))?;
            receipt.paths.host_current_system =
                Some(Some(fs::read_link(&current_link).unwrap_or_default()));
            for (name, value) in [
                ("current-host-system", host_source.to_owned()),
                (
                    "current-host-system-profile",
                    host_profile.to_string_lossy().into_owned(),
                ),
                ("current-host-system-switch-action", action.to_owned()),
            ] {
                fs::write(state.join(name), format!("{value}\n"))?;
            }
            receipt.activation.host_system_status = Some(ApplyStatus::Passed);
        } else {
            fs::write(&host_log, "dom0 NixOS system generation is not enabled\n")?;
        }
        match services(&mut operation, &system.dom0) {
            Ok(actions) => {
                receipt.activation.systemd_status = Some(actions.status);
            }
            Err(error) => {
                receipt.activation.systemd_status = Some(ApplyStatus::Failed);
                return Err(error.context("systemd live actions failed"));
            }
        }
        Ok(())
    })();
    if let Err(error) = &result {
        receipt.status = ApplyStatus::Failed;
        receipt.reason = Some(error.to_string());
    }
    receipt.systemd_actions_result =
        Some(crate::state::read(&operation.file("config-system-systemd-actions.json")).ok());
    io::save(
        &operation.file(super::Generation::System.receipt()),
        &receipt,
    )?;
    let mut saved_receipt = serde_json::to_vec_pretty(&receipt)?;
    saved_receipt.push(b'\n');
    crate::store::replace_record(&state.join("last-apply.json"), &saved_receipt, 0o600)?;
    io::save(&etc.join("system.json"), &document)?;
    io::save(&etc.join("system-plan.json"), plan)?;
    for (source, destination) in [
        ("config-apply-system-builds.json", "last-system-builds.json"),
        (
            "config-system-systemd-actions.json",
            "last-systemd-actions.json",
        ),
    ] {
        if operation.file(source).is_file() {
            fs::copy(operation.file(source), state.join(destination))?;
        }
    }
    fs::write(
        operation.file("config-system-apply.log"),
        format!("{receipt}\n", receipt = serde_json::to_string(&receipt)?),
    )?;
    result
}
