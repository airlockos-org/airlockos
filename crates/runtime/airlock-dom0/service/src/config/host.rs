//! Apply declared host profiles and service actions through existing NixOS and systemd interfaces.

use super::io::Tool;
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
            Tool::Profile,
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
                    Tool::Systemd,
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

mod attempt;
use attempt::{Paths, Sources};

/// Both executable paths are checked before either profile is changed.
struct Activation<'a> {
    // Management profile and optional activation action.
    profile: Option<Management<'a>>,
    // NixOS switch explicitly enabled by the declaration.
    host: Option<Switch<'a>>,
}

struct Management<'a> {
    // Declared profile source.
    source: &'a str,
    // Checked executable beneath the selected source.
    executable: PathBuf,
    // Whether to run the executable after selecting the profile.
    action: ActivationAction,
}

struct Switch<'a> {
    // Source selected through the Nix profile manager.
    source: &'a str,
    // Physical path used for rollback comparison.
    path: PathBuf,
    // Checked NixOS switch program.
    executable: PathBuf,
    // Mode requested by the host declaration.
    action: airlock_nix_core::configuration::system::SwitchAction,
}

impl<'a> Activation<'a> {
    fn check(system: &'a SystemConfiguration) -> Result<Self> {
        for (component, artifact) in system.dom0.sources() {
            ensure!(
                artifact.source_ref.is_none(),
                "unresolved host source for {component}"
            );
        }
        let Sources {
            source,
            host_source,
            switch_action,
            profile_declaration,
            enabled,
        } = Sources::read(system);
        let profile = if !source.is_empty() {
            let source_path = physical(Path::new(source));
            let declaration = profile_declaration.context("missing profile declaration")?;
            let activation =
                activation_path(&source_path, declaration.activation_command.as_deref())?;
            ensure!(
                source_path.is_dir() && executable(&activation),
                "dom0 profile activation command is missing or not executable: {activation}",
                activation = activation.display()
            );
            Some(Management {
                source,
                executable: activation,
                action: declaration.activation_action.unwrap_or_default(),
            })
        } else {
            None
        };
        let host = if enabled {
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
            Some(Switch {
                source: host_source,
                path: source_path,
                executable: switch,
                action: switch_action,
            })
        } else {
            None
        };
        Ok(Self { profile, host })
    }

    fn apply(
        self,
        operation: &mut Operation,
        paths: &Paths,
        system_path: &Path,
        dom0: &Dom0,
        receipt: &mut ApplyReceipt,
    ) -> Result<()> {
        if let Some(management) = self.profile {
            receipt.activation.profile_status = Some(ApplyStatus::Failed);
            management.install(operation, paths, system_path)?;
            receipt.activation.profile_status = Some(ApplyStatus::Passed);
        } else {
            fs::write(
                operation.file("config-system-profile-activation.log"),
                "no dom0 profile source declared\n",
            )?;
        }
        if let Some(host) = self.host {
            receipt.activation.host_system_source_physical = Some(host.path.clone());
            receipt.activation.host_system_status = Some(ApplyStatus::Failed);
            host.install(operation, paths)?;
            receipt.paths.host_current_system =
                Some(Some(fs::read_link(&paths.current).unwrap_or_default()));
            receipt.activation.host_system_status = Some(ApplyStatus::Passed);
        } else {
            fs::write(
                operation.file("config-system-host-activation.log"),
                "dom0 NixOS system generation is not enabled\n",
            )?;
        }
        match services(operation, dom0) {
            Ok(actions) => {
                receipt.activation.systemd_status = Some(actions.status);
            }
            Err(error) => {
                receipt.activation.systemd_status = Some(ApplyStatus::Failed);
                return Err(error.context("systemd live actions failed"));
            }
        }
        Ok(())
    }
}

impl Management<'_> {
    fn install(self, operation: &mut Operation, paths: &Paths, system_path: &Path) -> Result<()> {
        let activation_log = operation.file("config-system-profile-activation.log");
        let activation = self.executable;
        profile(operation, self.source, &paths.profile)
            .context("installing dom0 profile failed")?;
        if self.action == ActivationAction::Run {
            operation
                .logged(
                    Tool::Activate(&activation),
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
                            paths.state.as_os_str().to_owned(),
                        ),
                        (
                            "AIRLOCK_SYSTEM_ETC_DIR".into(),
                            paths.etc.as_os_str().to_owned(),
                        ),
                        (
                            "AIRLOCK_SYSTEM_PROFILE".into(),
                            paths.profile.as_os_str().to_owned(),
                        ),
                    ],
                )
                .context("dom0 profile activation failed")?;
        } else {
            fs::write(&activation_log, "profile activation not requested\n")?;
        }
        Ok(())
    }
}

impl Switch<'_> {
    fn install(self, operation: &mut Operation, paths: &Paths) -> Result<()> {
        paths.preserve_previous(&self.path)?;
        let host_profile = &paths.host;
        let host_source = self.source;
        let action = self.action.as_str();
        let host_log = operation.file("config-system-host-activation.log");
        profile(operation, host_source, host_profile)
            .context("installing dom0 NixOS system profile failed")?;
        operation
            .logged(
                Tool::Switch(&self.executable),
                &[action.into()],
                &host_log,
                &[],
            )
            .with_context(|| format!("dom0 NixOS switch-to-configuration {action} failed"))?;
        for (name, value) in [
            ("current-host-system", host_source.to_owned()),
            (
                "current-host-system-profile",
                host_profile.to_string_lossy().into_owned(),
            ),
            ("current-host-system-switch-action", action.to_owned()),
        ] {
            crate::store::replace_record(
                &paths.state.join(name),
                format!("{value}\n").as_bytes(),
                0o600,
            )?;
        }
        Ok(())
    }
}

/// A full apply keeps the shared writer through archival.
pub(super) fn execute_locked(system_path: &Path, _guard: &fs::File) -> Result<()> {
    let mut operation = Operation::new("config-system")?;
    let document: Value = crate::state::configuration(system_path)?;
    let system = SystemConfiguration::deserialize(&document)?;
    publish_pending(&operation, &system.plan, true)?;
    let paths = Paths::load();
    fs::create_dir_all(&paths.state)?;
    super::Generation::System.advance(&paths.state)?;
    fs::create_dir_all(&paths.etc)?;
    io::save(&paths.state.join("last-system.json"), &document)?;
    io::save(&paths.state.join("last-plan.json"), &system.plan)?;
    let mut receipt = paths.receipt(&operation, system_path, &system);
    let result = Activation::check(&system).and_then(|activation| {
        activation.apply(
            &mut operation,
            &paths,
            system_path,
            &system.dom0,
            &mut receipt,
        )
    });
    paths.publish(&operation, receipt, &document, &system.plan, &result)?;
    result
}
