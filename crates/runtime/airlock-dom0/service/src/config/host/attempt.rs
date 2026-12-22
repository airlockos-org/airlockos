//! Bind activation paths, rollback evidence and publication to one host attempt.

use super::*;

/// One interpretation of source defaults for both the attempt receipt and executable checks.
pub(super) struct Sources<'a> {
    /// Management profile declaration when supplied.
    pub(super) profile_declaration: Option<&'a airlock_nix_core::configuration::system::Profile>,
    /// Empty denotes an omitted profile in the apply receipt.
    pub(super) source: &'a str,
    /// NixOS target, independent of whether switching is enabled.
    pub(super) host_source: &'a str,
    /// Only explicit enablement permits a host switch.
    pub(super) enabled: bool,
    /// Declared action with the NixOS default applied.
    pub(super) switch_action: airlock_nix_core::configuration::system::SwitchAction,
}

impl<'a> Sources<'a> {
    pub(super) fn read(system: &'a SystemConfiguration) -> Self {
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

        Self {
            profile_declaration,
            source,
            host_source,
            switch_action,
            enabled: host.and_then(|h| h.enable) == Some(true),
        }
    }
}

/// Capture destinations once so activation and reporting refer to the same files.
pub(super) struct Paths {
    /// Durable host generation and rollback evidence.
    pub(super) state: PathBuf,
    /// Installed configuration directory.
    pub(super) etc: PathBuf,
    /// Airlock management profile.
    pub(super) profile: PathBuf,
    /// Selected NixOS system profile.
    pub(super) host: PathBuf,
    /// Link maintained by NixOS for the running generation.
    pub(super) current: PathBuf,
}

impl Paths {
    pub(super) fn load() -> Self {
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
        Self {
            state,
            etc,
            profile: profile_path,
            host: host_profile,
            current: current_link,
        }
    }

    /// Never overwrite the original rollback target on a retry of the same generation.
    pub(super) fn preserve_previous(&self, source_path: &Path) -> Result<()> {
        // Save the rollback target before switching. A retry of the same
        // generation must retain the earlier target.
        let previous = self.state.join("previous-host-system");
        let current = match fs::symlink_metadata(&self.host) {
            Ok(_) => Some(fs::canonicalize(&self.host).context("resolve previous host profile")?),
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

        Ok(())
    }

    pub(super) fn receipt(
        &self,
        operation: &Operation,
        system_path: &Path,
        system: &SystemConfiguration,
    ) -> ApplyReceipt {
        let plan = &system.plan;
        let Sources {
            source,
            host_source,
            switch_action,
            ..
        } = Sources::read(system);
        let activation_log = operation.file("config-system-profile-activation.log");
        let host_log = operation.file("config-system-host-activation.log");
        ApplyReceipt {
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
                profile: Some(Some(self.profile.clone())),
                host_system_profile: Some(Some(self.host.clone())),
                host_current_system_link: Some(Some(self.current.clone())),
                host_current_system: Some(Some(PathBuf::new())),
                state_dir: Some(Some(self.state.clone())),
                etc_dir: Some(Some(self.etc.clone())),
                system: Some(Some(system_path.to_owned())),
                plan: Some(Some(operation.file("config-apply-system-plan.json"))),
                build_log: Some(Some(operation.file("config-apply-system-builds.log"))),
                activation_log: Some(Some(activation_log.clone())),
                host_system_activation_log: Some(Some(host_log.clone())),
                systemd_actions: Some(Some(operation.file("config-system-systemd-actions.json"))),
                systemd_actions_log: Some(Some(
                    operation.file("config-system-systemd-actions.log"),
                )),
            },
            systemd_actions_result: None,
            details: BTreeMap::new(),
        }
    }
}

impl Paths {
    pub(super) fn publish(
        &self,
        operation: &Operation,
        mut receipt: ApplyReceipt,
        document: &Value,
        plan: &SystemPlan,
        result: &Result<()>,
    ) -> Result<()> {
        if let Err(error) = result {
            receipt.status = ApplyStatus::Failed;
            receipt.reason = Some(error.to_string());
        }
        receipt.systemd_actions_result = Some(Some(crate::state::read(
            &operation.file("config-system-systemd-actions.json"),
        )?));
        io::save(
            &operation.file(crate::config::Generation::System.receipt()),
            &receipt,
        )?;
        let mut saved_receipt = serde_json::to_vec_pretty(&receipt)?;
        saved_receipt.push(b'\n');
        crate::store::replace_record(&self.state.join("last-apply.json"), &saved_receipt, 0o600)?;
        io::save(&self.etc.join("system.json"), document)?;
        io::save(&self.etc.join("system-plan.json"), plan)?;
        for (source, destination) in [
            ("config-apply-system-builds.json", "last-system-builds.json"),
            (
                "config-system-systemd-actions.json",
                "last-systemd-actions.json",
            ),
        ] {
            if operation.file(source).is_file() {
                crate::store::copy_record(&operation.file(source), &self.state.join(destination))?;
            }
        }
        fs::write(
            operation.file("config-system-apply.log"),
            format!("{receipt}\n", receipt = serde_json::to_string(&receipt)?),
        )?;
        Ok(())
    }
}
