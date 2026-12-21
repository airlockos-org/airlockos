//! Capture admitted host resources before publication and execute only typed host requests.
//! Store/Nix/Qubes boot adapters remain responsible for faithful execution and persistence.

use crate::store::HostReceiptExt;

use super::*;
use airlock_deployment_core::host::{Action, CheckedGeneration, Definition, HostRequest};

/// Retain the existing recovery/controller policy without consulting environment at effect dispatch.
pub(super) fn definition(release: &Release, recovery: bool) -> Result<Definition> {
    let service = std::env::var("AIRLOCK_DOM0_SERVICE")
        .map(PathBuf::from)
        .unwrap_or(std::env::current_exe()?);
    let controller = if !recovery && let Some(program) = &release.manifest.coordinator {
        let path = PathBuf::from(program.as_str());
        ensure!(
            path.file_name()
                .is_some_and(|n| n == "airlock-dom0-service"),
            "release does not select the native dom0 service"
        );
        path
    } else {
        service.clone()
    };
    let controller_root = if controller.starts_with("/nix/store") {
        controller
            .components()
            .take(4)
            .collect::<PathBuf>()
            .to_str()
            .context("invalid controller store root")?
            .to_owned()
    } else {
        String::new()
    };
    let expected = release
        .manifest
        .host_pool
        .as_ref()
        .map(HostReceiptExt::observation)
        .transpose()?;
    Ok(Definition {
        expected,
        host: release.manifest.host.as_str().into(),
        transport: release
            .manifest
            .source_release
            .as_ref()
            .unwrap_or(&release.manifest.host)
            .as_str()
            .into(),
        controller: controller
            .to_str()
            .context("invalid native controller path")?
            .into(),
        controller_root,
        service: service
            .to_str()
            .context("invalid native storage adapter path")?
            .into(),
    })
}

impl Coordinator {
    pub(super) fn stage_host(
        &self,
        durable: &approval::DurableAuthorization,
        deployment: &Deployment,
        release: &Release,
    ) -> Result<CheckedGeneration> {
        self.host_effect(durable.host(deployment, Action::PinHost)?)?;
        self.host_effect(durable.host(deployment, Action::PinTransport)?)?;
        let host_generation = self.host_generation(durable.host(
            deployment,
            if release.manifest.host_pool.is_some() {
                Action::Validate
            } else {
                Action::Publish
            },
        )?)?;
        self.host_effect(durable.host(deployment, Action::PinController)?)?;
        self.host_effect(durable.host(deployment, Action::InstallController)?)?;
        Ok(host_generation)
    }

    pub(super) fn prepare_boot(
        &self,
        durable: &approval::DurableAuthorization,
        deployment: &Deployment,
        host_generation: &CheckedGeneration,
    ) -> Result<()> {
        for action in [
            Action::ProtectBoot,
            Action::Profile,
            Action::InstallBoot,
            Action::SealBoot,
            Action::Checkpoint,
        ] {
            let request = if matches!(
                action,
                Action::Profile | Action::InstallBoot | Action::SealBoot
            ) {
                durable.host_checked(deployment, action, host_generation)?
            } else {
                durable.host(deployment, action)?
            };
            airlock_nix_core::runtime::progress::phase("activating_host", || {
                self.host_effect(request)
            })?;
        }

        Ok(())
    }

    /// Retain the typed publication/validation result under its exact authorised request.
    fn host_generation(&self, request: HostRequest<'_>) -> Result<CheckedGeneration> {
        ensure!(
            matches!(request.action(), Action::Publish | Action::Validate),
            "host observation requires publication or validation"
        );

        let output = self.runner.host_deployment(&request, "")?;
        let receipt: crate::store::HostReceipt =
            airlock_nix_core::state::parse_json(output.as_bytes(), Path::new("<host-response>"))?;

        request
            .checked(receipt.observation()?)
            .context("host generation differs from the authorised candidate or prepared record")
    }

    /// The privileged boundary has no independently supplied host, operation or program argument.
    fn host_effect(&self, request: HostRequest<'_>) -> Result<()> {
        let action = request.action();
        ensure!(
            !matches!(action, Action::Publish | Action::Validate),
            "host publication must retain its checked result"
        );

        if matches!(action, Action::InstallController) {
            let executable = Path::new(request.target());
            if executable.starts_with("/nix/store") {
                airlock_fs::replace_symlink(
                    &self.state.join("controller"),
                    executable,
                    airlock_fs::ParentSymlinks::Reject,
                )?;
            }
            return Ok(());
        }
        if matches!(action, Action::PinController) && request.target().is_empty() {
            return Ok(());
        }

        let roots = self.state.join("roots");
        let root = match action {
            Action::PinHost => roots.join(crate::retention::Pin::Host.name(request.attempt())),
            Action::PinTransport => {
                roots.join(crate::retention::Pin::Transport.name(request.attempt()))
            }
            Action::PinController => roots.join("dom0-service"),
            _ => PathBuf::new(),
        };
        if !root.as_os_str().is_empty() {
            state::directory(&roots)?;
        }
        self.runner.host_deployment(
            &request,
            root.to_str().context("invalid retention root path")?,
        )?;
        if !root.as_os_str().is_empty() {
            airlock_fs::sync_published_parent(&root)?;
        }
        Ok(())
    }
}
