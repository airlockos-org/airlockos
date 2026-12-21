//! Checked deployment effects. These entry points take the request itself so that
//! neither targets nor argument lists can be supplied separately at dispatch.
use super::*;

/// A host selection whose durable binding write this runner has observed.
pub(crate) struct SavedHostBoot<'a>(
    // The checked binding returned by the durable storage acknowledgement.
    airlock_deployment_core::host::BoundBoot<'a>,
);

impl SavedHostBoot<'_> {
    /// Journal the same binding that the verified storage command will require on disk.
    pub(crate) fn digest_for(
        &self,
        intent: &crate::model::DeploymentIntent,
    ) -> Result<airlock_nix_core::identity::LockHash> {
        let target = crate::state::deployment_target(&intent.release, &intent.release_fingerprint)?;
        let digest = self
            .0
            .digest_for(intent.id.as_str(), &target)
            .context("saved boot binding belongs to a different deployment")?;
        Ok(digest.parse()?)
    }
}

impl Runner {
    /// Keep a checked retirement baseline reachable under its transaction/VM identity.
    pub(crate) fn retirement_pin(
        &self,
        request: airlock_deployment_core::retirement::RetirementPin<'_>,
        root: &str,
    ) -> Result<()> {
        self.attempt()?;
        let args = request
            .arguments(root)
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        self.checked_output("nix-store", &args, Duration::from_secs(60), &[])?;
        Ok(())
    }

    /// Apply only fixed reversible VM/tag/retention mutations from a verified request.
    pub(crate) fn retirement_deployment(
        &self,
        request: &airlock_deployment_core::retirement::RetirementRequest<'_>,
    ) -> Result<()> {
        self.attempt()?;
        let mut commands = Vec::new();
        if let Some(args) = request.autostart_arguments() {
            commands.push(("qvm-prefs", args));
        }
        commands.push(("qvm-tags", request.tag_arguments()));
        if let Some(args) = request.retention_arguments() {
            commands.push((request.retention_program(), args));
        }
        for (program, args) in commands {
            let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
            self.checked_output(program, &args, Duration::from_secs(60), &[])?;
        }
        Ok(())
    }

    /// Dispatch only verified host/Nix arguments and the adapter captured before publication.
    pub(crate) fn host_deployment(
        &self,
        request: &airlock_deployment_core::host::HostRequest<'_>,
        root: &str,
    ) -> Result<String> {
        use airlock_deployment_core::host::Action;
        ensure!(
            !matches!(request.action(), Action::InstallController),
            "controller publication requires the filesystem adapter"
        );
        let timeout = match request.action() {
            Action::Publish => storage::HOST_PUBLICATION_TIMEOUT,
            Action::InstallBoot => Duration::from_secs(600),
            _ => Duration::from_secs(60),
        };
        self.host_command(request.program(), request.arguments(root), timeout)
    }

    /// Save the binding and require the storage helper's matching durable-write response.
    pub(crate) fn save_host_binding<'a>(
        &self,
        request: airlock_deployment_core::host::BindingRequest<'a>,
    ) -> Result<SavedHostBoot<'a>> {
        let output = self.host_command(
            request.program(),
            request.arguments(),
            Duration::from_secs(60),
        )?;
        let saved: crate::store::PublishedHostBinding =
            serde_json::from_str(&output).context("invalid host binding acknowledgement")?;
        Ok(SavedHostBoot(saved.confirm(request)?))
    }

    /// Require both storage and deployment journal acknowledgments before boot selection.
    pub(crate) fn select_host_boot(
        &self,
        journaled: crate::coordinator::JournaledBoot<'_>,
    ) -> Result<()> {
        let saved = journaled.into_saved();
        self.host_command(
            saved.0.program(),
            saved.0.arguments(),
            Duration::from_secs(60),
        )?;
        Ok(())
    }

    /// Run a typed host request through the configured deployment journal.
    fn host_command(&self, program: &str, args: Vec<String>, timeout: Duration) -> Result<String> {
        self.attempt()?;
        let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
        self.checked_output(program, &args, timeout, &[])
    }

    /// Dispatch the exact checked VM name; there is no independent target or argument input.
    /// Qubes' faithful execution and any implicit dependency starts are external assumptions.
    pub fn start_deployment(
        &self,
        request: airlock_deployment_core::effects::StartRequest<'_>,
    ) -> Result<String> {
        self.attempt()?;
        self.checked_output(
            "qvm-start",
            &[request.target().into()],
            Duration::from_secs(240),
            &[],
        )
    }

    /// Dispatch the exact checked target and GUI force mode with the existing timeout policy.
    /// Qubes may kill the same target after 120 seconds; clients are never command targets.
    pub fn shutdown_deployment(
        &self,
        request: airlock_deployment_core::effects::ShutdownRequest<'_>,
    ) -> Result<String> {
        self.attempt()?;
        let args: Vec<OsString> = request.arguments().into_iter().map(Into::into).collect();

        self.checked_output("qvm-shutdown", &args, Duration::from_secs(150), &[])
    }

    /// Transaction-local setup receipts; observation of this path grants no execution authority.
    pub(crate) fn configuration_log_directory(&self) -> Result<std::path::PathBuf> {
        Ok(self.attempt()?.setup())
    }

    /// Dispatch only the checked VM creation argv.
    pub(crate) fn create_deployment(
        &self,
        request: airlock_deployment_core::configuration::CreateRequest<'_>,
    ) -> Result<String> {
        self.configuration_call("qvm-create", request.arguments())
    }

    /// Dispatch the fixed tool, target and key/value retained by the verified setting request.
    pub(crate) fn setting_deployment(
        &self,
        request: airlock_deployment_core::configuration::SettingRequest<'_>,
    ) -> Result<String> {
        self.configuration_call(request.program(), request.arguments())
    }

    /// Invoke the approved global setup phase.
    pub(crate) fn configuration_batch(
        &self,
        request: airlock_deployment_core::configuration::BatchRequest<'_>,
    ) -> Result<String> {
        self.configuration_call(request.program(), request.arguments())
    }

    /// Require the current setup protocol before invoking a deployment phase.
    pub(crate) fn configuration_protocol(
        &self,
        request: airlock_deployment_core::configuration::BatchRequest<'_>,
    ) -> Result<()> {
        let args = request
            .arguments()
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let captured = self.capture_inner(
            OsStr::new(request.program()),
            &args,
            Duration::from_secs(30),
            &self.configuration_environment()?,
        )?;
        Self::configuration_version(&captured)
    }

    /// Fixed transaction-local receipts and staged generations, with no caller-supplied environment.
    fn configuration_environment(&self) -> Result<Vec<(OsString, OsString)>> {
        let attempt = self.attempt()?;
        Ok(vec![
            ("AIRLOCK_LOG_DIR".into(), attempt.setup().into_os_string()),
            (
                "AIRLOCK_STAGED_GENERATIONS".into(),
                attempt.staged().into_os_string(),
            ),
            (
                "AIRLOCK_SETUP_RUN_ID".into(),
                attempt
                    .transaction
                    .file_name()
                    .context("missing attempt directory")?
                    .to_owned(),
            ),
        ])
    }

    /// External execution is trusted; all command parameters have already been fixed by a request.
    fn configuration_call(&self, program: &str, args: Vec<String>) -> Result<String> {
        let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
        self.checked_output(
            program,
            &args,
            Duration::from_secs(600),
            &self.configuration_environment()?,
        )
    }
}
