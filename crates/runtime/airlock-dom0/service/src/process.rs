//! Authorize helper requests, bind deployment inputs and persist command evidence.
//! The dedicated process supervisor owns helper lifetimes and output budgets.

use airlock_dom0_process::{self as supervisor, OUTPUT_LIMIT};
pub(crate) use airlock_dom0_process::{Captured, Files};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fs::File,
    path::PathBuf,
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

pub use crate::store::ProtocolFailed;

/// Remove ambient staging state before installing the operation's checked environment.
fn helper(program: &OsStr, args: &[OsString], env: &[(OsString, OsString)]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_remove("AIRLOCK_STAGED_GENERATIONS")
        .envs(env.iter().cloned());
    command
}

/// The active attempt determines command policy and owns all required evidence.
struct Deployment {
    // Trusted transaction directory selected by the activation coordinator.
    transaction: PathBuf,
}

impl Deployment {
    fn commands(&self) -> PathBuf {
        self.transaction.join("commands")
    }

    fn setup(&self) -> PathBuf {
        self.transaction.join("setup")
    }

    fn staged(&self) -> PathBuf {
        self.transaction.join("staged.json")
    }
}

/// Bounded helper runner owning each process group through exit and descendant cleanup.
#[derive(Default)]
pub struct Runner {
    // Empty locked file inherited as stdin by backend helpers. If their parent dies, its
    // replacement cannot race an already launched helper still issuing a Qubes command.
    writer: Option<File>,
    // Absent during manual, maintenance and boot operations.
    deployment: std::cell::RefCell<Option<Deployment>>,
}

/// Keep restrictions and command evidence attached only for the executing attempt.
#[must_use = "the command journal is detached when this guard drops"]
pub(crate) struct DeploymentSession<'a> {
    // Only one session may own this runner's active command journal.
    runner: &'a Runner,
}

impl Drop for DeploymentSession<'_> {
    fn drop(&mut self) {
        self.runner.deployment.take();
    }
}

/// A host selection whose durable binding write this runner has observed.
pub(crate) struct SavedHostBoot<'a>(airlock_deployment_core::host::BoundBoot<'a>);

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
    /// Keep a backend writer's open-file-description lock until its last helper has exited.
    pub(crate) fn holding_writer(writer: File) -> Self {
        Self {
            writer: Some(writer),
            ..Self::default()
        }
    }

    /// Run independent boot helpers together, bounding output and cleaning every group before return.
    /// Each helper is a separate process so its own Runner can retain sequential descendant ownership.
    pub(crate) fn boot_workers(
        &self,
        program: &std::path::Path,
        arguments: &[Vec<OsString>],
        timeout: Duration,
        environment: &[(OsString, OsString)],
    ) -> Result<Vec<Captured>> {
        self.require_separate_host_policy()?;
        for args in arguments {
            self.check_raw(program.as_os_str(), args)?;
        }
        let commands = arguments.iter().map(|args| {
            let mut command = helper(program.as_os_str(), args, environment);
            command.stdin(Stdio::null());
            command
        });
        supervisor::batch(commands, timeout)
    }

    /// Require checked requests for deployment and prepare the mandatory evidence directory.
    pub(crate) fn enter_deployment(&self, transaction: PathBuf) -> Result<DeploymentSession<'_>> {
        ensure!(
            !self.deploying(),
            "deployment command journal already attached"
        );
        let attempt = Deployment { transaction };
        crate::state::directory(&attempt.commands())?;
        *self.deployment.borrow_mut() = Some(attempt);
        Ok(DeploymentSession { runner: self })
    }

    fn deploying(&self) -> bool {
        self.deployment.borrow().is_some()
    }

    fn attempt(&self) -> Result<std::cell::Ref<'_, Deployment>> {
        std::cell::Ref::filter_map(self.deployment.borrow(), Option::as_ref)
            .ok()
            .context("no active deployment")
    }

    pub(crate) fn staged_path(&self) -> Result<PathBuf> {
        Ok(self.attempt()?.staged())
    }

    /// Refuse raw deployment lifecycle commands; boot and maintenance retain separate policies.
    fn check_raw(&self, program: &OsStr, args: &[OsString]) -> Result<()> {
        ensure!(
            !self.deploying()
                || ![
                    "qvm-start",
                    "qvm-shutdown",
                    "qvm-kill",
                    "qvm-create",
                    "qvm-remove"
                ]
                .iter()
                .any(|name| std::path::Path::new(program).file_name() == Some(OsStr::new(name))),
            "deployment lifecycle command requires a verified request"
        );
        let name = std::path::Path::new(program).file_name();
        if self.deploying()
            && (name == Some(OsStr::new("qvm-device")) || name == Some(OsStr::new("qvm-pci")))
        {
            ensure!(
                name == Some(OsStr::new("qvm-device"))
                    && args.get(1).is_some_and(|action| ["list", "ls", "info"]
                        .iter()
                        .any(|read| action == OsStr::new(read))),
                "deployment device mutation requires a verified request"
            );
        }
        if self.deploying()
            && matches!(
                name.and_then(OsStr::to_str),
                Some("qvm-prefs" | "qvm-features" | "qvm-service")
            )
        {
            ensure!(
                args.len() == 2
                    && args
                        .iter()
                        .all(|word| !word.is_empty() && !word.as_encoded_bytes().starts_with(b"-")),
                "deployment setting mutation requires a verified request"
            );
        }
        if self.deploying() && name == Some(OsStr::new("qvm-volume")) {
            ensure!(
                args.first().is_some_and(|action| ["list", "ls", "info"]
                    .iter()
                    .any(|read| action == OsStr::new(read))),
                "deployment volume mutation requires a verified request"
            );
        }
        Ok(())
    }

    /// Boot/admission/maintenance host operations cannot bypass a deployment request.
    pub(crate) fn require_separate_host_policy(&self) -> Result<()> {
        ensure!(
            !self.deploying(),
            "deployment host mutation requires a verified request"
        );
        Ok(())
    }

    /// Explicit maintenance removal requires publication and cannot run through deployment policy.
    pub(crate) fn purge_remove<'a>(
        &self,
        request: airlock_deployment_core::purge::RemoveRequest<'a>,
    ) -> Result<airlock_deployment_core::purge::PurgeCleanup<'a>> {
        self.require_manual_setup()?;
        crate::qubes::purge_remove(request)
    }

    /// Keep a checked retirement baseline reachable under its transaction/VM identity.
    pub(crate) fn retirement_pin(
        &self,
        request: airlock_deployment_core::retirement::RetirementPin<'_>,
        root: &str,
    ) -> Result<()> {
        ensure!(
            self.deploying(),
            "deployment command journal is not configured"
        );
        let args = request
            .arguments(root)
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let captured =
            self.capture_inner(OsStr::new("nix-store"), &args, Duration::from_secs(60), &[])?;
        Self::successful(OsStr::new("nix-store"), captured)?;
        Ok(())
    }

    /// Apply only fixed reversible VM/tag/retention mutations from a verified request.
    pub(crate) fn retirement_deployment(
        &self,
        request: &airlock_deployment_core::retirement::RetirementRequest<'_>,
    ) -> Result<()> {
        ensure!(
            self.deploying(),
            "deployment command journal is not configured"
        );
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
            let captured =
                self.capture_inner(OsStr::new(program), &args, Duration::from_secs(60), &[])?;
            Self::successful(OsStr::new(program), captured)?;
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
            Action::Publish => crate::storage_client::HOST_PUBLICATION_TIMEOUT,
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
        ensure!(
            self.deploying(),
            "deployment command journal is not configured"
        );
        let args = args.into_iter().map(OsString::from).collect::<Vec<_>>();
        let program = OsStr::new(program);
        let captured = self.capture_inner(program, &args, timeout, &[])?;
        Self::successful(program, captured)
    }

    /// Dispatch the exact checked VM name; there is no independent target or argument input.
    /// Qubes' faithful execution and any implicit dependency starts are external assumptions.
    pub fn start_deployment(
        &self,
        request: airlock_deployment_core::effects::StartRequest<'_>,
    ) -> Result<String> {
        ensure!(
            self.deploying(),
            "deployment command journal is not configured"
        );
        let captured = self.capture_inner(
            OsStr::new("qvm-start"),
            &[request.target().into()],
            Duration::from_secs(240),
            &[],
        )?;
        Self::successful(OsStr::new("qvm-start"), captured)
    }

    /// Dispatch the exact checked target and GUI force mode with the existing timeout policy.
    /// Qubes may kill the same target after 120 seconds; clients are never command targets.
    pub fn shutdown_deployment(
        &self,
        request: airlock_deployment_core::effects::ShutdownRequest<'_>,
    ) -> Result<String> {
        ensure!(
            self.deploying(),
            "deployment command journal is not configured"
        );
        let args: Vec<OsString> = request.arguments().into_iter().map(Into::into).collect();

        let captured = self.capture_inner(
            OsStr::new("qvm-shutdown"),
            &args,
            Duration::from_secs(150),
            &[],
        )?;
        Self::successful(OsStr::new("qvm-shutdown"), captured)
    }

    /// Transaction-local setup receipts; observation of this path grants no execution authority.
    pub(crate) fn configuration_log_directory(&self) -> Result<std::path::PathBuf> {
        Ok(self.attempt()?.setup())
    }

    /// Manual/boot reconciliation cannot dispatch through an active deployment runner.
    pub(crate) fn require_manual_setup(&self) -> Result<()> {
        ensure!(
            !self.deploying(),
            "manual setup cannot bypass deployment requests"
        );
        Ok(())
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

    /// Require the current protocol for the admitted boot helper.
    pub(crate) fn boot_setup_protocol(&self, program: &str) -> Result<()> {
        let captured = self.capture_inner(
            OsStr::new(program),
            &["--protocol".into()],
            Duration::from_secs(30),
            &[],
        )?;
        Self::configuration_version(&captured)
    }

    /// Reject anything other than a successful reply identifying the current protocol.
    fn configuration_version(captured: &Captured) -> Result<()> {
        ensure!(
            !captured.limited
                && captured.status.success()
                && captured.stdout == b"airlock.setup.v4\n",
            "setup helper did not report airlock.setup.v4"
        );
        Ok(())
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
        let captured = self.capture_inner(
            OsStr::new(program),
            &args,
            Duration::from_secs(600),
            &self.configuration_environment()?,
        )?;
        Self::successful(OsStr::new(program), captured)
    }

    /// Run a file-backed transfer under a deadline and clean up all owned descendants.
    pub(crate) fn files(
        &self,
        program: &str,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
        files: Files<'_>,
    ) -> Result<ExitStatus> {
        self.check_raw(OsStr::new(program), args)?;
        supervisor::files(helper(OsStr::new(program), args, env), timeout, files)
    }

    /// Forward a duplex storage protocol without buffering or interpreting its payload.
    pub fn stream(&self, program: &str, args: &[OsString], timeout: Duration) -> Result<()> {
        self.check_raw(OsStr::new(program), args)?;
        let mut command = Command::new(program);
        command.args(args);
        if !supervisor::stream(command, timeout)?.success() {
            return Err(ProtocolFailed.into());
        }
        Ok(())
    }

    /// Capture bounded helper output under a time limit and reap owned descendants on every outcome.
    pub fn run(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<String> {
        let captured = self.capture(program.as_ref(), args, timeout, env)?;
        Self::successful(program.as_ref(), captured)
    }

    /// Interpret captured evidence identically for checked starts and other helpers.
    fn successful(program: &OsStr, captured: Captured) -> Result<String> {
        let stdout = String::from_utf8(captured.stdout)?;
        let stderr = String::from_utf8(captured.stderr)?;
        if captured.limited {
            let reason =
                if stdout.len() as u64 >= OUTPUT_LIMIT || stderr.len() as u64 >= OUTPUT_LIMIT {
                    "exceeded its output limit"
                } else {
                    "exceeded its deadline"
                };
            anyhow::bail!("{program} {reason}", program = program.to_string_lossy());
        }
        if !captured.status.success() {
            // Storage subcommands send their bounded protocol error on stdout.
            use airlock_nix_core::artifact::protocol::{Failure, Schema};

            let report = airlock_nix_core::state::parse_json::<Failure>(
                stdout.as_bytes(),
                std::path::Path::new("<storage-error>"),
            )
            .ok()
            .filter(|report| report.schema == Schema::Error);
            let detail = report
                .as_ref()
                .map(|report| report.error.as_str())
                .map(|detail| detail.chars().take(4096).collect::<String>())
                .unwrap_or_else(|| stderr.trim().to_owned());
            anyhow::bail!(
                "{program} failed ({status}): {detail}",
                program = program.to_string_lossy(),
                status = captured.status
            );
        }

        Ok(stdout.trim().to_owned())
    }

    /// Collect helper evidence even after failure, enforcing the same limits and cleanup as `run`.
    pub fn capture(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<Captured> {
        self.check_raw(program.as_ref(), args)?;
        self.capture_inner(program.as_ref(), args, timeout, env)
    }

    /// Spawn after the public entry point has selected either a checked request or a raw helper.
    fn capture_inner(
        &self,
        program: &OsStr,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<Captured> {
        let mut command = helper(program, args, env);
        command.stdin(match &self.writer {
            Some(file) => Stdio::from(file.try_clone()?),
            None => Stdio::null(),
        });
        let start = Instant::now();
        let captured = supervisor::capture(command, timeout)?;
        if let Some(attempt) = self.deployment.borrow().as_ref() {
            let directory = attempt.commands();
            let id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            #[derive(Serialize)]
            struct CommandLog<'a> {
                /// Executable supplied to the runner, displayed as text.
                program: Cow<'a, str>,
                /// Arguments passed without shell interpretation.
                args: Vec<Cow<'a, str>>,
                /// Exit code when the helper exited normally.
                status: Option<i32>,
                /// Whether output or runtime limits interrupted the helper.
                limited: bool,
                /// Captured standard output with lossy decoding for display.
                stdout: Cow<'a, str>,
                /// Captured standard error with lossy decoding for display.
                stderr: Cow<'a, str>,
                /// Observed wall time, capped at the configured timeout.
                elapsed_seconds: f64,
            }

            crate::state::save(
                &directory.join(format!("command-{id}.json")),
                &CommandLog {
                    program: program.to_string_lossy(),
                    args: args.iter().map(|arg| arg.to_string_lossy()).collect(),
                    status: captured.status.code(),
                    limited: captured.limited,
                    stdout: String::from_utf8_lossy(&captured.stdout),
                    stderr: String::from_utf8_lossy(&captured.stderr),
                    elapsed_seconds: start.elapsed().min(timeout).as_secs_f64(),
                },
            )?;
        }
        Ok(captured)
    }

    /// Run a helper with default limits and return UTF-8 output only after successful exit.
    pub fn text(&self, program: &str, args: &[&str]) -> Result<String> {
        self.run(
            program,
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            Duration::from_secs(60),
            &[],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, thread};

    /// Both helpers must enter before the first exits; the later sibling must survive cleanup.
    #[test]
    fn boot_workers_overlap_and_keep_siblings_until_completion() -> Result<()> {
        let root = tempfile::tempdir()?;
        let environment = [(
            "AIRLOCK_BOOT_WORKER_FIXTURE".into(),
            root.path().as_os_str().to_owned(),
        )];
        let arguments = ["boot_worker_fast", "boot_worker_slow"].map(|name| {
            vec![
                "--ignored".into(),
                "--exact".into(),
                format!("process::tests::{name}").into(),
            ]
        });
        let runner = Runner::default();
        let executable = std::env::current_exe()?;
        let outputs = runner.boot_workers(
            &executable,
            &arguments,
            Duration::from_secs(5),
            &environment,
        )?;
        for output in outputs {
            assert!(
                output.status.success() && !output.limited,
                "{error}",
                error = String::from_utf8_lossy(&output.stdout)
            );
        }
        assert!(root.path().join("slow-finished").exists());

        let output = runner.boot_workers(
            &executable,
            &arguments[1..],
            Duration::from_millis(100),
            &environment,
        )?;
        assert!(output[0].limited);
        let pid = std::fs::read_to_string(root.path().join("slow-pid"))?;
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        Ok(())
    }

    /// Child fixture used only by the batch test's separately executed test binary.
    #[test]
    #[ignore = "internal subprocess fixture for boot_workers_overlap_and_keep_siblings_until_completion"]
    fn boot_worker_fast() -> Result<()> {
        let root = std::path::PathBuf::from(
            std::env::var_os("AIRLOCK_BOOT_WORKER_FIXTURE").context("worker fixture root")?,
        );
        std::fs::write(root.join("fast-started"), b"")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !root.join("slow-started").exists() {
            ensure!(
                Instant::now() < deadline,
                "sibling was not started concurrently"
            );
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    /// Remain alive after the first helper exits so premature process-wide cleanup is observable.
    #[test]
    #[ignore = "internal subprocess fixture for boot_workers_overlap_and_keep_siblings_until_completion"]
    fn boot_worker_slow() -> Result<()> {
        let root = std::path::PathBuf::from(
            std::env::var_os("AIRLOCK_BOOT_WORKER_FIXTURE").context("worker fixture root")?,
        );
        std::fs::write(root.join("slow-pid"), std::process::id().to_string())?;
        std::fs::write(root.join("slow-started"), b"")?;
        thread::sleep(Duration::from_millis(300));
        std::fs::write(root.join("slow-finished"), b"")?;
        Ok(())
    }

    /// Every process entry checks raw device mutations before spawning; maintenance keeps its policy.
    #[test]
    fn raw_device_mutations_require_a_deployment_request() -> Result<()> {
        let runner = Runner::default();
        let args = ["pci", "unassign", "usr-assistant", "dom0:01_00.0:*"].map(OsString::from);
        runner.check_raw(OsStr::new("qvm-device"), &args)?;
        let log = tempfile::tempdir()?;
        *runner.deployment.borrow_mut() = Some(Deployment {
            transaction: log.path().into(),
        });
        assert_eq!(runner.staged_path()?, log.path().join("staged.json"));
        assert_eq!(
            runner.configuration_log_directory()?,
            log.path().join("setup")
        );
        assert!(runner.require_manual_setup().is_err());
        assert!(
            runner
                .check_raw(OsStr::new("/usr/bin/qvm-device"), &args)
                .is_err()
        );
        assert!(runner.check_raw(OsStr::new("qvm-pci"), &args).is_err());
        for action in ["list", "ls", "info"] {
            runner.check_raw(
                OsStr::new("qvm-device"),
                &["pci", action].map(OsString::from),
            )?;
        }
        assert!(
            runner
                .capture("qvm-device", &args, Duration::from_secs(1), &[])
                .is_err()
        );
        assert!(
            runner
                .stream("qvm-device", &args, Duration::from_secs(1))
                .is_err()
        );
        assert!(
            runner
                .files(
                    "qvm-device",
                    &args,
                    Duration::from_secs(1),
                    &[],
                    Files {
                        input: None,
                        output: &log.path().join("out"),
                        errors: &log.path().join("err"),
                        limit: 1024
                    }
                )
                .is_err()
        );
        assert!(!log.path().join("out").exists());
        Ok(())
    }

    /// Generic deployment helpers may only observe one named VM setting.
    #[test]
    fn raw_deployment_settings_are_read_only() -> Result<()> {
        let runner = Runner::default();
        *runner.deployment.borrow_mut() = Some(Deployment {
            transaction: "/inert".into(),
        });
        for command in ["qvm-prefs", "/usr/bin/qvm-features", "qvm-service"] {
            let name = OsStr::new(command);
            runner.check_raw(name, &["vm", "key"].map(OsString::from))?;
            for args in [
                &["vm", "key", "value"][..],
                &["--delete", "vm"],
                &["vm", "--reset"],
            ] {
                assert!(
                    runner
                        .check_raw(name, &args.iter().map(OsString::from).collect::<Vec<_>>())
                        .is_err()
                );
            }
        }
        Ok(())
    }

    /// Storage mutation and deletion cannot be smuggled through raw deployment process calls.
    #[test]
    fn raw_volume_and_remove_commands_require_separate_authority() -> Result<()> {
        let runner = Runner::default();
        runner.check_raw(
            OsStr::new("qvm-remove"),
            &["--force", "vm"].map(OsString::from),
        )?;
        *runner.deployment.borrow_mut() = Some(Deployment {
            transaction: "/inert".into(),
        });
        for action in ["import", "resize", "clone", "revert", "extend"] {
            assert!(
                runner
                    .check_raw(
                        OsStr::new("/usr/bin/qvm-volume"),
                        &[action, "vm:private"].map(OsString::from)
                    )
                    .is_err()
            );
        }
        for action in ["list", "ls", "info"] {
            runner.check_raw(
                OsStr::new("qvm-volume"),
                &[action, "vm:private"].map(OsString::from),
            )?;
        }
        assert!(
            runner
                .check_raw(
                    OsStr::new("qvm-remove"),
                    &["--force", "vm"].map(OsString::from)
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn setup_protocol_requires_the_current_reply() {
        let mut output = Captured {
            stdout: b"airlock.setup.v4\n".to_vec(),
            stderr: vec![],
            status: ExitStatus::from_raw(0),
            limited: false,
        };
        assert!(Runner::configuration_version(&output).is_ok());
        for unexpected in [b"".as_slice(), b"airlock.setup.v3\n", b"airlock.setup.v5\n"] {
            output.stdout = unexpected.to_vec();
            assert!(Runner::configuration_version(&output).is_err());
        }
        output.stdout = b"airlock.setup.v4\n".to_vec();
        output.limited = true;
        assert!(Runner::configuration_version(&output).is_err());
        output.limited = false;
        output.status = ExitStatus::from_raw(1 << 8);
        assert!(Runner::configuration_version(&output).is_err());
    }
}
