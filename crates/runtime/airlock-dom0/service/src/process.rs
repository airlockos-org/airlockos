//! Run bounded helper processes and clean up their owned descendants.

use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, WaitOptions};
use serde::Serialize;
use std::borrow::Cow;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::Read,
    os::unix::{fs::FileExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// A duplex helper has already owned the response stream and exited unsuccessfully.
/// Its protocol error must not be followed by a second coordinator JSON reply.
#[derive(Debug)]
pub struct ProtocolFailed;

impl std::fmt::Display for ProtocolFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("artifact protocol helper failed")
    }
}

impl std::error::Error for ProtocolFailed {}

struct OwnedChild {
    /// Child process owned until its leader and descendants have been reaped.
    child: Option<Child>,
    /// Process-group identity retained for cancelling all owned helpers.
    group: Pid,
    /// A batch delays orphan cleanup until every sibling process group has stopped.
    reap_orphans: bool,
}

/// Own all concurrent helpers before allowing process-wide orphan cleanup.
#[derive(Default)]
struct ChildBatch {
    /// Process groups whose leaders remain owned until completion or cancellation.
    children: Vec<OwnedChild>,
}

impl Drop for ChildBatch {
    fn drop(&mut self) {
        self.children.clear();
        let _ = reap_descendants(Instant::now() + CLEANUP_TIMEOUT);
    }
}

fn exited(pid: Pid) -> Result<bool> {
    loop {
        match rustix::process::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => return Ok(status.is_some()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn reap_descendants(deadline: Instant) -> Result<()> {
    // Runner owns all helpers in this single-threaded executable. A
    // subreaper adopts orphaned grandchildren, including ones that called
    // setsid() and escaped the original process group.
    let path = format!("/proc/self/task/{}/children", std::process::id());
    loop {
        let mut bytes = String::new();
        File::open(&path)?
            .take(128 * 1024 + 1)
            .read_to_string(&mut bytes)?;
        ensure!(bytes.len() <= 128 * 1024, "too many helper descendants");
        if bytes.trim().is_empty() {
            return Ok(());
        }

        for child in bytes.split_whitespace() {
            let pid = Pid::from_raw(child.parse()?).context("invalid helper PID")?;
            // A child PID remains ours, even after exit, until we reap it.
            match rustix::process::kill_process(pid, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(error) => return Err(error.into()),
            }
            match rustix::process::waitpid(Some(pid), WaitOptions::NOHANG) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(error) => return Err(error.into()),
            }
        }

        ensure!(
            Instant::now() < deadline,
            "helper descendant cleanup timed out"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

impl OwnedChild {
    fn finish(&mut self) -> Result<ExitStatus> {
        let deadline = Instant::now() + CLEANUP_TIMEOUT;
        let child = self.child.as_mut().context("helper already reaped")?;
        // Keep the leader unreaped until signalling its group. Otherwise its
        // PID could be reused and a late cleanup could kill an unrelated group.
        match rustix::process::kill_process_group(self.group, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(error) => return Err(error.into()),
        }
        let _ = child.kill();
        while !exited(self.group)? {
            ensure!(Instant::now() < deadline, "helper cleanup timed out");
            thread::sleep(Duration::from_millis(10));
        }

        let status = child.wait()?;
        self.child = None;

        if self.reap_orphans {
            reap_descendants(deadline)?;
        }
        Ok(status)
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.finish();
        } else if self.reap_orphans {
            let _ = reap_descendants(Instant::now() + CLEANUP_TIMEOUT);
        }
    }
}

/// Read a bounded capture file after its process group has stopped writing.
fn contents(mut file: File) -> Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(OUTPUT_LIMIT).read_to_end(&mut bytes)?;

    Ok(bytes)
}

/// Observe appended stderr without seeking the file shared with its writer.
/// The existing frame decoder bounds partial lines; capture limits bound this drain.
fn drain_progress(
    file: &File,
    offset: &mut u64,
    frames: &mut airlock_nix_core::runtime::progress::Frames,
) -> Result<()> {
    let mut buffer = [0; 16384];
    while *offset <= OUTPUT_LIMIT {
        let count = file.read_at(&mut buffer, *offset)?;
        if count == 0 {
            break;
        }
        frames.push(&buffer[..count], false);
        *offset += count as u64;
    }
    Ok(())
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

/// Output from a helper whose exit, deadline and descendants have all been handled.
pub struct Captured {
    /// Bounded standard output retained as bytes, including non-UTF-8 diagnostics.
    pub stdout: Vec<u8>,
    /// Bounded standard error, including evidence from unsuccessful helpers.
    pub stderr: Vec<u8>,
    /// Reaped exit status; a killed helper may have no numeric exit code.
    pub status: ExitStatus,
    /// Whether execution was cancelled for exceeding its deadline or output budget.
    pub limited: bool,
}

/// File-backed protocol streams with an explicit payload budget, independent of small text capture.
pub(crate) struct Files<'a> {
    /// Optional regular input file; absence supplies an immediate EOF.
    pub input: Option<&'a std::path::Path>,
    /// Payload or command output retained without buffering it all in memory.
    pub output: &'a std::path::Path,
    /// Separate diagnostics retained on success, failure and timeout.
    pub errors: &'a std::path::Path,
    /// Maximum bytes allowed in the payload output; diagnostics retain the text capture budget.
    pub limit: u64,
}

/// A host selection whose durable binding write this runner has observed.
pub(crate) struct SavedHostBoot<'a>(airlock_deployment_core::host::BoundBoot<'a>);

impl SavedHostBoot<'_> {
    /// Journal the same binding that the verified storage command will require on disk.
    pub(crate) fn digest(&self) -> Result<airlock_nix_core::identity::LockHash> {
        Ok(self.0.digest().parse()?)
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
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("boot worker timeout too large")?;
        let mut batch = ChildBatch::default();
        let mut files = Vec::new();
        for args in arguments {
            let output = tempfile::tempfile()?;
            let errors = tempfile::tempfile()?;
            let child = Command::new(program)
                .args(args)
                .env_remove("AIRLOCK_STAGED_GENERATIONS")
                .envs(environment.iter().cloned())
                .stdin(Stdio::null())
                .stdout(Stdio::from(output.try_clone()?))
                .stderr(Stdio::from(errors.try_clone()?))
                .process_group(0)
                .spawn()
                .with_context(|| {
                    format!("start boot helper {program}", program = program.display())
                })?;
            let group = Pid::from_child(&child);
            batch.children.push(OwnedChild {
                child: Some(child),
                group,
                reap_orphans: false,
            });
            files.push((output, errors));
        }

        let mut statuses = vec![None; arguments.len()];
        while statuses.iter().any(Option::is_none) {
            for (index, child) in batch.children.iter_mut().enumerate() {
                if statuses[index].is_some() {
                    continue;
                }
                let (output, errors) = &files[index];
                let limited = Instant::now() >= deadline
                    || output.metadata()?.len() > OUTPUT_LIMIT
                    || errors.metadata()?.len() > OUTPUT_LIMIT;
                if limited || exited(child.group)? {
                    statuses[index] = Some((child.finish()?, limited));
                }
            }
            if statuses.iter().any(Option::is_none) {
                thread::sleep(Duration::from_millis(20));
            }
        }
        // No sibling is still running when adopted descendants are inspected and killed.
        reap_descendants(Instant::now() + CLEANUP_TIMEOUT)?;

        files
            .into_iter()
            .zip(statuses)
            .map(|((output, errors), status)| {
                let (status, limited) = status.context("missing boot worker status")?;
                let limited = limited
                    || output.metadata()?.len() > OUTPUT_LIMIT
                    || errors.metadata()?.len() > OUTPUT_LIMIT;
                Ok(Captured {
                    stdout: contents(output)?,
                    stderr: contents(errors)?,
                    status,
                    limited,
                })
            })
            .collect()
    }

    /// Require checked requests for deployment and prepare the mandatory evidence directory.
    pub(crate) fn enter_deployment(&self, transaction: PathBuf) -> Result<()> {
        let attempt = Deployment { transaction };
        crate::state::directory(&attempt.commands())?;
        *self.deployment.borrow_mut() = Some(attempt);
        Ok(())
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
            Action::Publish => crate::store::HOST_PUBLICATION_TIMEOUT,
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

    /// Only the acknowledged write can supply the final deployment boot command.
    pub(crate) fn select_host_boot(&self, saved: SavedHostBoot<'_>) -> Result<()> {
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
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        let output = File::create(files.output)?;
        let errors = File::create(files.errors)?;
        let input = match files.input {
            Some(input) => Stdio::from(File::open(input)?),
            None => Stdio::null(),
        };
        let child = Command::new(program)
            .args(args)
            .env_remove("AIRLOCK_STAGED_GENERATIONS")
            .envs(env.iter().cloned())
            .stdin(input)
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(errors.try_clone()?))
            .process_group(0)
            .spawn()
            .with_context(|| format!("start {program}"))?;
        let group = Pid::from_child(&child);
        let mut child = OwnedChild {
            child: Some(child),
            group,
            reap_orphans: true,
        };
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("command timeout too large")?;
        while !exited(group)? {
            ensure!(Instant::now() < deadline, "{program}: transfer timed out");
            ensure!(
                output.metadata()?.len() <= files.limit && errors.metadata()?.len() <= OUTPUT_LIMIT,
                "{program}: transfer output limit exceeded"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let status = child.finish()?;
        ensure!(
            output.metadata()?.len() <= files.limit && errors.metadata()?.len() <= OUTPUT_LIMIT,
            "{program}: transfer output limit exceeded"
        );
        Ok(status)
    }

    /// Forward a duplex storage protocol without buffering or interpreting its payload.
    pub fn stream(&self, program: &str, args: &[OsString], timeout: Duration) -> Result<()> {
        self.check_raw(OsStr::new(program), args)?;
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0)
            .spawn()?;
        let group = Pid::from_child(&child);
        let mut owned = OwnedChild {
            child: Some(child),
            group,
            reap_orphans: true,
        };
        let deadline = Instant::now() + timeout;
        while !exited(group)? {
            ensure!(Instant::now() < deadline, "{program}: protocol timed out");
            thread::sleep(Duration::from_millis(20));
        }
        if !owned.finish()?.success() {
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
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;

        let output = tempfile::tempfile()?;
        let errors = tempfile::tempfile()?;
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(match &self.writer {
                Some(file) => Stdio::from(file.try_clone()?),
                None => Stdio::null(),
            })
            .stdout(Stdio::from(output.try_clone()?))
            .stderr(Stdio::from(errors.try_clone()?))
            .process_group(0);
        command
            .env_remove("AIRLOCK_STAGED_GENERATIONS")
            .envs(env.iter().cloned());

        let child = command
            .spawn()
            .with_context(|| format!("start {program}", program = program.to_string_lossy()))?;
        let group = Pid::from_child(&child);
        let mut child = OwnedChild {
            child: Some(child),
            group,
            reap_orphans: true,
        };

        let deadline = Instant::now() + timeout;
        let mut limited = false;
        let mut frames = airlock_nix_core::runtime::progress::Frames::default();
        let mut diagnostic_offset = 0;
        let status = loop {
            drain_progress(&errors, &mut diagnostic_offset, &mut frames)?;
            airlock_nix_core::runtime::progress::heartbeat();
            if exited(child.group)? {
                break child.finish()?;
            }
            if Instant::now() >= deadline
                || output.metadata()?.len() > OUTPUT_LIMIT
                || errors.metadata()?.len() > OUTPUT_LIMIT
            {
                limited = true;
                break child.finish()?;
            }
            thread::sleep(Duration::from_millis(20));
        };

        drain_progress(&errors, &mut diagnostic_offset, &mut frames)?;
        // A fast helper may exit between polls after exceeding its output budget.
        limited |=
            output.metadata()?.len() > OUTPUT_LIMIT || errors.metadata()?.len() > OUTPUT_LIMIT;

        let stdout = contents(output)?;
        let stderr = contents(errors)?;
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
                    status: status.code(),
                    limited,
                    stdout: String::from_utf8_lossy(&stdout),
                    stderr: String::from_utf8_lossy(&stderr),
                    elapsed_seconds: timeout
                        .saturating_sub(deadline.saturating_duration_since(Instant::now()))
                        .as_secs_f64(),
                },
            )?;
        }
        Ok(Captured {
            stdout,
            stderr,
            status,
            limited,
        })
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
    use std::os::unix::process::ExitStatusExt;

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
