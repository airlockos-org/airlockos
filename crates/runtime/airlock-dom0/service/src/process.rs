//! Authorize helper requests, bind deployment inputs and persist command evidence.
//! The dedicated process supervisor owns helper lifetimes and output budgets.

mod boot;

mod command;

mod config;

mod deployment;

mod development;

mod evidence;

mod input;

mod maintenance;

mod observe;

mod rpc;

mod sender;

mod setup;

mod startup;

pub(crate) mod storage;

pub(crate) use boot::guest_unit;
use command::helper;
pub(crate) use deployment::SavedHostBoot;
pub(crate) use observe::GuestProbe;
pub(crate) use sender::InputTransport;
pub(crate) use startup::Startup;

use airlock_dom0_process::{self as supervisor, OUTPUT_LIMIT};
pub(crate) use airlock_dom0_process::{Captured, Files};
use anyhow::{Context, Result, ensure};
use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fs::File,
    path::PathBuf,
    process::{ExitStatus, Stdio},
    time::{Duration, Instant},
};

pub use crate::store::ProtocolFailed;

/// The active attempt determines command policy and owns all required evidence.
#[derive(Clone)]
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

impl Runner {
    /// A child backend retains the active journal while owning its own writer lock.
    pub(crate) fn backend_runner(&self) -> Result<Self> {
        Ok(Self {
            writer: None,
            deployment: std::cell::RefCell::new(Some(self.attempt()?.clone())),
        })
    }

    /// Retain the open file description across backend helper execution.
    pub(crate) fn hold_writer(&mut self, writer: File) -> Result<()> {
        ensure!(self.writer.is_none(), "backend writer already attached");
        self.writer = Some(writer);
        Ok(())
    }

    /// Run independent boot helpers together, bounding output and cleaning every group before return.
    /// Each helper is a separate process so its own Runner can retain sequential descendant ownership.
    fn boot_workers(
        &self,
        program: &std::path::Path,
        arguments: &[Vec<OsString>],
        timeout: Duration,
        environment: &[(OsString, OsString)],
    ) -> Result<Vec<Captured>> {
        self.require_local()?;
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

    /// Unreviewed execution is unavailable for the entire lifetime of an activation.
    pub(crate) fn require_local(&self) -> Result<()> {
        ensure!(
            !self.deploying(),
            "local operation cannot run through a deployment session"
        );
        Ok(())
    }

    /// Explicit maintenance removal requires publication and cannot run through deployment policy.
    pub(crate) fn purge_remove<'a>(
        &self,
        request: airlock_deployment_core::purge::RemoveRequest<'a>,
    ) -> Result<airlock_deployment_core::purge::PurgeCleanup<'a>> {
        self.require_local()?;
        crate::qubes::purge_remove(request)
    }

    /// Require the current protocol for the admitted boot helper.
    fn boot_setup_protocol(&self, program: &str) -> Result<()> {
        self.require_local()?;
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

    /// Run a file-backed transfer under a deadline and clean up all owned descendants.
    fn files(
        &self,
        program: &str,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
        files: Files<'_>,
    ) -> Result<ExitStatus> {
        self.require_local()?;
        supervisor::files(helper(OsStr::new(program), args, env), timeout, files)
    }

    /// Forward a duplex storage protocol without buffering or interpreting its payload.
    fn stream(&self, program: &str, args: &[OsString], timeout: Duration) -> Result<()> {
        self.require_local()?;
        let command = helper(OsStr::new(program), args, &[]);
        if !supervisor::stream(command, timeout)?.success() {
            return Err(ProtocolFailed.into());
        }
        Ok(())
    }

    /// Capture bounded helper output under a time limit and reap owned descendants on every outcome.
    fn run(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<String> {
        let captured = self.capture(program.as_ref(), args, timeout, env)?;
        Self::successful(program.as_ref(), captured)
    }

    /// Only callers inside this module may submit an already authorized command.
    fn checked_output(
        &self,
        program: &str,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<String> {
        let program = OsStr::new(program);
        Self::successful(program, self.capture_inner(program, args, timeout, env)?)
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
    fn capture(
        &self,
        program: impl AsRef<OsStr>,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<Captured> {
        self.require_local()?;
        self.capture_inner(program.as_ref(), args, timeout, env)
    }

    /// Run only after the adapter has authorized the operation and selected its arguments.
    fn capture_inner(
        &self,
        program: &OsStr,
        args: &[OsString],
        timeout: Duration,
        env: &[(OsString, OsString)],
    ) -> Result<Captured> {
        let start = Instant::now();
        let outcome = (|| -> Result<Captured> {
            let mut command = helper(program, args, env);
            command.stdin(match &self.writer {
                Some(file) => Stdio::from(file.try_clone().context("inherit backend writer")?),
                None => Stdio::null(),
            });
            supervisor::capture(command, timeout)
        })();
        if let Some(attempt) = self.deployment.borrow().as_ref() {
            attempt
                .record(program, args, &outcome, start.elapsed())
                .context("persist deployment command evidence")?;
        }
        outcome
    }

    /// Run a helper with default limits and return UTF-8 output only after successful exit.
    fn text(&self, program: &str, args: &[&str]) -> Result<String> {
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

    #[test]
    fn helper_clears_ambient_selection_before_explicit_setup() {
        let key = OsStr::new("AIRLOCK_STAGED_GENERATIONS");
        let run = OsStr::new("AIRLOCK_SETUP_RUN_ID");
        let ordinary = helper(OsStr::new("qvm-ls"), &[], &[]);
        let environment = ordinary
            .get_envs()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(environment.get(key), Some(&None));
        assert_eq!(environment.get(run), Some(&None));

        let setup = helper(
            OsStr::new("airlock-setup-config"),
            &[],
            &[(run.into(), "selected".into())],
        );
        let environment = setup
            .get_envs()
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(environment.get(key), Some(&None));
        assert_eq!(environment.get(run), Some(&Some(OsStr::new("selected"))));
    }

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

    /// The deployment guard closes every local launch path, even for a new program.
    #[test]
    fn deployment_refuses_local_execution_before_opening_outputs() -> Result<()> {
        let runner = Runner::default();
        let log = tempfile::tempdir()?;
        // Temporary directories are not trusted machine roots. The isolated
        // handoff suite exercises actual session entry and publication.
        std::fs::create_dir(log.path().join("commands"))?;
        *runner.deployment.borrow_mut() = Some(Deployment {
            transaction: log.path().into(),
        });
        let mut backend = runner.backend_runner()?;
        backend.hold_writer(tempfile::tempfile()?)?;
        assert!(backend.require_local().is_err());
        assert_eq!(backend.staged_path()?, runner.staged_path()?);
        assert_eq!(runner.staged_path()?, log.path().join("staged.json"));
        assert_eq!(
            runner.configuration_log_directory()?,
            log.path().join("setup")
        );
        let timeout = Duration::from_secs(1);
        for name in [
            "qvm-start",
            "/usr/bin/qvm-shutdown",
            "qvm-kill",
            "qvm-device",
            "qvm-volume",
            "qvm-prefs",
            "qvm-tags",
            "qrexec-client",
            "/usr/bin/qvm-create",
            "unrecognized",
            "/bin/sh",
        ] {
            for result in [
                runner.run(name, &[], timeout, &[]).map(drop),
                runner.capture(name, &[], timeout, &[]).map(drop),
                runner
                    .boot_workers(std::path::Path::new(name), &[], timeout, &[])
                    .map(drop),
                runner.stream(name, &[], timeout),
                runner.boot_setup_protocol(name),
                runner
                    .files(
                        name,
                        &[],
                        timeout,
                        &[],
                        Files {
                            input: None,
                            output: &log.path().join("out"),
                            errors: &log.path().join("err"),
                            limit: 1024,
                        },
                    )
                    .map(drop),
            ] {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("deployment session")
                );
            }
        }
        assert!(!log.path().join("out").exists());
        assert!(!log.path().join("err").exists());
        assert_eq!(std::fs::read_dir(log.path().join("commands"))?.count(), 0);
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
