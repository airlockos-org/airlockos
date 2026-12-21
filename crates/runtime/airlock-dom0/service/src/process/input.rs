//! Physical input commands. Only the forwarder owns long-lived sender groups.
use super::sender::input_rpc;
use super::*;
use crate::input::tool;
use airlock_machine_core::services::qrexec::Call;
use airlock_nix_core::identity::GuestName;

const CONNECT: &str = "airlock-gui-input-connect.service";

const INPUT: &str = "airlock-gui-input.target";

/// Invoke a fixed input helper with bounded output and owned process cleanup.
fn run(
    runner: &Runner,
    key: &str,
    program: &str,
    arguments: &[&str],
    seconds: u64,
) -> Result<String> {
    runner.run(
        tool(key, program),
        &arguments.iter().map(OsString::from).collect::<Vec<_>>(),
        Duration::from_secs(seconds),
        &[],
    )
}

impl Runner {
    pub(crate) fn input_discovered(notify: PathBuf) -> Result<()> {
        // Forwarder owns live sender children here. Use the direct-child runner;
        // dom0's general runner assumes sole ownership of process descendants.
        airlock_nix_core::runtime::process::run(
            helper(notify.as_os_str(), &[], &[]).arg("--ready"),
            None,
            Some(Duration::from_secs(5)),
        )?
        .checked("publish completed input discovery")?;

        Ok(())
    }

    pub(crate) fn connect_input(&self, timeout: Duration) -> Result<()> {
        self.run(
            tool("AIRLOCK_INPUT_SYSTEMCTL", "systemctl"),
            &["start".into(), CONNECT.into()],
            timeout,
            &[],
        )
        .map(drop)
    }

    pub(crate) fn input_instance(&self, target: &GuestName) -> Result<Captured> {
        run(
            self,
            "AIRLOCK_INPUT_QVM_CHECK",
            "qvm-check",
            &["--running", target.as_str()],
            10,
        )?;
        self.capture(
            tool("AIRLOCK_INPUT_QVM_LS", "qvm-ls"),
            &[
                "--raw-data".into(),
                "--fields".into(),
                "XID".into(),
                target.as_str().into(),
            ],
            Duration::from_secs(10),
            &[],
        )
    }

    pub(crate) fn notify_input(&self, instance: &str, status: Call) -> Result<()> {
        ensure!(
            instance.parse::<u32>()? > 0 && matches!(status, Call::Retrying | Call::Ready),
            "invalid input notification"
        );
        let rpc = input_rpc(status);
        run(
            self,
            "AIRLOCK_INPUT_QREXEC",
            "qrexec-client",
            &["-d", instance, "-T", "-w", "5", &rpc],
            15,
        )?;

        Ok(())
    }

    pub(crate) fn input_receiver(&self, target: &GuestName, wait: bool) -> Result<String> {
        run(
            self,
            "AIRLOCK_INPUT_QREXEC",
            "qrexec-client",
            &[
                "-d",
                target.as_str(),
                "-T",
                "-w",
                if wait { "60" } else { "5" },
                &input_rpc(Call::Receiver),
            ],
            if wait { 65 } else { 10 },
        )
    }

    pub(crate) fn restart_input(&self) -> Result<()> {
        run(
            self,
            "AIRLOCK_INPUT_SYSTEMCTL",
            "systemctl",
            &["restart", "airlock-gui-input.target"],
            30,
        )?;

        Ok(())
    }

    pub(crate) fn input_active(&self) -> Result<()> {
        run(
            self,
            "AIRLOCK_INPUT_SYSTEMCTL",
            "systemctl",
            &[
                "is-active",
                "--quiet",
                "airlock-gui-input-discovery.service",
            ],
            5,
        )?;

        Ok(())
    }

    pub(crate) fn input_event(active: bool) -> Result<()> {
        let action = if active { "start" } else { "stop" };
        let mut args = vec!["--no-block".into(), action.into(), CONNECT.into()];
        if !active {
            args.push(INPUT.into());
        }
        Runner::default().run(
            tool("AIRLOCK_INPUT_SYSTEMCTL", "systemctl"),
            &args,
            Duration::from_secs(10),
            &[],
        )?;
        Ok(())
    }

    pub(crate) fn rebind_input() -> Result<()> {
        Runner::default().run(
            std::env::current_exe()?,
            &["input".into(), "rebind".into()],
            Duration::from_secs(20),
            &[],
        )?;

        Ok(())
    }

    pub(crate) fn input_journal(cursor: Option<&str>) -> Result<String> {
        let executable = tool("AIRLOCK_INPUT_JOURNALCTL", "journalctl");
        let runner = Runner::default();
        runner.run(
            &executable,
            &["--sync".into()],
            Duration::from_secs(10),
            &[],
        )?;
        let mut args = vec![
            "--boot".into(),
            "--dmesg".into(),
            "--no-pager".into(),
            "--output=json".into(),
        ];
        if let Some(cursor) = cursor {
            args.extend(["--after-cursor".into(), cursor.into()]);
        }
        runner.run(&executable, &args, Duration::from_secs(10), &[])
    }
}
