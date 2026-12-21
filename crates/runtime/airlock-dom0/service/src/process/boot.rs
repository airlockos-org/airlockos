//! Local boot, readiness scheduling and diagnostic commands.
use super::*;
use crate::coordinator::boot::{ReadyBatch, SetupLaunch};
use airlock_nix_core::identity::GuestName;
use std::path::Path;

/// Name the systemd-owned readiness helper; the validated guest name needs no instance escaping.
pub(crate) fn guest_unit(name: &GuestName) -> String {
    format!("airlock-boot-guest@{name}.service")
}

impl Runner {
    pub(crate) fn boot_setup(&self, request: SetupLaunch<'_>, receipt: &Path) -> Result<()> {
        self.boot_setup_protocol(request.program())?;
        crate::setup_config::report::clear_result(receipt)?;
        self.run(
            request.program(),
            request.args(),
            Duration::from_secs(1800),
            request.environment(),
        )?;
        Ok(())
    }

    pub(crate) fn require_boot_services(&self) -> Result<()> {
        for unit in [
            "qubes-db-dom0.service",
            "qubesd.service",
            "qubes-qrexec-policy-daemon.service",
        ] {
            self.text("systemctl", &["is-active", "--quiet", unit])?;
        }

        Ok(())
    }

    pub(crate) fn boot_job(&self, name: &GuestName) -> Result<String> {
        let unit = guest_unit(name);
        self.run(
            "systemctl",
            &[
                "show".into(),
                "--property=ActiveState".into(),
                "--property=Job".into(),
                unit.as_str().into(),
            ],
            Duration::from_secs(10),
            &[],
        )
    }

    pub(crate) fn schedule_guest(&self, name: &GuestName) -> Result<()> {
        self.text("systemctl", &["start", "--no-block", &guest_unit(name)])
            .map(drop)
    }

    pub(crate) fn foreground_guest(&self, name: &GuestName, runtime: &Path) -> Result<()> {
        self.run(
            "airlock-start-qube-ready",
            &[
                name.as_str().into(),
                runtime.join("topology.json").into_os_string(),
            ],
            Duration::from_secs(airlock_machine_core::boot::GUEST_HELPER_SECONDS),
            &[],
        )?;

        Ok(())
    }

    pub(crate) fn ready_guests(
        &self,
        batch: &ReadyBatch,
        topology_path: &Path,
    ) -> Result<Vec<Captured>> {
        let arguments = batch
            .guests()
            .iter()
            .map(|name| {
                vec![
                    "start-qube-ready".into(),
                    name.as_str().into(),
                    topology_path.as_os_str().to_owned(),
                ]
            })
            .collect::<Vec<_>>();

        self.boot_workers(
            &std::env::current_exe()?,
            &arguments,
            Duration::from_secs(airlock_machine_core::boot::GUEST_HELPER_SECONDS),
            &[],
        )
    }

    pub(crate) fn retry_background() -> Result<()> {
        let runner = Runner::default();
        let failed = runner.capture(
            "systemctl",
            &[
                "is-failed".into(),
                "--quiet".into(),
                "airlock-boot-guest@usr-assistant.service".into(),
            ],
            Duration::from_secs(10),
            &[],
        )?;
        ensure!(
            !failed.limited,
            "checking assistant startup unit exceeded limits"
        );
        if failed.status.success() {
            runner.run(
                "systemctl",
                &[
                    "reset-failed".into(),
                    "airlock-boot-guest@usr-assistant.service".into(),
                ],
                Duration::from_secs(10),
                &[],
            )?;
        }

        runner.run(
            "systemctl",
            &[
                "--no-block".into(),
                "restart".into(),
                "airlock-machine-autostart.service".into(),
            ],
            Duration::from_secs(10),
            &[],
        )?;

        Ok(())
    }

    pub(crate) fn diagnostics(
        journal: Option<&crate::boot::AttemptId>,
        mut publish: impl FnMut(&str, &str) -> Result<()>,
    ) -> Result<()> {
        let mut commands = vec![
            ("xl-list.txt", "xl", vec!["list", "-l"]),
            ("xl-dmesg.txt", "xl", vec!["dmesg"]),
            (
                "qvm-ls.txt",
                "qvm-ls",
                vec!["--raw-data", "--fields", "NAME,STATE,XID"],
            ),
            (
                "failed-units.txt",
                "systemctl",
                vec!["--failed", "--no-pager"],
            ),
            ("memory.txt", "free", vec!["-h"]),
        ];
        let journal_id = journal.map(ToString::to_string);
        let mut journal_args = vec!["--boot"];
        if let Some(id) = journal_id.as_deref() {
            journal_args.push(id);
        }
        journal_args.push("--no-pager");
        commands.push(("journal.txt", "journalctl", journal_args));

        let runner = Runner::default();
        for (name, program, args) in commands {
            let arguments = args.iter().map(Into::into).collect::<Vec<_>>();
            let text = match runner.capture(program, &arguments, Duration::from_secs(30), &[]) {
                Ok(captured) => format!(
                    "exit={status} limited={limited} command={program} {args:?}\n{stdout}{stderr}",
                    status = captured.status,
                    limited = captured.limited,
                    stdout = String::from_utf8_lossy(&captured.stdout),
                    stderr = String::from_utf8_lossy(&captured.stderr)
                ),
                Err(error) => format!("command={program} {args:?} error={error:#}\n"),
            };
            publish(name, &text)?;
        }

        Ok(())
    }
}
