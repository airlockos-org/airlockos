//! Fixed readiness probes. Each remote payload is built for the validated guest.
use super::*;
use crate::boot::{self, GuestState};
use airlock_nix_core::identity::GuestName;
use std::{io::Write, path::Path};

pub(crate) enum Startup<'a> {
    Start,
    State,
    Xid,
    Probe(GuestProbe),
    Provider(&'a Path),
}

impl Startup<'_> {
    pub(crate) fn capture(
        self,
        log: &mut File,
        guest: &GuestName,
        timeout: Duration,
    ) -> Result<Captured> {
        let domain = guest.as_str();
        let payload;
        let (key, default, args): (_, _, &[&str]) = match self {
            Self::Start => (
                "AIRLOCK_QVM_START",
                "qvm-start",
                &["--skip-if-running", "--", domain],
            ),
            Self::State => (
                "AIRLOCK_QVM_LS",
                "qvm-ls",
                &["--raw-data", "--fields", "NAME,STATE,XID", domain],
            ),
            Self::Xid => (
                "AIRLOCK_QVM_LS",
                "qvm-ls",
                &["--raw-data", "--fields", "XID", domain],
            ),
            Self::Probe(probe) => {
                payload = probe.payload(guest);
                (
                    "AIRLOCK_QREXEC_CLIENT",
                    "qrexec-client",
                    &["-d", domain, &payload],
                )
            }
            Self::Provider(topology) => (
                "AIRLOCK_START_QUBE_READY",
                "airlock-start-qube-ready",
                &[
                    domain,
                    topology.to_str().context("non-UTF-8 topology path")?,
                ],
            ),
        };
        let program = std::env::var_os(key).map_or_else(|| PathBuf::from(default), PathBuf::from);
        writeln!(log, "+ {program} {args:?}", program = program.display())?;
        let output = Runner::default().capture(
            program.as_os_str(),
            &args.iter().map(OsString::from).collect::<Vec<_>>(),
            timeout,
            &[],
        )?;
        log.write_all(&output.stdout)?;
        log.write_all(&output.stderr)?;
        Ok(output)
    }
}

impl Runner {
    /// Publish progress locally; fixture overrides retain the existing transport seam.
    pub(crate) fn startup_checkpoint(
        phase: GuestState,
        domain: &GuestName,
        detail: &str,
    ) -> Result<()> {
        if let Some(program) = std::env::var_os("AIRLOCK_BOOT_SERVICE") {
            Runner::default().run(
                program,
                &[
                    "boot-supervisor".into(),
                    "guest".into(),
                    domain.as_str().into(),
                    phase.as_str().into(),
                    detail.into(),
                ],
                Duration::from_secs(60),
                &[],
            )?;
            return Ok(());
        }

        boot::guest_checkpoint(domain, phase, detail)
    }

    pub(crate) fn check_clipboard_xid(name: &str, expected: u32) -> Result<()> {
        // This public Hermit adapter can be hosted in a process with unrelated children.
        let output = airlock_nix_core::runtime::process::run(
            helper(OsStr::new("qvm-prefs"), &[], &[]).args(["--", name, "xid"]),
            None,
            Some(Duration::from_secs(60)),
        )?
        .checked("observe clipboard endpoint")?;
        let xid = std::str::from_utf8(&output)?.trim();
        ensure!(
            xid.parse::<u32>()? == expected,
            "clipboard endpoint domain changed"
        );
        Ok(())
    }
}
