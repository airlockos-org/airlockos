//! Bounded duplex coordinator requests, explicit systemd handoff and streaming Nix import.
use super::*;
use airlock_nix_core::runtime::{process, protocol::deployment::DeploymentUnit};
use std::time::{SystemTime, UNIX_EPOCH};

impl crate::rpc::Engine<'_> {
    pub(crate) fn launch(self, bytes: Option<Vec<u8>>) -> Result<process::Output> {
        let (program, state, args, binding) = self.command();
        // Binding can publish a cold host closure and the shared builder base.
        let timeout = Duration::from_secs(if binding { 1800 } else { 600 });
        Ok(process::run(
            helper(program.as_os_str(), &[], &[])
                .arg("--state")
                .arg(state)
                .args(args),
            bytes,
            Some(timeout),
        )?)
    }
}

impl crate::rpc::Activation<'_> {
    pub(crate) fn launch(self) -> Result<DeploymentUnit> {
        let (engine, state, args) = self.command();
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let unit = DeploymentUnit::new(std::process::id(), stamp);
        process::run(
            helper(OsStr::new("systemd-run"), &[], &[])
                .args([
                    "--collect",
                    "--property=Type=exec",
                    "--unit",
                    unit.as_str(),
                    "--",
                ])
                .arg(engine)
                .arg("--state")
                .arg(state)
                .args(args),
            None,
            Some(Duration::from_secs(60)),
        )?
        .checked("start detached deployment")?;
        Ok(unit)
    }
}

impl Runner {
    pub(crate) fn nix_inventory() -> Result<Vec<u8>> {
        let inventory = process::run(
            helper(OsStr::new("nix"), &[], &[]).args([
                "--extra-experimental-features",
                "nix-command",
                "path-info",
                "--all",
            ]),
            None,
            Some(Duration::from_secs(120)),
        )?
        .checked("read Nix inventory")?;

        Ok(inventory)
    }

    /// The streaming importer owns the pipe, byte budget, deadline and exact object checks.
    pub(crate) fn nix_import(output: &File) -> Result<process::OwnedChild> {
        Ok(process::OwnedChild(
            helper(OsStr::new("nix-store"), &[], &[])
                .arg("--import")
                .stdin(Stdio::piped())
                .stdout(output.try_clone()?)
                .stderr(Stdio::inherit())
                .spawn()?,
        ))
    }
}

impl crate::admission_adapter::Handoff {
    /// Replace the current process so the receiver owns the original duplex stream.
    pub(crate) fn replace(self) -> Result<()> {
        use std::os::unix::process::CommandExt;
        let (program, args) = self.parts();
        Err(helper(program.as_os_str(), &args, &[]).exec().into())
    }
}
