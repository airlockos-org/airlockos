//! Commands bound to the disposable, root-only development profile.
use super::*;
use std::path::Path;

impl crate::development::Smoke {
    pub(crate) fn start_assistant(&self) -> Result<()> {
        let runner = Runner::default();
        if runner
            .run(
                "qvm-check",
                &["--running".into(), "usr-assistant".into()],
                Duration::from_secs(30),
                &[],
            )
            .is_err()
        {
            runner.run(
                "qvm-start",
                &["usr-assistant".into()],
                Duration::from_secs(300),
                &[],
            )?;
        }
        Ok(())
    }

    pub(crate) fn vm(&self, script: &str, timeout: u64) -> Result<String> {
        let help =
            Runner::default().run("qvm-run", &["--help".into()], Duration::from_secs(30), &[])?;
        let mut command = helper(OsStr::new("qvm-run"), &[], &[]);
        command.args(["--pass-io", "--user", "root"]);
        if help.contains("--no-gui") {
            command.arg("--no-gui");
        }
        let result = airlock_nix_core::runtime::process::run(
            command.args(["usr-assistant", "bash -s"]),
            Some(script.as_bytes().to_vec()),
            Some(Duration::from_secs(timeout)),
        )?;
        Ok(String::from_utf8(result.checked("nested VM command")?)?
            .trim()
            .to_owned())
    }

    pub(crate) fn apply(&self, work: &Path) -> Result<String> {
        Runner::default().run(
            std::env::current_exe()?,
            &[
                "apply".into(),
                work.as_os_str().to_owned(),
                "--administrative".into(),
            ],
            Duration::from_secs(1800),
            &[],
        )
    }

    pub(crate) fn rollback(&self) -> Result<String> {
        Runner::default().run(
            std::env::current_exe()?,
            &["rollback".into()],
            Duration::from_secs(1800),
            &[],
        )
    }
}
