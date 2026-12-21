//! Local configuration transport. Executable selection belongs to the logged operation.
use super::*;
use std::os::unix::process::CommandExt;

impl crate::config::Invocation<'_> {
    pub(crate) fn capture(self) -> Result<Captured> {
        Runner::default().capture(self.program(), self.args(), Duration::from_secs(600), &[])
    }

    pub(crate) fn transfer(
        self,
        env: &[(OsString, OsString)],
        files: Files<'_>,
    ) -> Result<ExitStatus> {
        Runner::default().files(
            self.program(),
            self.args(),
            Duration::from_secs(3600),
            env,
            files,
        )
    }
}

impl Runner {
    pub(crate) fn config_status() -> Result<()> {
        Err(helper(OsStr::new("airlock-config-status"), &[], &[])
            .exec()
            .into())
    }

    pub(crate) fn config_domains() -> Option<Result<Captured>> {
        let qvm = std::env::var_os("AIRLOCK_QVM_LS_BIN")
            .filter(|path| !path.is_empty())
            .map_or_else(|| PathBuf::from("qvm-ls"), PathBuf::from);
        let exists = if qvm.components().count() > 1 {
            qvm.is_file()
        } else {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .any(|directory| directory.join(&qvm).is_file())
        };

        exists.then(|| {
            Runner::default().capture(
                &qvm,
                &[
                    "--raw-data".into(),
                    "--fields".into(),
                    "NAME,CLASS,STATE,TEMPLATE,LABEL".into(),
                    "--no-spinner".into(),
                ],
                Duration::from_secs(60),
                &[],
            )
        })
    }
}
