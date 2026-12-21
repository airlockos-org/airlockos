//! Maintenance operations are disjoint from reviewed deployment effects.
use super::*;
use airlock_nix_core::identity::GuestName;
use std::path::Path;

impl Runner {
    pub(crate) fn qubesd(action: crate::store::DaemonAction) -> Result<()> {
        Self::default()
            .text("systemctl", &action.arguments())
            .map(drop)
    }

    pub(crate) fn stop_trashed(&self, name: &GuestName) -> Result<()> {
        self.run(
            "qvm-shutdown",
            &[
                "--wait".into(),
                "--timeout".into(),
                "120".into(),
                name.as_str().into(),
            ],
            Duration::from_secs(150),
            &[],
        )?;

        Ok(())
    }

    pub(crate) fn mark_trashed(&self, name: &GuestName) -> Result<()> {
        self.text("qvm-prefs", &[name.as_str(), "autostart", "False"])?;
        if !self.tags(name)?.lines().any(|tag| tag == "airlock-retired") {
            self.text("qvm-tags", &[name.as_str(), "add", "airlock-retired"])?;
        }
        Ok(())
    }

    pub(crate) fn live_paths(&self) -> Result<String> {
        self.text("nix-store", &["--gc", "--print-live"])
    }

    pub(crate) fn pin_candidate(&self, root: &Path, path: &Path) -> Result<()> {
        ensure!(
            root.is_absolute() && path.is_absolute(),
            "candidate pin requires absolute paths"
        );
        self.run(
            "nix-store",
            &[
                "--add-root".into(),
                root.as_os_str().into(),
                "--realise".into(),
                path.as_os_str().into(),
            ],
            Duration::from_secs(600),
            &[],
        )?;

        Ok(())
    }

    pub(crate) fn prune_generations(
        &self,
        request: crate::coordinator::Profiles<'_>,
    ) -> Result<()> {
        let generations = request.numbers();
        ensure!(!generations.is_empty(), "missing profile generations");
        let mut args: Vec<OsString> =
            ["-p", "/nix/var/nix/profiles/system", "--delete-generations"]
                .into_iter()
                .map(Into::into)
                .collect();
        args.extend(
            generations
                .iter()
                .map(|number| OsString::from(number.to_string())),
        );
        self.run("nix-env", &args, Duration::from_secs(600), &[])?;

        Ok(())
    }
}
