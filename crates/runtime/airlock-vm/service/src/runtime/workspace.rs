//! Initialize a guest checkout without replacing user guidance or effective Git settings.

use super::run;
use airlock_nix_core::runtime::process;
use anyhow::{Result, ensure};
use clap::Args;
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command, time::Duration};

#[derive(Args)]
pub(super) struct Workspace {
    /// Persistent tool state directory owned by the guest user.
    state: PathBuf,
    /// Installed tool guidance target.
    instructions: PathBuf,
    /// Guest user's home directory.
    home: PathBuf,
    /// Installed home guidance target.
    home_instructions: PathBuf,
    /// Current checkout destination, preserving an old checkout when appropriate.
    repo: PathBuf,
}

impl Workspace {
    pub(super) fn run(self) -> Result<()> {
        let Self {
            state,
            instructions,
            home,
            home_instructions,
            repo,
        } = self;
        let old = home.join("dev/airlock-machine");
        if old != repo && old.exists() && !old.is_symlink() {
            if repo.symlink_metadata().is_err() {
                ensure!(
                    old.join(".git").is_dir(),
                    "old source path is not a Git checkout"
                );
                fs::rename(&old, &repo)?;
            } else {
                eprintln!(
                    "Preserving both existing checkout paths: {old} and {repo}",
                    old = old.display(),
                    repo = repo.display()
                );
            }
        }
        for (link, target) in [
            (home.join("AGENTS.md"), home_instructions),
            (state.join("AGENTS.md"), instructions),
        ] {
            if link.parent() == Some(state.as_path()) {
                fs::create_dir_all(&state)?;
                fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
            }
            if link.symlink_metadata().is_err() {
                std::os::unix::fs::symlink(target, link)?;
            }
        }
        Ok(())
    }
}

#[derive(Args)]
pub(super) struct GitIdentity {
    /// Existing local checkout; an absent checkout is left for source seeding.
    repo: PathBuf,
}

impl GitIdentity {
    pub(super) fn run(self) -> Result<()> {
        let Self { repo } = self;
        if !repo.exists() {
            return Ok(());
        }
        run(Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "--git-dir"]))?;
        for (key, default) in [
            ("user.name", "Airlock User"),
            ("user.email", "user@airlock.invalid"),
        ] {
            let result = process::run(
                Command::new("git")
                    .arg("-C")
                    .arg(&repo)
                    .args(["config", "--get", key]),
                None,
                Some(Duration::from_secs(30)),
            )?;
            match result.status.code() {
                Some(0) => {
                    if !String::from_utf8(result.stdout)?.trim().is_empty() {
                        continue;
                    }
                }
                Some(1) => {}
                _ => {
                    result.checked("read effective Git identity")?;
                    anyhow::bail!("unexpected Git identity status");
                }
            }
            run(Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(["config", "--local", key, default]))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_setup_preserves_the_users_checkout_and_guidance() -> Result<()> {
        let home = tempfile::tempdir()?;
        let old = home.path().join("dev/airlock-machine");
        let repo = home.path().join("machine");
        let state = home.path().join("state");
        let guidance = home.path().join("AGENTS.md");
        fs::create_dir_all(old.join(".git"))?;
        fs::write(&guidance, "local")?;

        let setup = || {
            Workspace {
                state: state.clone(),
                instructions: "/installed/state".into(),
                home: home.path().into(),
                home_instructions: "/installed/home".into(),
                repo: repo.clone(),
            }
            .run()
        };
        setup()?;
        assert!(repo.join(".git").is_dir());
        fs::create_dir_all(old.join(".git"))?;
        setup()?;
        assert!(old.join(".git").is_dir());
        assert_eq!(fs::read_to_string(guidance)?, "local");
        assert_eq!(
            fs::read_link(state.join("AGENTS.md"))?,
            PathBuf::from("/installed/state")
        );
        Ok(())
    }
}
