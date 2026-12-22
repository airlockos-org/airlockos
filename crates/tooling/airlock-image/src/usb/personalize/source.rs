//! Capture the source before any destructive step and install the exact captured commit.
use super::*;

pub(super) struct CommittedSource {
    // Private Git copy keeps the selected source available even after USB erasure.
    repository: tempfile::TempDir,
    // Exact committed tree selected before any destructive operation.
    pub(super) commit: GitRevision,
}

impl CommittedSource {
    pub(super) fn capture(repo: &Path, temporary_parent: &Path) -> Result<Self> {
        let repo = fs::canonicalize(repo)?;
        let commit = output(
            Command::new("git")
                .arg("-c")
                .arg(format!("safe.directory={repo}", repo = repo.display()))
                .arg("-C")
                .arg(&repo)
                .args(["rev-parse", "--verify", "HEAD^{commit}"]),
        )
        .context("Provisioning requires a committed source HEAD")?;
        let commit: GitRevision = commit.parse()?;

        // Clone Git objects rather than copying the index or working directory.
        // Capture HEAD once so another agent can keep editing and committing.
        let repository = tempfile::Builder::new()
            .prefix("airlock-usb-source-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(temporary_parent)?;
        let bare = repository.path().join("repo.git");
        reported(
            Command::new("git")
                .arg("-c")
                .arg(format!("safe.directory={repo}", repo = repo.display()))
                .args(["clone", "--bare", "--no-local", "--"])
                .arg(&repo)
                .arg(&bare),
            None,
            &[0],
        )?;

        // Keep the captured commit reachable even if the source branch advanced
        // while cloning. Failure still occurs before any USB writes.
        output(
            Command::new("git")
                .arg("-C")
                .arg(&bare)
                .args(["update-ref", "refs/heads/usb-dev"])
                .arg(commit.as_str()),
        )?;

        Ok(Self { repository, commit })
    }

    pub(super) fn checkout(&self, destination: &Path) -> Result<()> {
        reported(
            Command::new("git")
                .args(["clone", "--no-local", "--no-checkout", "--"])
                .arg(self.repository.path().join("repo.git"))
                .arg(destination),
            None,
            &[0],
        )?;

        reported(
            Command::new("git")
                .arg("-C")
                .arg(destination)
                .args(["checkout", "-B", "usb-dev"])
                .arg(self.commit.as_str()),
            None,
            &[0],
        )?;

        run(Command::new("git")
            .arg("-C")
            .arg(destination)
            .args(["remote", "remove", "origin"]))?;
        let head = output(Command::new("git").arg("-C").arg(destination).args([
            "rev-parse",
            "--verify",
            "HEAD",
        ]))?;
        ensure!(
            head == self.commit.as_str(),
            "personalization checkout changed"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run Git against a temporary source or checkout with a fixture-only commit identity.
    fn git(repository: &Path, arguments: &[&str]) -> Result<String> {
        output(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=Airlock test",
                    "-c",
                    "user.email=test@example.invalid",
                ])
                .arg("-C")
                .arg(repository)
                .args(arguments),
        )
    }

    /// Provisioning ignores all local edits, preserves the source and installs its captured commit independently.
    #[test]
    #[ignore = "requires explicitly prepared git"]
    fn external_tool_personalization_copies_only_the_captured_commit() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("source");
        fs::create_dir(&repository)?;
        git(&repository, &["init", "-q"])?;
        for name in ["staged", "unstaged", "deleted"] {
            fs::write(repository.join(name), "committed\n")?;
        }
        git(&repository, &["add", "."])?;
        git(&repository, &["commit", "-qm", "Committed source"])?;
        let commit = git(&repository, &["rev-parse", "HEAD"])?;

        fs::write(repository.join("staged"), "index edit\n")?;
        fs::write(repository.join("staged-new"), "new index file\n")?;
        git(&repository, &["add", "staged", "staged-new"])?;
        fs::write(repository.join("staged"), "working edit after staging\n")?;
        fs::write(repository.join("unstaged"), "working edit\n")?;
        fs::remove_file(repository.join("deleted"))?;
        fs::write(repository.join("untracked"), "untracked file\n")?;
        let status = git(&repository, &["status", "--porcelain"])?;
        let staged = git(&repository, &["diff", "--cached"])?;
        let unstaged = git(&repository, &["diff"])?;

        let source = CommittedSource::capture(&repository, temporary.path())?;
        assert_eq!(source.commit.as_str(), commit);
        assert_eq!(git(&repository, &["status", "--porcelain"])?, status);
        assert_eq!(git(&repository, &["diff", "--cached"])?, staged);
        assert_eq!(git(&repository, &["diff"])?, unstaged);
        assert_eq!(
            fs::read_to_string(repository.join("untracked"))?,
            "untracked file\n"
        );

        // A later commit and a moved source cannot affect the already saved copy.
        git(&repository, &["add", "-A"])?;
        git(&repository, &["commit", "-qm", "Later agent work"])?;
        assert_ne!(git(&repository, &["rev-parse", "HEAD"])?, commit);
        fs::rename(&repository, temporary.path().join("moved-source"))?;

        let destination = temporary.path().join("checkout");
        source.checkout(&destination)?;
        assert_eq!(git(&destination, &["rev-parse", "HEAD"])?, commit);
        assert_eq!(git(&destination, &["branch", "--show-current"])?, "usb-dev");
        assert!(git(&destination, &["status", "--porcelain"])?.is_empty());
        assert!(git(&destination, &["remote"])?.is_empty());

        for name in ["staged", "unstaged", "deleted"] {
            assert_eq!(fs::read_to_string(destination.join(name))?, "committed\n");
        }
        for name in ["staged-new", "untracked"] {
            assert!(!destination.join(name).exists());
        }

        Ok(())
    }
}
