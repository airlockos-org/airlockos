//! Publish a complete candidate or a new deployment with one directory rename.
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};

pub(super) enum Publication {
    /// Never overwrite an existing deployment.
    New,
    /// Permit replacement of a previously published snapshot.
    Candidate,
}

pub(super) fn publish_tree(
    target: &Path,
    mode: Publication,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    let parent = target.parent().context("archive has no parent")?;
    let temporary = tempfile::tempdir_in(parent)?;
    let staged = temporary.path().join("tree");
    populate(&staged)?;
    sync_tree(&staged)?;
    let flags = match target.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => RenameFlags::NOREPLACE,
        metadata => {
            ensure!(
                matches!(mode, Publication::Candidate) && metadata?.is_dir(),
                "invalid archive destination"
            );
            RenameFlags::EXCHANGE
        }
    };
    renameat_with(CWD, &staged, CWD, target, flags)?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("archive published, durability uncertain")?;
    Ok(())
}

// Sync regular files before their directories. A symlink in a checked out
// snapshot is inert data and its target must never be traversed.
fn sync_tree(staged: &Path) -> Result<()> {
    let mut directories = vec![staged.to_owned()];
    let mut index = 0;
    while index < directories.len() {
        for entry in fs::read_dir(&directories[index])? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                fs::File::open(entry.path())?.sync_all()?;
            }
        }
        index += 1;
    }
    for directory in directories.iter().rev() {
        fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployment_publication_cannot_replace_existing_evidence() -> Result<()> {
        let repo = tempfile::tempdir()?;
        let target = repo.path().join("attempt");
        for bytes in ["first", "second"] {
            let result = publish_tree(&target, Publication::New, |staged| {
                fs::create_dir(staged)?;
                fs::write(staged.join("record"), bytes)?;
                Ok(())
            });
            assert_eq!(result.is_ok(), bytes == "first");
            assert_eq!(fs::read_to_string(target.join("record"))?, "first");
        }
        Ok(())
    }

    #[test]
    fn candidate_replay_keeps_one_generation_and_retires_optional_artifacts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("snapshot");
        for version in ["first", "interrupted", "last"] {
            let result = publish_tree(&target, Publication::Candidate, |staged| {
                fs::create_dir(staged)?;
                fs::write(staged.join("manifest.json"), version)?;
                if version == "first" {
                    fs::write(staged.join("prepared-source.tar"), "first")?;
                }
                ensure!(version != "interrupted", "injected copy failure");
                fs::create_dir(staged.join("snapshot"))?;
                fs::write(staged.join("snapshot/value"), version)?;
                Ok(())
            });
            assert_eq!(result.is_ok(), version != "interrupted");
            assert_eq!(
                target.join("prepared-source.tar").exists(),
                version != "last"
            );
            assert_eq!(
                fs::read(target.join("manifest.json"))?,
                fs::read(target.join("snapshot/value"))?
            );
            assert_eq!(
                fs::read_to_string(target.join("snapshot/value"))?,
                if version == "last" { "last" } else { "first" }
            );
        }
        Ok(())
    }
}
