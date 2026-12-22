//! Keep checkout inputs usable after the temporary worktree is removed.

use super::*;

/// Resolve the original link in its checkout, never relative to a new destination.
pub(super) fn checkout_source(worktree: &Path, path: &Path) -> Result<PathBuf> {
    let root = fs::canonicalize(worktree)?;
    let source = fs::canonicalize(path)?;
    ensure!(
        source != root && source.starts_with(&root),
        "direct source must resolve inside the checkout"
    );
    let metadata = source.symlink_metadata()?;
    ensure!(
        metadata.is_file() || metadata.is_dir(),
        "unsupported direct source type"
    );
    Ok(source)
}

impl Resolver<'_> {
    pub(super) fn retain(&mut self, source: &Source<'_>, source_path: &Path) -> Result<PathBuf> {
        let name = match &source.location {
            SourceLocation::Linux { domain, component } => {
                format!("nix-domain-{domain}-{component}")
            }
            SourceLocation::Host(kind) => kind.to_string(),
            SourceLocation::Template(_) => bail!("template is not a checkout source"),
        };
        let retained = self.retained.join(safe(&name));
        crate::store::mkdir_all(&self.retained)?;
        if source_path.symlink_metadata()?.is_file() {
            source.check(source_path)?;
            crate::store::copy_record(source_path, &retained)?;
        } else {
            self.retain_tree(source, source_path, &retained)?;
        }
        source.check(&retained)?;
        Ok(retained)
    }

    fn retain_tree(
        &mut self,
        source: &Source<'_>,
        source_path: &Path,
        retained: &Path,
    ) -> Result<()> {
        use super::super::io::Tool;
        let staging = tempfile::tempdir_in(&self.retained)?;
        let tree = staging.path().join("tree");
        self.operation.text(
            Tool::Copy,
            &[
                "-a",
                source_path.to_str().context("direct source path")?,
                tree.to_str().context("retained source path")?,
            ],
        )?;
        sync_source_tree(&tree)?;
        source.check(&tree)?;
        if retained.try_exists()? {
            use rustix::fs::{CWD, RenameFlags, renameat_with};
            ensure!(
                retained.symlink_metadata()?.is_dir(),
                "retained source type changed"
            );
            renameat_with(CWD, &tree, CWD, retained, RenameFlags::EXCHANGE)?;
        } else {
            fs::rename(&tree, retained)?;
        }
        fs::File::open(&self.retained)
            .and_then(|dir| dir.sync_all())
            .and_then(|()| fs::File::open(staging.path())?.sync_all())
            .context("retained source directory replaced but durability is unconfirmed")?;

        Ok(())
    }
}

/// Sync a private copy from the leaves up. Relative links must still resolve after rename.
fn sync_source_tree(root: &Path) -> Result<()> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

    let directory = fs::File::open(root)?;
    let mut directories = vec![root.to_owned()];
    let mut next = 0;
    while next < directories.len() {
        for entry in fs::read_dir(&directories[next])? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file() {
                fs::File::open(entry.path())?.sync_all()?;
            } else {
                ensure!(kind.is_symlink(), "unsupported direct source entry");
                // An absolute Nix reference has a stable location. A relative link
                // outside this copy would change meaning at the final rename.
                if fs::read_link(entry.path())?.is_relative() {
                    // Even leaving and returning through the old directory name
                    // would break after publishing the tree under its final name.
                    let _target = openat2(
                        &directory,
                        entry.path().strip_prefix(root)?,
                        OFlags::PATH | OFlags::CLOEXEC,
                        Mode::empty(),
                        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
                    )
                    .context("relative source link must resolve within retained tree")?;
                }
            }
        }
        next += 1;
    }
    for directory in directories.into_iter().rev() {
        fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn retained_tree_rejects_links_into_the_staging_parent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let tree = dir.path().join("tree");
        fs::create_dir_all(tree.join("bin"))?;
        fs::write(tree.join("program"), "init")?;
        symlink("../program", tree.join("bin/init"))?;
        sync_source_tree(&tree)?;
        fs::write(dir.path().join("outside"), "temporary")?;
        symlink("../../outside", tree.join("bin/alias"))?;
        assert!(sync_source_tree(&tree).is_err());
        fs::remove_file(tree.join("bin/alias"))?;
        symlink("../../tree/program", tree.join("bin/alias"))?;
        assert!(sync_source_tree(&tree).is_err());
        Ok(())
    }

    #[test]
    fn checkout_links_resolve_to_an_internal_source_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir(&root)?;
        fs::write(root.join("artifact"), "valid")?;
        fs::write(dir.path().join("outside"), "unrelated")?;
        symlink("artifact", root.join("internal"))?;
        symlink("../outside", root.join("external"))?;
        symlink(".", root.join("self"))?;
        assert_eq!(
            checkout_source(&root, &root.join("internal"))?,
            root.join("artifact").canonicalize()?
        );
        for name in ["external", "self"] {
            assert!(checkout_source(&root, &root.join(name)).is_err());
        }
        Ok(())
    }
}
