//! Resolve and install the storage adapter and its service environment.

use super::*;

/// Find one regular package directory without traversing symlinked subtrees.
fn site_packages(directory: &Path) -> Result<Option<PathBuf>> {
    let mut found = None;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if entry.file_name() == "site-packages" {
                ensure!(
                    found.replace(entry.path()).is_none(),
                    "multiple adapter site-packages directories"
                );
                continue;
            }
            if let Some(path) = site_packages(&entry.path())? {
                ensure!(
                    found.replace(path).is_none(),
                    "multiple adapter site-packages directories"
                );
            }
        }
    }
    Ok(found)
}

#[derive(Serialize)]
pub(super) struct QubesdOverride {
    /// Effective search path for the storage adapter.
    pythonpath: String,
    /// Executable search path installed in the service override.
    path: String,
    /// Whether the command also restarted qubesd.
    restarted: bool,
}

impl QubesdOverride {
    pub(super) fn prepare(
        context: &Context,
        adapter: &StorePath,
        closure: &BTreeSet<StorePath>,
        restart: bool,
    ) -> Result<(String, Self)> {
        let physical = environment::physical(Path::new(adapter.as_str()));
        let site = site_packages(&physical.join("lib"))?
            .context("storage adapter has no Python site-packages")?;
        let site = PathBuf::from(adapter.as_str())
            .join(site.strip_prefix(&physical)?)
            .to_string_lossy()
            .into_owned();
        let mut bins = Vec::new();
        for program in ["dmsetup", "losetup", "mkfs.erofs"] {
            let source = closure
                .iter()
                .find(|source| {
                    environment::physical(Path::new(source.as_str()))
                        .join("bin")
                        .join(program)
                        .is_file()
                })
                .context(format!("closure omits {program}"))?;
            bins.push(format!("{source}/bin"));
        }
        let old = context.remote(&[
            "systemctl",
            "show",
            "-p",
            "Environment",
            "--value",
            "qubesd.service",
        ])?;
        let pythonpath = python_path(&site, &old)?;
        let path = format!(
            "{}:/run/wrappers/bin:/run/current-system/sw/bin",
            bins.join(":")
        );
        Ok((
            site,
            Self {
                pythonpath,
                path,
                restarted: restart,
            },
        ))
    }

    pub(super) fn apply(&self, context: &Context) -> Result<()> {
        let dropin = context.logs.join("vm-gui-sync-dom0-tools-qubesd.conf");
        let content = format!(
            "[Service]\nEnvironment=PYTHONPATH={}\nEnvironment=PATH={}\n",
            self.pythonpath, self.path
        );
        support::atomic(&dropin, content.as_bytes())?;
        context.remote(&[
            "sudo",
            "-n",
            "mkdir",
            "-p",
            "/run/systemd/system/qubesd.service.d",
        ])?;
        context.remote(&[
            "sudo",
            "-n",
            "rm",
            "-f",
            "/run/systemd/system/qubesd.service.d/90-airlock-warm-tools.conf",
        ])?;
        install(
            context,
            &dropin,
            "/run/systemd/system/qubesd.service.d/zz-airlock-warm-tools.conf",
        )?;

        context.remote(&["sudo", "-n", "systemctl", "daemon-reload"])?;
        if self.restarted {
            let _ = context.remote(&["sudo", "-n", "systemctl", "reset-failed", "qubesd.service"]);
            context.remote(&["sudo", "-n", "systemctl", "restart", "qubesd.service"])?;
            context.remote(&["systemctl", "is-active", "--quiet", "qubesd.service"])?;
        }
        Ok(())
    }
}

fn python_path(site: &str, environment: &str) -> Result<String> {
    let mut paths = vec![site];
    for word in environment.split_whitespace() {
        if let Some(old) = word.strip_prefix("PYTHONPATH=") {
            for path in old.split(':').filter(|p| !p.is_empty()) {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
    }
    ensure!(
        paths.iter().all(|p| p.starts_with('/')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_.?+=-".contains(&b))),
        "invalid systemd Python search path"
    );
    Ok(paths.join(":"))
}

#[test]
fn repeated_sync_keeps_one_adapter_and_preserves_other_search_paths() -> Result<()> {
    let site = "/adapter/lib/site-packages";
    let old = format!("PATH=/usr/bin PYTHONPATH={site}:/system:{site}");
    assert_eq!(python_path(site, &old)?, format!("{site}:/system"));
    assert!(python_path(site, "PYTHONPATH=/path/%n").is_err());
    Ok(())
}
