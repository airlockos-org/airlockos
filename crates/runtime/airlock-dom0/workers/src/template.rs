//! Own the disposable scratch pool and a never-booted template for one lease.
use super::{Profile, TEMPLATE, absent, tool};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path};

/// The file driver's snapshot cleanup can leave deleted template images mapped.
/// Give the trial its own Qubes file-reflink pool, allowing sparse copies on ext4.
pub(super) const POOL: &str = "/var/lib/worker-trial";

/// Do not count a missing Qubes registration as proof of disk retirement.
pub(super) fn detached() -> Result<bool> {
    let paths = tool(
        "losetup",
        &["--list", "--noheadings", "--output", "BACK-FILE"],
    )?;
    Ok(!paths.lines().any(|line| line.trim().starts_with(POOL)))
}

impl Profile {
    /// Seed the template from a clean image with a fresh private volume.
    fn prepare(&self) -> Result<()> {
        let kernel = &self.kernel;
        let options = &self.options;
        let ram = self.memory;
        tool(
            "qvm-create",
            &[
                "--standalone",
                "--pool",
                "root=worker-trial",
                "--pool",
                "private=worker-trial",
                "--pool",
                "volatile=worker-trial",
                "--label",
                "red",
                "--property",
                "netvm=",
                "--property",
                "guivm=",
                "--property",
                "audiovm=",
                "--property",
                "virt_mode=pvh",
                "--property",
                "default_user=user",
                "--property",
                &format!("memory={ram}"),
                "--property",
                &format!("maxmem={ram}"),
                "--property",
                &format!("vcpus={cpus}", cpus = self.cpus),
                "--property",
                &format!("kernel={kernel}"),
                "--property",
                &format!("kernelopts={options}"),
                "--root-copy-from",
                self.image.to_str().context("invalid root image")?,
                TEMPLATE,
            ],
        )?;
        tool(
            "qvm-volume",
            &[
                "resize",
                &format!("{base}:private", base = TEMPLATE),
                &format!("{size}GiB", size = self.scratch),
            ],
        )?;
        tool("qvm-features", &[TEMPLATE, "qrexec", "1"])?;
        tool("qvm-prefs", &[TEMPLATE, "template_for_dispvms", "True"])?;
        Ok(())
    }

    /// Scope the private pool and unbooted base to one request.
    pub(super) fn with_template(&self, job: impl FnOnce() -> Result<()>) -> Result<()> {
        ensure!(absent(TEMPLATE)?, "trial template already exists");
        ensure!(
            !Path::new(POOL).try_exists()? && detached()?,
            "trial storage already exists"
        );
        tool(
            "qvm-pool",
            &[
                "add",
                "worker-trial",
                "file-reflink",
                "-o",
                &format!("dir_path={POOL}"),
                "-o",
                "setup_check=False",
                "-o",
                "revisions_to_keep=0",
            ],
        )?;
        let result = self.prepare().and_then(|()| job());

        if !absent(TEMPLATE)? {
            tool("qvm-remove", &["--force", TEMPLATE])?;
            ensure!(absent(TEMPLATE)?, "template cleanup failed");
        }
        ensure!(detached()?, "trial loop devices remain");
        tool("qvm-pool", &["remove", "worker-trial"])?;
        for directory in ["appvms", "vm-templates", ""] {
            fs::remove_dir(Path::new(POOL).join(directory))?;
        }
        result
    }
}
