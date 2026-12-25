//! Own the disposable scratch pool and a never-booted template for one lease.
use super::{Profile, tool};
use anyhow::{Context, Result};
use std::path::Path;

/// Do not count a missing Qubes registration as proof of disk retirement.
pub(super) fn detached(pool: &Path) -> Result<bool> {
    let paths = tool(
        "losetup",
        &["--list", "--noheadings", "--output", "BACK-FILE"],
    )?;
    Ok(!paths
        .lines()
        .any(|line| Path::new(line.trim()).starts_with(pool)))
}

impl Profile {
    /// Seed the template from a clean image with a fresh private volume.
    pub(super) fn prepare(&self, base: &str, pool: &Path) -> Result<()> {
        tool(
            "qvm-pool",
            &[
                "add",
                base,
                "file-reflink",
                "-o",
                &format!("dir_path={}", pool.display()),
                "-o",
                "setup_check=False",
                "-o",
                "revisions_to_keep=0",
            ],
        )?;
        // Materialize only in the journaled pool. Xen opens this file
        // read-only. A partial write never reaches the guest and is reclaimed
        // by the same recovery path as an interrupted Qubes registration.
        let runtime = pool.join("runtime.blob");
        tool(
            "prlimit",
            &[
                "--fsize=4294967296",
                "--",
                "/run/current-system/sw/bin/zstd",
                "-q",
                "-d",
                "--memory=64MB",
                self.blob.to_str().context("invalid runtime")?,
                "-o",
                runtime.to_str().context("invalid scratch path")?,
            ],
        )?;
        let kernel = &self.kernel;
        let options = &self.options;
        let ram = 8192;
        tool(
            "qvm-create",
            &[
                "--standalone",
                "--pool",
                &format!("root={base}"),
                "--pool",
                &format!("private={base}"),
                "--pool",
                &format!("volatile={base}"),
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
                "vcpus=4",
                "--property",
                &format!("kernel={kernel}"),
                "--property",
                &format!("kernelopts={options}"),
                "--root-copy-from",
                self.image.to_str().context("invalid root image")?,
                base,
            ],
        )?;
        tool(
            "qvm-volume",
            &["resize", &format!("{base}:private"), "32GiB"],
        )?;
        tool("qvm-features", &[base, "qrexec", "1"])?;
        tool("qvm-prefs", &[base, "template_for_dispvms", "True"])?;
        Ok(())
    }
}
