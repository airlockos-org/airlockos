//! Fixed storage, mount and boot operations used by the host installer.
use super::{BULK, timed_command};
use anyhow::{Context, Result, ensure};
use std::path::Path;

fn run(program: &str, args: &[&str]) -> Result<String> {
    timed_command(program, args, None, BULK)
}

pub(crate) fn bind(source: &Path, target: &Path) -> Result<()> {
    run(
        "mount",
        &[
            "--bind",
            &source.to_string_lossy(),
            &target.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub(crate) fn read_only(target: &Path) -> Result<()> {
    run(
        "mount",
        &["-o", "remount,bind,ro", &target.to_string_lossy()],
    )?;
    Ok(())
}

pub(crate) fn unmount(target: &Path) -> Result<()> {
    run("umount", &[&target.to_string_lossy()])?;
    Ok(())
}

pub(crate) fn mount_base(device: &str, metadata: &Path, target: &Path) -> Result<()> {
    run(
        "mount",
        &[
            "-t",
            "erofs",
            "-o",
            &format!("ro,loop,device={device}"),
            &metadata.to_string_lossy(),
            &target.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub(crate) fn mount_overlay(sysroot: &Path) -> Result<()> {
    run(
        std::env::current_exe()?
            .to_str()
            .context("invalid service path")?,
        &[
            "storage",
            "host",
            "mount-overlay",
            "--sysroot",
            &sysroot.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub(crate) fn load_database(root: &Path, registration: &str) -> Result<()> {
    timed_command(
        "nix-store",
        &[
            "--store",
            &format!("local?root={root}", root = root.display()),
            "--load-db",
        ],
        Some(registration.as_bytes()),
        BULK,
    )?;
    Ok(())
}

pub(crate) fn dump_database(store: &str) -> Result<String> {
    run("nix-store", &["--store", store, "--dump-db"])
}

pub(crate) fn live_paths(store: &str) -> Result<String> {
    run("nix-store", &["--store", store, "--gc", "--print-live"])
}

pub(crate) fn pin_system(root: &Path, system: &str) -> Result<()> {
    run(
        "nix-store",
        &["--add-root", &root.to_string_lossy(), "--realise", system],
    )?;
    Ok(())
}

pub(crate) fn copy_loader(loader: &Path, staged: &Path) -> Result<()> {
    run(
        "cp",
        &["-a", &loader.to_string_lossy(), &staged.to_string_lossy()],
    )?;
    Ok(())
}

pub(crate) fn install_boot(system: &str) -> Result<()> {
    run(&format!("{system}/bin/switch-to-configuration"), &["boot"])?;
    Ok(())
}

/// Construct the complete namespace and child command from the checked target at dispatch.
pub(crate) fn isolated_boot(
    system: &str,
    pool: &Path,
    esp: &Path,
    offline: bool,
    observation: Option<&airlock_deployment_core::host::Observation>,
) -> Result<()> {
    let service = std::env::current_exe()?;
    let arguments = airlock_deployment_core::host::isolated_arguments(
        system,
        service.to_str().context("invalid service path")?,
        pool.to_str().context("invalid pool path")?,
        esp.to_str().context("invalid EFI path")?,
        offline,
        observation,
    )
    .context("isolated host target differs from checked generation")?;
    run(
        "unshare",
        &arguments.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    Ok(())
}

pub(crate) fn clear_entry(operation: &str) -> Result<()> {
    ensure!(
        matches!(operation, "set-default" | "set-preferred"),
        "unknown boot entry setting"
    );
    run("bootctl", &[operation, ""])?;
    Ok(())
}

pub(crate) fn set_recovery(nix_env: &str, profile: &Path, system: &Path) -> Result<()> {
    run(
        nix_env,
        &[
            "--profile",
            &profile.to_string_lossy(),
            "--set",
            &system.to_string_lossy(),
        ],
    )?;
    Ok(())
}
