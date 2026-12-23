//! Build affinity probes and native test prerequisite preparation.

use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{fs, path::Path, process::Command, time::Duration};

/// Inspect real inherited CPU affinity independently of the build wrapper's recorded selection.
pub(super) fn build_cpus() -> Result<Vec<usize>> {
    let affinity = rustix::thread::sched_getaffinity(None)?;
    Ok((0..rustix::thread::CpuSet::MAX_CPU)
        .filter(|cpu| affinity.is_set(*cpu))
        .collect())
}

/// Observe affinity in a command, its new thread and a separately executed child process.
pub(super) fn observe_build_cpus(args: &[String]) -> Result<()> {
    let thread = std::thread::spawn(build_cpus)
        .join()
        .map_err(|_| anyhow::anyhow!("CPU observer thread panicked"))??;
    let child = Command::new(std::env::current_exe()?)
        .env("AIRLOCK_TEST_PEER_MODE", "build-cpu-child")
        .output()?;
    ensure!(child.status.success(), "CPU observer child failed");
    let child: Vec<usize> = serde_json::from_slice(&child.stdout)?;
    println!(
        "{}",
        json!({
            "stage": args.last(),
            "cpus": build_cpus()?,
            "thread_cpus": thread,
            "child_cpus": child,
            "cargo_jobs": std::env::var("CARGO_BUILD_JOBS")?,
            "nix_config": std::env::var("NIX_CONFIG")?,
        })
    );
    Ok(())
}

pub(super) fn memory(header: &Path, output: &Path) -> Result<()> {
    ensure!(header.is_file(), "missing memory accounting header");
    let temporary = tempfile::tempdir()?;
    let source = temporary.path().join("memory.c");
    fs::write(&source, include_bytes!("../fixtures/memory_accounting.c"))?;
    let compiler = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    airlock_vm_service::support::run(
        Command::new(compiler)
            .args([
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I",
            ])
            .arg(header.parent().context("header parent")?)
            .arg(source)
            .arg("-o")
            .arg(output),
        None,
        Duration::from_secs(30),
    )?
    .checked()?;

    Ok(())
}

pub(super) fn assembly(marker: &Path) -> Result<()> {
    let report = json!({
        "seed":std::env::var("AIRLOCK_VERIFIED_IMAGE_SEED")?,
        "host":std::env::var("AIRLOCK_VERIFIED_IMAGE_HOST")?,
        "profile":std::env::var("AIRLOCK_VERIFIED_IMAGE_PROFILE")?,
        "topology":std::env::var("AIRLOCK_VERIFIED_IMAGE_TOPOLOGY")?,
    });
    fs::write(marker, serde_json::to_vec(&report)?)?;

    Ok(())
}
