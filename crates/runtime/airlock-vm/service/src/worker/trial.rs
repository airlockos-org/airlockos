//! Serve a single offline build on a fresh disposable's temporary qrexec endpoint.
use super::{Request, build, source};
use airlock_nix_core::{
    identity::BootId,
    runtime::{
        process,
        protocol::{
            deployment::ReleaseProfile,
            worker::{self, Candidate, Job},
        },
    },
};
use anyhow::{Result, ensure};
use std::{
    fs,
    io::{Read, Write},
    process::Command,
    time::Duration,
};

/// Refuse repeat requests, including after a failed import. The private marker
/// is also a check that a previous disposable's scratch has not survived.
pub(super) fn run(request: &Request, instance: &BootId) -> Result<()> {
    ensure!(
        std::env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("dom0"),
        "unauthorized disposable job"
    );
    fs::create_dir(&request.state)?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take(process::LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    let (job, archive) = worker::split::<Job>(&bytes)?;
    ensure!(
        matches!(job.target.as_str(), "usr-home" | "usr-work"),
        "invalid disposable job"
    );
    source::import_job(request, &job.source, archive)?;
    let applications =
        build::application_profile(request, ReleaseProfile::QemuLab, &job.target, &job.source)?;
    let dump = process::run(
        Command::new("airlock-config-nix-store").arg("--dump").arg(
            request
                .store
                .join(applications.as_str().trim_start_matches('/')),
        ),
        None,
        Some(Duration::from_secs(30)),
    )?
    .checked("dump application profile")?;
    let candidate = Candidate {
        instance: instance.clone(),
        job,
        applications,
        boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .parse()?,
    };
    std::io::stdout()
        .lock()
        .write_all(&worker::encode(&candidate, &dump)?)?;
    Ok(())
}
