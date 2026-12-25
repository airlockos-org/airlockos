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

/// Bind the RPC to the registration selected at boot, independently of the
/// caller's argument. Reject duplicate parameters and missing identifiers.
fn registration(options: &str) -> Result<BootId> {
    let mut values = options
        .split_ascii_whitespace()
        .filter_map(|v| v.strip_prefix("airlock.worker="));
    let instance = values
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing worker registration"))?
        .parse()?;
    ensure!(values.next().is_none(), "duplicate worker registration");
    Ok(instance)
}

/// Refuse repeat requests, including after a failed import. The private marker
/// is also a check that a previous disposable's scratch has not survived.
pub(super) fn run(request: &Request) -> Result<()> {
    let instance = registration(&fs::read_to_string("/proc/cmdline")?)?;
    ensure!(
        std::env::var("QREXEC_REMOTE_DOMAIN").as_deref() == Ok("sys-ctrl")
            && std::env::var("QREXEC_SERVICE_ARGUMENT").as_deref() == Ok(instance.as_str()),
        "unauthorized disposable job"
    );
    for entry in fs::read_dir("/sys/class/net")? {
        ensure!(entry?.file_name() == "lo", "worker has a network interface");
    }
    fs::create_dir_all(
        request
            .state
            .parent()
            .ok_or_else(|| anyhow::anyhow!("missing worker home"))?,
    )?;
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
        instance,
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

#[cfg(test)]
mod tests {
    use super::registration;

    #[test]
    fn requires_one_boot_registration() {
        let id = "00000000-0000-0000-0000-000000000001";
        let valid = format!("console=hvc0 airlock.worker={id} quiet");
        assert_eq!(registration(&valid).unwrap().as_str(), id);
        for bad in [
            String::new(),
            format!("other.airlock.worker={id}"),
            format!("{valid} airlock.worker={id}"),
            format!("airlock.worker={id}x"),
        ] {
            assert!(registration(&bad).is_err());
        }
    }
}
