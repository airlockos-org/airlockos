//! Receive exactly one committed source archive and return the immutable
//! closure requested by sys-ctrl. This VM never invokes an admission RPC.
mod substituter;

use super::{Request, build, source};
use airlock_nix_core::{
    artifact::{read_message, write_message},
    build_cache::{MAX_PATHS, Tools},
    identity::BootId,
    runtime::{
        process::{self, OwnedChild},
        protocol::{
            Action,
            worker::{self, Candidate, Job},
        },
    },
    store_path::StorePath,
};
use anyhow::{Result, ensure};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, BufReader, Read, Write},
    process::{Command, Stdio},
    time::Duration,
};

const TOOLS: Tools<'static> = Tools {
    nix: "airlock-config-nix",
    nix_store: "airlock-config-nix-store",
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

    let mut input = BufReader::new(io::stdin().lock());
    let mut output = io::stdout().lock();
    let job: Job = read_message(&mut input)?;
    job.header.candidate()?;
    let source = job.header.source();
    let mut archive = input.by_ref().take(job.header.archive_bytes);
    source::import_job(request, &source, &mut archive)?;
    ensure!(archive.limit() == 0, "truncated worker source");
    let (result, publish) = substituter::with_cache(&mut input, &mut output, |cache| {
        let built = if let Some(target) = &job.header.target {
            let config = if job.profile.as_str() == "qemu-lab" {
                format!("airlock-qemu-lab-domain-{target}")
            } else if target.as_str() == "sys-gui" {
                "airlock-domain-sys-gui-usb-lab".into()
            } else {
                format!("airlock-domain-{target}")
            };
            let prepared = build::preflight(request, true, Some(&source))?;
            let path = prepared.realize_cached(
                &format!("#nixosConfigurations.{config}.config.system.build.airlockGuestArtifacts"),
                cache,
            )?;
            let expected = super::admission::expected(request, &path, target, &source)?;
            (path, Some(expected.system))
        } else {
            let result = build::build_machine(request, job.profile.as_str(), &source, Some(cache))?;
            let publish = (job.header.action == Action::MachineBuild).then(|| result.clone());
            (result, publish)
        };
        Ok(built)
    })?;
    let paths = process::run(
        Command::new(TOOLS.nix_store).args(["--query", "--requisites", result.as_str()]),
        None,
        Some(Duration::from_secs(180)),
    )?
    .checked("query result closure")?;
    let mut paths = std::str::from_utf8(&paths)?
        .lines()
        .map(str::parse::<StorePath>)
        .collect::<Result<BTreeSet<_>, _>>()?;
    let recipe = if let Some(root) = publish {
        let drv = TOOLS.deriver(&root)?;
        paths.extend(TOOLS.inventory(&drv, &root)?.paths.into_keys());
        Some(drv)
    } else {
        None
    };
    ensure!(
        paths.contains(&result) && paths.len() <= MAX_PATHS,
        "invalid result inventory"
    );
    let inventory = worker::inventory(&paths.into_iter().collect::<Vec<_>>())?;
    write_message(
        &mut output,
        &Candidate {
            instance,
            job,
            result,
            recipe,
        },
    )?;
    write_message(&mut output, &inventory)?;
    let missing: Vec<StorePath> = read_message(&mut input)?;
    ensure!(
        missing.windows(2).all(|p| p[0] < p[1])
            && missing.iter().all(|p| inventory.contains_key(p)),
        "unexpected worker object selection"
    );
    for path in missing {
        let mut dump = OwnedChild(
            Command::new(TOOLS.nix_store)
                .arg("--dump")
                .arg(request.store.join(path.as_str().trim_start_matches('/')))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let copied = io::copy(
            &mut dump.0.stdout.take().expect("archive pipe"),
            &mut output,
        )?;
        ensure!(
            dump.0.wait()?.success() && copied == inventory[&path].nar_size,
            "worker archive failed"
        );
    }
    output.flush()?;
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
