//! Run in the isolated lab's sys-ctrl with a committed test bundle. Compare
//! two fresh workers without importing, unpacking or activating their outputs.
#![forbid(unsafe_code)]

use airlock_nix_core::{
    identity::{BootId, GitRevision, GuestName, LockHash, SourceIdentity},
    runtime::{
        process,
        protocol::worker::{self, Candidate, Job},
    },
};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// The operator chooses a test commit. No controller approval is created.
#[derive(Parser)]
struct Trial {
    /// Archive produced by airlock-dev source create.
    #[arg(long)]
    bundle: PathBuf,
    /// Independently selected machine commit.
    #[arg(long)]
    revision: GitRevision,
    /// Pinned lock digest for that commit.
    #[arg(long)]
    lock_hash: LockHash,
    /// Personal guest in the lab machine.
    #[arg(long,default_value="usr-home",value_parser=["usr-home","usr-work"])]
    target: String,
}

/// Observe the result only after dom0 acknowledges retirement.
#[derive(Serialize)]
struct Observation {
    /// Candidate identity, including the controller's request.
    candidate: Candidate,
    /// Profile archive size, excluding dependencies.
    nar_bytes: usize,
    /// Controller digest of returned bytes for repeatability only.
    nar_sha256: String,
    /// Time to provision the guest and install the policy.
    startup_ms: u128,
    /// Direct RPC including the application build.
    job_ms: u128,
    /// Revocation, VM destruction and storage cleanup.
    teardown_ms: u128,
    /// Complete wall time, including template creation and retirement.
    elapsed_ms: u128,
}

/// Accept a single concrete disposable, never a Qubes selector or another VM.
fn destination(line: &str) -> Result<(&str, BootId)> {
    let (name, uuid) = line
        .strip_suffix('\n')
        .and_then(|s| s.split_once(' '))
        .context("invalid worker registration")?;
    let digits = name.strip_prefix("disp").context("expected disposable")?;
    ensure!(
        (1..=10).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()),
        "invalid disposable ID"
    );
    Ok((name, uuid.parse()?))
}

/// Verify the whole job binding before comparing any profile bytes.
fn response<'a>(job: &Job, instance: &BootId, message: &'a [u8]) -> Result<(Candidate, &'a [u8])> {
    let (candidate, nar) = worker::split::<Candidate>(message)?;
    ensure!(
        candidate.instance == *instance
            && candidate.job == *job
            && candidate.applications.is_applications(),
        "unexpected worker response"
    );
    ensure!(
        nar.starts_with(b"\x0d\0\0\0\0\0\0\0nix-archive-1"),
        "missing profile archive"
    );
    Ok((candidate, nar))
}

/// Ask for one fixed offline operation. A failed RPC, including a retirement
/// failure, invalidates even a complete response from the disposable.
fn build(source: &SourceIdentity, target: &GuestName, bundle: &[u8]) -> Result<Observation> {
    let start = Instant::now();
    let job = Job {
        nonce: std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .parse()?,
        source: source.clone(),
        target: target.clone(),
    };
    let request = worker::encode(&job, bundle)?;
    let mut lease = process::OwnedChild(
        Command::new("timeout")
            .args([
                "540",
                "qrexec-client-vm",
                "dom0",
                "airlock.WorkerTrial+offline",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut control = BufReader::new(lease.0.stdout.take().context("missing lease stream")?);
    let mut line = String::new();
    control.by_ref().take(80).read_line(&mut line)?;
    let (name, instance) = destination(&line)?;
    let ready = Instant::now();
    // Release even when the direct RPC fails. No candidate can escape a failed teardown.
    let result = process::run_opaque(
        Command::new("qrexec-client-vm").args([name, &format!("airlock.Worker.Build+{instance}")]),
        Some(request),
        Duration::from_secs(300),
    );
    let finished = Instant::now();
    lease
        .0
        .stdin
        .take()
        .context("missing lease input")?
        .write_all(&[1])?;
    let mut ack = Vec::new();
    control.take(16).read_to_end(&mut ack)?;
    ensure!(
        ack == b"retired\n" && lease.0.wait()?.success(),
        "worker retirement failed"
    );
    let retired = Instant::now();
    let result = result?;
    ensure!(
        result.status.success(),
        "worker job failed ({})",
        result.status
    );
    let (candidate, nar) = response(&job, &instance, &result.stdout)?;
    Ok(Observation {
        candidate,
        nar_bytes: nar.len(),
        nar_sha256: format!("{digest:x}", digest = Sha256::digest(nar)),
        startup_ms: (ready - start).as_millis(),
        job_ms: (finished - ready).as_millis(),
        teardown_ms: (retired - finished).as_millis(),
        elapsed_ms: (retired - start).as_millis(),
    })
}

/// Compare fresh instances and identical application profiles without admission.
fn main() -> Result<()> {
    let trial = Trial::parse();
    let target = trial.target.parse()?;
    let source = SourceIdentity {
        revision: trial.revision,
        lock_hash: trial.lock_hash,
    };
    let mut bundle = Vec::new();
    File::open(trial.bundle)?
        .take(worker::BODY_LIMIT as u64 + 1)
        .read_to_end(&mut bundle)?;
    ensure!(
        !bundle.is_empty() && bundle.len() <= worker::BODY_LIMIT,
        "invalid trial bundle size"
    );
    let first = build(&source, &target, &bundle)?;
    let second = build(&source, &target, &bundle)?;
    ensure!(
        first.candidate.instance != second.candidate.instance
            && first.candidate.boot != second.candidate.boot,
        "worker was reused"
    );
    ensure!(
        first.candidate.applications == second.candidate.applications
            && first.nar_sha256 == second.nar_sha256,
        "different candidate profiles"
    );
    println!(
        "{observations}",
        observations = serde_json::to_string_pretty(&[first, second])?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise a plausible returned archive with stale or mismatched identities.
    #[test]
    fn bind_candidate_to_controller_request_and_registration() -> Result<()> {
        let instance: BootId = "00000000-0000-0000-0000-000000000001".parse()?;
        let candidate = Candidate {
            instance: instance.clone(),
            boot: "00000000-0000-0000-0000-000000000002".parse()?,
            job: Job {
                nonce: "00000000-0000-0000-0000-000000000003".parse()?,
                source: SourceIdentity {
                    revision: "a".repeat(40).parse()?,
                    lock_hash: "b".repeat(64).parse()?,
                },
                target: "usr-home".parse()?,
            },
            applications: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-airlock-applications-v1"
                .parse()?,
        };
        let bytes = worker::encode(&candidate, b"\x0d\0\0\0\0\0\0\0nix-archive-1")?;
        response(&candidate.job, &instance, &bytes)?;
        assert!(response(&candidate.job, &candidate.boot, &bytes).is_err());
        let mut stale = Job {
            nonce: instance.clone(),
            ..candidate.job.clone()
        };
        assert!(response(&stale, &instance, &bytes).is_err());
        stale = candidate.job.clone();
        stale.target = "usr-work".parse()?;
        assert!(response(&stale, &instance, &bytes).is_err());
        Ok(())
    }

    /// Fail closed on truncated, additional or non-disposable destinations.
    #[test]
    fn require_concrete_destination() {
        let id = "00000000-0000-0000-0000-000000000001";
        assert!(destination(&format!("disp32 {id}\n")).is_ok());
        for name in [
            "@dispvm",
            "dom0",
            "sys-ctrl",
            "disp",
            "disp1 2",
            "disp-1",
            "disp00000000000",
        ] {
            assert!(destination(&format!("{name} {id}\n")).is_err());
        }
        assert!(destination(&format!("disp32 {id}")).is_err());
        assert!(destination(&format!("disp32 {id} more\n")).is_err());
    }
}
