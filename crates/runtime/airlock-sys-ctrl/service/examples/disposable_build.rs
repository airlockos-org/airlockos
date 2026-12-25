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
    io::Read,
    path::PathBuf,
    process::Command,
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
    /// Complete wall time, including template creation and retirement.
    elapsed_ms: u128,
}

/// Verify the whole job binding before comparing any profile bytes.
fn response<'a>(job: &Job, bytes: &'a [u8]) -> Result<(Candidate, &'a [u8])> {
    // Only the registration prefix comes from dom0. The rest is opaque to it.
    let (prefix, message) = bytes
        .split_at_checked(37)
        .context("missing worker instance")?;
    let uuid: BootId = std::str::from_utf8(prefix)?
        .strip_suffix('\n')
        .context("invalid worker prefix")?
        .parse()?;
    let (candidate, nar) = worker::split::<Candidate>(message)?;
    ensure!(
        candidate.instance == uuid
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
    let result = process::run(
        Command::new("qrexec-client-vm").args(["dom0", "airlock.WorkerTrial+offline"]),
        Some(worker::encode(&job, bundle)?),
        Some(Duration::from_secs(540)),
    )?;
    ensure!(
        result.status.success(),
        "disposable job or retirement failed ({status})",
        status = result.status
    );
    let (candidate, nar) = response(&job, &result.stdout)?;
    Ok(Observation {
        candidate,
        nar_bytes: nar.len(),
        nar_sha256: format!("{digest:x}", digest = Sha256::digest(nar)),
        elapsed_ms: start.elapsed().as_millis(),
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
        let mut bytes = format!("{instance}\n").into_bytes();
        bytes.extend(worker::encode(
            &candidate,
            b"\x0d\0\0\0\0\0\0\0nix-archive-1",
        )?);
        response(&candidate.job, &bytes)?;
        let mut stale = Job {
            nonce: instance,
            ..candidate.job.clone()
        };
        assert!(response(&stale, &bytes).is_err());
        stale = candidate.job.clone();
        stale.target = "usr-work".parse()?;
        assert!(response(&stale, &bytes).is_err());
        bytes[0] = b'1';
        assert!(response(&candidate.job, &bytes).is_err());
        Ok(())
    }
}
