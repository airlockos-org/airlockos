//! Only the controller sees both channels. Dom0 issues a single concrete
//! destination, and the guest receives only reviewed source and build parameters.
//!
//! The worker has normal outbound access. Treat everything sent here or
//! mounted in its read-only store as visible to the network. Keep credentials
//! and approval records on the controller. We trust the builder for the
//! contents of its output. Measuring archives against its own inventory
//! checks transfer integrity and cannot prove how the output was built.
mod cache;

use super::{Grant, OperationLock, ReleaseProfile, StorePath, records};
use airlock_nix_core::{
    artifact::{read_message, write_message},
    runtime::{
        process::OwnedChild,
        protocol::worker::{Candidate, Destination, Inventory, Job, LEASE_SECONDS, Lease},
    },
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    process::{Command, Stdio},
};

/// Give each duplex channel an independent wall-clock limit, including blocked I/O.
fn channel(target: &str, service: &str, seconds: u64) -> Result<OwnedChild> {
    Ok(OwnedChild(
        Command::new("timeout")
            .args([
                "--kill-after=10",
                &seconds.to_string(),
                "qrexec-client-vm",
                target,
                service,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    ))
}

/// No approval or journal identifiers enter the disposable.
fn receive(destination: &Destination, job: Job, source: File) -> Result<cache::Verified> {
    let service = format!("airlock.Worker.Build+{id}", id = destination.instance);
    let mut worker = channel(&destination.name, &service, LEASE_SECONDS - 60)?;
    let mut send = worker.0.stdin.take().context("worker input")?;
    let mut recv = BufReader::new(worker.0.stdout.take().context("worker output")?);
    write_message(&mut send, &job)?;
    let copied = io::copy(&mut source.take(job.header.archive_bytes + 1), &mut send)?;
    ensure!(copied == job.header.archive_bytes, "source length changed");
    send.flush()?;
    let offer: Candidate =
        read_message(&mut recv).context("worker failed before returning build metadata")?;
    ensure!(
        offer.instance == destination.instance && offer.job == job,
        "worker returned a different job"
    );
    let inventory: Inventory = read_message(&mut recv)?;
    let pending = cache::Pending::new(offer, inventory)?;
    write_message(&mut send, &pending.missing())?;
    drop(send);
    let verified = pending.receive(&mut recv)?;
    ensure!(
        recv.read(&mut [0])? == 0 && worker.0.wait()?.success(),
        "incomplete worker transfer"
    );
    Ok(verified)
}

/// Close even a failed operation. Never admit any result until retirement is acknowledged.
fn transaction(grant: &Grant, lock: &OperationLock, profile: ReleaseProfile) -> Result<StorePath> {
    grant.check(lock)?;
    let header = grant.header().clone();
    header.candidate()?;
    let root = records::root()?;
    cache::reclaim(&root)?;
    let source = File::open(root.join(format!(
        "source-{revision}.tar.gz",
        revision = header.revision
    )))?;
    ensure!(
        source.metadata()?.len() == header.archive_bytes,
        "missing reviewed source bytes"
    );
    let job = Job {
        nonce: fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .parse()?,
        header: header.clone(),
        profile,
    };
    let mut lease = channel("dom0", "airlock.Ctrl.Worker", LEASE_SECONDS + 600)?;
    let mut send = lease.0.stdin.take().context("lease input")?;
    let mut recv = BufReader::new(lease.0.stdout.take().context("lease output")?);
    write_message(
        &mut send,
        &Lease {
            approval: grant.id().clone(),
            header,
        },
    )?;
    let destination: Destination =
        read_message(&mut recv).context("dom0 did not grant a worker")?;
    Destination::check_name(&destination.name)?;
    let result = receive(&destination, job, source);
    write_message(&mut send, &destination)?;
    drop(send);
    let ack: String = read_message(&mut recv)?;
    ensure!(
        ack == "retired" && recv.read(&mut [0])? == 0 && lease.0.wait()?.success(),
        "worker retirement not confirmed"
    );
    let verified = result?;
    grant.check(lock)?;
    let path = verified.import()?;
    grant.check(lock)?;
    Ok(path)
}

pub(super) fn build(
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
) -> crate::Result<StorePath> {
    transaction(grant, lock, profile)
        .map_err(|e| crate::Error::Message(format!("disposable build failed: {e:#}")))
}
