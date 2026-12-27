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
        protocol::worker::{
            Candidate, Destination, Granted, Inventory, Job, LEASE_SECONDS, Lease, RetainedRoot,
        },
    },
};
use airlock_nix_core::{
    identity::{GuestName, SourceIdentity},
    runtime::{progress, protocol::Header},
    state::StateStore,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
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
fn transaction(
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
) -> Result<(cache::Imported, Option<RetainedRoot>)> {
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
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .parse()?;
    let mut lease = channel("dom0", "airlock.Ctrl.Worker", LEASE_SECONDS + 600)?;
    let mut send = lease.0.stdin.take().context("lease input")?;
    let mut recv = BufReader::new(lease.0.stdout.take().context("lease output")?);
    write_message(
        &mut send,
        &Lease {
            approval: grant.id().clone(),
            header: header.clone(),
        },
    )?;
    let Granted {
        destination,
        retained,
    } = read_message(&mut recv).context("dom0 did not grant a worker")?;
    Destination::check_name(&destination.name)?;
    ensure!(
        retained
            .as_ref()
            .is_none_or(|root| Some(&root.domain) == header.target.as_ref()),
        "retained disk target changed"
    );
    let job = Job {
        nonce,
        header,
        profile,
        retained: retained.clone(),
    };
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
    let path = progress::phase("importing_worker_objects", || verified.import())?;
    grant.check(lock)?;
    Ok((path, retained))
}

/// One replaceable entry per guest. Store no decisions, lease credentials or
/// admission receipts. Preparing and applying the same source share build work.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestResult {
    // The original reviewed Git and lock identities.
    source: SourceIdentity,
    // Distinguishes hardware from the nested lab.
    profile: ReleaseProfile,
    // Guest selected by the approved submission.
    target: GuestName,
    // Local registration evidence collected after confirmed worker retirement.
    imported: cache::Imported,
    // Only the dom0 lease response can populate the retained root for a store-only result.
    retained: Option<RetainedRoot>,
}

impl GuestResult {
    fn matches(&self, header: &Header, profile: ReleaseProfile) -> bool {
        !header.action.is_machine()
            && header.target.as_ref() == Some(&self.target)
            && header.source() == self.source
            && profile == self.profile
    }
}

pub(super) fn guest(
    store: &StateStore,
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
    target: &GuestName,
) -> crate::Result<(StorePath, Option<RetainedRoot>)> {
    grant.check(lock)?;
    let header = grant.header();
    header.candidate()?;
    crate::require(
        header.target.as_ref() == Some(target),
        "guest build target changed",
    )?;
    let key = format!("verified-guest-v2-{target}");
    if records::record_path(&key)?.try_exists()? {
        let saved: GuestResult = records::read_owned(&key)?;
        if saved.matches(header, profile)
            && progress::phase("checking_guest_result", || saved.imported.available())
                .map_err(failure)?
        {
            grant.check(lock)?;
            return Ok((saved.imported.result, saved.retained));
        }
    }
    let (imported, retained) = transaction(grant, lock, profile).map_err(failure)?;
    let saved = GuestResult {
        source: header.source(),
        target: target.clone(),
        profile,
        imported,
        retained,
    };
    records::save(store, &key, &saved)?;
    Ok((saved.imported.result, saved.retained))
}

fn failure(error: anyhow::Error) -> crate::Error {
    crate::Error::Message(format!("disposable build failed: {error:#}"))
}

pub(super) fn build(
    grant: &Grant,
    lock: &OperationLock,
    profile: ReleaseProfile,
) -> crate::Result<StorePath> {
    transaction(grant, lock, profile)
        .map(|(imported, _)| imported.result)
        .map_err(failure)
}
