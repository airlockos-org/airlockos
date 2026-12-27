//! Check frozen build inputs against dom0's negotiated identities before sending payload bytes.
//! Input-addressed rebuilds can differ even at the same store path.

#[cfg(test)]
mod tests;

use super::{Object, Source, StorePath, progress, tree_hash};
use crate::identity::TreeHash;
use anyhow::{Context, Result, ensure};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering::Relaxed},
        mpsc::sync_channel,
    },
    thread,
};

// Match the two controller vCPUs. Each reader needs a private hashing buffer.
const READERS: usize = 2;

pub(super) fn verify(
    source: &Source,
    objects: &[Object],
    reused: &BTreeMap<StorePath, TreeHash>,
) -> Result<()> {
    let mut jobs: Vec<_> = objects
        .iter()
        .filter_map(|object| {
            let id = &object.identity;
            reused.get(&id.path).map(|expected| (id, expected))
        })
        .collect();
    ensure!(jobs.len() == reused.len(), "incomplete reuse inventory");

    // NAR size only affects scheduling. The wire order and every digest stay unchanged.
    jobs.sort_unstable_by_key(|(id, _)| Reverse(id.nar_size));

    let mut stage = progress::Span::start("checking_reused_build_objects");
    let next = AtomicUsize::new(0);
    thread::scope(|scope| -> Result<()> {
        // Only the request owner can record progress. Rendezvous before each read
        // also stops dispatch when the receiver drops after the first failure.
        let (events, receiver) = sync_channel(0);
        let mut workers = Vec::with_capacity(READERS);
        for reader in 0..READERS.min(jobs.len()) {
            let events = events.clone();
            let jobs = &jobs;
            let next = &next;
            // The existing file hasher uses a 1 MiB stack buffer. Keep room for tree traversal.
            let worker = thread::Builder::new()
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    while let Some(&(id, expected)) = jobs.get(next.fetch_add(1, Relaxed)) {
                        if events.send(Event::Started(reader, &id.path)).is_err() {
                            break;
                        }
                        let result = check(source, &id.path, expected);
                        if events.send(Event::Finished(reader, result)).is_err() {
                            break;
                        }
                    }
                })?;
            workers.push(worker);
        }
        drop(events);

        let result = record(receiver, &mut stage, jobs.len() as u64);
        for worker in workers {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("build object reader panicked"))?;
        }
        result
    })?;
    stage.complete();
    Ok(())
}

enum Event<'a> {
    Started(
        // Reader slot, with at most one active object.
        usize,
        // Logical name used for the request owner's progress record.
        &'a StorePath,
    ),
    Finished(
        // Reader slot whose active check finished.
        usize,
        // Only successful comparisons count toward the verified total.
        Result<()>,
    ),
}

/// Dropping the receiver on failure releases both readers before the owner joins them.
fn record(
    events: std::sync::mpsc::Receiver<Event<'_>>,
    stage: &mut progress::Span,
    total: u64,
) -> Result<()> {
    let mut metrics = progress::Metrics::default();
    metrics.objects_total = Some(total);
    metrics.objects_completed = Some(0);
    stage.update(metrics.clone());

    let mut active = [const { None }; READERS];
    let mut completed = 0;
    for event in events {
        match event {
            Event::Started(reader, path) => {
                let mut span = progress::Span::start("checking_reused_build_object");
                span.object(path.as_str());
                active[reader] = Some(span);
            }
            Event::Finished(reader, result) => {
                result?;
                active[reader]
                    .take()
                    .context("untracked reuse check")?
                    .complete();
                completed += 1;
                metrics.objects_completed = Some(completed);
                stage.update(metrics.clone());
            }
        }
    }
    ensure!(completed == total, "incomplete reuse verification");
    Ok(())
}

fn check(source: &Source, path: &StorePath, expected: &TreeHash) -> Result<()> {
    let actual = tree_hash(&source.physical(path.as_str())?)
        .with_context(|| format!("checking frozen build object {path}"))?;
    ensure!(
        actual == expected.as_str(),
        "pool object differs from the frozen build: {path}"
    );
    Ok(())
}
