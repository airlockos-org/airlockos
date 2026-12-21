//! A host boot restores its own release, journal and guest-generation snapshot.
//! All evidence is checked before publication. Stage one always replays these writes
//! before handing control to runtime coordination; partial publication never attests completion.
//! A checked deployment syncs an inactive binding, then the journal containing its digest,
//! then the active binding, and finally the loader default. Stage one reads the binding for
//! the dom0 it actually booted. A cut during repair leaves either the same intent or the
//! repaired journal. This assumes atomic replacement and ordered fsync on the pool and ESP,
//! a retained bootable baseline, firmware loading either retained entry, pool/machine exclusion,
//! faithful decoding and collision-resistant SHA-256.

use crate::store::HostReceiptExt;

use super::{HostReceipt, fs::*, host, records};
use crate::{
    model::{Phase, Record, ReleaseFingerprint, Selection},
    state,
};
use airlock_deployment_core::host::boot::{self, Effect, Restoration, RestoreRequest};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
};

mod wire;

use serde::{Deserialize, Serialize};
use wire::{BootBinding, Generations};

/// The exact snapshot returned by the storage helper after the durable binding write.
#[derive(Serialize, Deserialize)]
pub(crate) struct PublishedHostBinding {
    // Existing CLI response field identifying the host.
    bound: crate::model::StorePath,
    // Same value written to the generation’s pending binding.
    binding: BootBinding,
}

impl PublishedHostBinding {
    /// Check the saved host, transaction, release fingerprint and every pinned guest.
    pub(crate) fn confirm(
        self,
        request: airlock_deployment_core::host::BindingRequest<'_>,
    ) -> Result<airlock_deployment_core::host::BoundBoot<'_>> {
        let digest = state::digest_record(&self.binding)?;
        let BootBinding::Current {
            system,
            generation,
            host_record,
            selection,
            release_fingerprint,
            staged,
        } = self.binding;
        ensure!(self.bound == system, "binding response names another host");
        let selection = selection.context("saved boot binding has no deployment")?;
        let target = crate::model::deployment_target(
            &selection.release,
            &release_fingerprint.context("saved boot binding has no release fingerprint")?,
        )?;
        let host = airlock_deployment_core::host::Observation {
            system: system.to_string(),
            generation: generation.to_string(),
            record: host_record.to_string(),
        };
        let guests = staged
            .into_iter()
            .map(|(name, generation)| (name.to_string(), generation.get()))
            .collect::<Vec<_>>();
        request
            .saved(
                &host,
                selection.transaction.as_str(),
                &target,
                &guests,
                digest,
            )
            .context("saved host or guest generations differ from verified deployment")
    }
}

/// A host's positive generation selects its binding, never a field from that binding itself.
fn binding_path(storage: &Path, receipt: &HostReceipt) -> PathBuf {
    storage
        .join("generations")
        .join(receipt.generation.to_string())
        .join("machine.json")
}

/// Map a protected logical release into this root without allowing a symlink escape.
fn release_path(machine: &Path, logical_machine: &Path, selection: &Selection) -> Result<PathBuf> {
    let relative = selection.release.as_path().strip_prefix(logical_machine)?;
    ensure!(
        !relative.as_os_str().is_empty(),
        "boot release is not a candidate"
    );
    let release = machine.join(relative);
    let canonical_machine = fs::canonicalize(machine)?;
    let canonical_release = fs::canonicalize(&release)?;
    ensure!(
        canonical_release.starts_with(&canonical_machine) && canonical_release == release,
        "boot release escapes its machine state"
    );
    Ok(release)
}

/// Load a complete release plus the independently addressed journal and staged map.
fn evidence(
    machine: &Path,
    logical_machine: &Path,
    selection: &Selection,
) -> Result<(boot::Release, Generations)> {
    let release = state::Release::load(&release_path(machine, logical_machine, selection)?)?;
    let staged: Generations = state::read(&release.path.join("staged.json"))?;
    let status: wire::JournalEvidence = state::read(
        &machine
            .join("transactions")
            .join(selection.transaction.as_str())
            .join("status.json"),
    )?;

    let fingerprint = release.fingerprint();
    Ok((
        boot::Release {
            path: selection.release.to_string(),
            host: release.manifest.host.to_string(),
            profile: release.manifest.profile.to_string(),
            fingerprint: fingerprint.to_string(),
            declared: wire::guests(&release.manifest.staged_generations)?,
            staged: wire::guests(&staged)?,
            status: status.checked(fingerprint)?,
        },
        staged,
    ))
}

/// Candidate binding may precede final status; a baseline checkpoint must already be restorable.
enum Publication {
    /// Direct administrative save of an already restorable deployment or image.
    Committed,
    /// A checked deployment stages the binding without replacing a bootable snapshot.
    Pending,
    /// Preserve the running host's completed baseline, never an interrupted selection.
    Checkpoint,
}

pub(super) fn save(
    root: &Path,
    storage: &Path,
    machine: &Path,
    checked: &super::ValidatedHost,
    pending: bool,
) -> Result<PublishedHostBinding> {
    let binding = publish_snapshot(
        root,
        storage,
        machine,
        checked.receipt(),
        if pending {
            Publication::Pending
        } else {
            Publication::Committed
        },
    )?
    .context("candidate binding was not saved")?;
    Ok(PublishedHostBinding {
        bound: checked.receipt().system.clone(),
        binding,
    })
}

pub(super) enum Checkpoint {
    Bound,
    Unchanged,
}

/// Preserve an existing boot binding when the running host has an unfinished live selection.
pub(super) fn checkpoint(
    root: &Path,
    storage: &Path,
    machine: &Path,
    checked: &super::ValidatedHost,
) -> Result<Checkpoint> {
    let receipt = checked.receipt();
    if publish_snapshot(root, storage, machine, receipt, Publication::Checkpoint)?.is_some() {
        return Ok(Checkpoint::Bound);
    }
    require_baseline(storage, machine, receipt)?;
    Ok(Checkpoint::Unchanged)
}

/// An unchanged checkpoint still has to boot once the live deployment files start changing.
fn require_baseline(storage: &Path, machine: &Path, receipt: &HostReceipt) -> Result<()> {
    let binding: BootBinding = state::read(&binding_path(storage, receipt))?;
    let release = bound_release(machine, &binding)?;
    ensure!(
        Restoration::reconcile(
            &binding.verified()?,
            &receipt.observation()?,
            release.as_ref()
        )
        .is_some(),
        "running dom0 has no restorable deployment checkpoint"
    );
    Ok(())
}

/// Load only the history and release selected by the saved generation, rooted at this machine.
fn bound_release(machine: &Path, binding: &BootBinding) -> Result<Option<boot::Release>> {
    binding
        .selection()
        .map(|selection| {
            evidence(machine, Path::new(host::MACHINE), selection).map(|(release, _)| release)
        })
        .transpose()
}

/// Capture one typed host identity; only the candidate path can snapshot the precommit phase.
fn publish_snapshot(
    root: &Path,
    storage: &Path,
    machine: &Path,
    receipt: &HostReceipt,
    publication: Publication,
) -> Result<Option<BootBinding>> {
    let boot = receipt.observation()?;
    let selection: Option<Selection> = state::optional(&machine.join("selection.json"))?;
    let (release, staged) = if let Some(selection) = &selection {
        // A live selection for another host cannot replace the running host's fallback.
        if matches!(publication, Publication::Checkpoint) {
            let manifest: crate::model::Manifest =
                read(&selection.release.as_path().join("release.json"))?;
            if manifest.host != receipt.system {
                return Ok(None);
            }
        }
        let (evidence, staged) = evidence(machine, machine, selection)?;
        (Some(evidence), staged)
    } else {
        let mut staged = Generations::new();
        for directory in children(&root.join("domains"))? {
            let name = directory
                .file_name()
                .and_then(|s| s.to_str())
                .context("invalid domain directory")?;
            if let Some(domain) = name.strip_suffix("-runtime-store")
                && let Some(generation) = records::current(root, name)?
            {
                staged.insert(domain.parse()?, generation.to_string().parse()?);
            }
        }
        (None, staged)
    };
    let fingerprint: Option<ReleaseFingerprint> = release
        .as_ref()
        .map(|r| r.fingerprint.parse())
        .transpose()?;
    let binding = BootBinding::Current {
        system: receipt.system.clone(),
        generation: receipt.generation,
        host_record: receipt.binding()?,
        selection,
        release_fingerprint: fingerprint,
        staged,
    };
    let checked = binding.verified()?;
    if matches!(publication, Publication::Pending) {
        ensure!(
            boot::snapshot(&checked, &boot, release.as_ref()),
            "inconsistent machine boot snapshot"
        );
    } else if Restoration::reconcile(&checked, &boot, release.as_ref()).is_none() {
        ensure!(
            matches!(publication, Publication::Checkpoint),
            "an unfinished deployment requires a pending boot binding"
        );
        return Ok(None);
    }

    let path = binding_path(storage, receipt);
    let path = if matches!(publication, Publication::Pending) {
        path.with_file_name("machine.pending.json")
    } else {
        path
    };
    write(&path, &binding, 0o600)?;
    Ok(Some(binding))
}

/// Under the pool lock, publish only the acknowledged pending snapshot whose journal is armed.
/// Replacing machine.json is the commit point when both releases reuse the same dom0 generation.
pub(super) fn promote(
    storage: &Path,
    machine: &Path,
    receipt: &HostReceipt,
    expected: &airlock_nix_core::identity::LockHash,
) -> Result<String> {
    let active = binding_path(storage, receipt);
    let pending: BootBinding = state::read(&active.with_file_name("machine.pending.json"))?;
    let checked = pending.verified()?;
    let selection = pending
        .selection()
        .context("pending binding has no deployment")?;
    let (mut release, _) = evidence(machine, Path::new(host::MACHINE), selection)?;
    let boot = receipt.observation()?;
    let switch = boot::PendingSwitch::check(&checked, &boot, &release, expected.as_str())
        .context("pending boot binding differs from the verified selection intent")?;
    let repaired = wire::rebooted(&release, &receipt.system)?;
    ensure!(
        boot::finish_selection(&checked, &boot, &mut release, repaired),
        "candidate would have no restorable journal"
    );
    if let Some(previous) = state::optional::<BootBinding>(&active)? {
        ensure!(
            airlock_deployment_core::host::same_observation(&previous.verified()?.host, &boot),
            "dom0 generation already belongs to a different boot receipt"
        );
    }
    write(&active, &pending, 0o600)?;
    let published: BootBinding = state::read(&active)?;
    let target = switch
        .published(&state::digest_record(&published)?)
        .context("active boot binding differs after publication")?;
    Ok(target.to_owned())
}

pub(super) fn restore(sysroot: &Path, checked: &super::ValidatedHost) -> Result<()> {
    restore_with(sysroot, checked.receipt(), |_| Ok(()))
}

/// Adopt the existing journal before a boot can replace its projection. Keep the
/// complete wire document so older installations retain extension fields too.
fn preserve_deployment(machine: &Path) -> Result<Option<Record>> {
    let intent = machine.join(crate::coordinator::DEPLOYMENT_INTENT);
    let saved: Option<Record> = state::optional(&intent)?;
    let Some(document) = state::optional::<serde_json::Value>(&machine.join("latest.json"))? else {
        return Ok(saved);
    };
    let record: Record = serde_json::from_value(document.clone())?;
    if let Some(previous) = &saved {
        if previous.intent.id == record.intent.id {
            crate::coordinator::Coordinator::same_intent(previous, &record)?;
        }
        if previous.progress.phase != Phase::Complete || record.progress.phase == Phase::Complete {
            return Ok(saved);
        }
    }
    let history = machine
        .join("transactions")
        .join(record.intent.id.as_str())
        .join("status.json");
    if let Some(copy) = state::optional(&history)? {
        crate::coordinator::Coordinator::same_intent(&record, &copy)?;
    }
    write(&intent, &document, 0o600)?;
    Ok(Some(record))
}

/// Boot restoration can stop between durable writes or while the controller link awaits sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreBoundary {
    /// Number of durable writes completed, starting at zero before publication.
    Completed(usize),
    /// Readers see the new controller, but its directory has not been synced yet.
    ControllerRenamed,
}

/// Production supplies a no-op. Tests replay the same loop after each interruption.
fn restore_with(
    sysroot: &Path,
    receipt: &HostReceipt,
    mut boundary: impl FnMut(RestoreBoundary) -> Result<()>,
) -> Result<()> {
    let storage = sysroot.join(host::HOST.trim_start_matches('/'));
    let machine = sysroot.join(host::MACHINE.trim_start_matches('/'));
    let boot = receipt.observation()?;
    let path = binding_path(&storage, receipt);
    let Some(binding) = state::optional::<BootBinding>(&path)? else {
        ensure!(
            receipt.generation.get() == 1
                && state::optional::<Selection>(&machine.join("selection.json"))?.is_none()
                && state::optional::<Generations>(&storage.join("boot-staged.json"))?.is_none(),
            "host generation has no machine boot binding"
        );
        if let Some(record) = preserve_deployment(&machine)? {
            let baseline = state::Release::load(&machine.join("baseline"))?;
            let image = Path::new(host::MACHINE).join("baseline");
            let phase = if record.progress.phase == Phase::Failed {
                record.progress.details.failed_phase
            } else {
                Some(record.progress.phase)
            };
            ensure!(
                matches!(
                    phase,
                    Some(Phase::Preflight | Phase::Staging | Phase::HostBootPreparation)
                ) && baseline.manifest.host == receipt.system
                    && ((record.intent.previous.as_path() == image
                        && record.intent.previous_fingerprint == *baseline.fingerprint())
                        || (record.intent.release.as_path() == image
                            && record.intent.release_fingerprint == *baseline.fingerprint())),
                "unbound initial dom0 differs from the deployment baseline"
            );
            publish(&machine.join("latest.json"), None)?;
        }
        // Initial images may precede machine transactions. No restoration authority is created.
        return Ok(());
    };
    let mut release = bound_release(&machine, &binding)?;
    let checked = binding.verified()?;
    boundary(RestoreBoundary::Completed(0))?;
    let mut completed = 0;
    if let Some(release) = release.as_mut()
        && matches!(release.status.phase, boot::Phase::Selecting)
    {
        // Booting this exact snapshot is the observation needed after a lost select reply.
        // Preserve extension fields and leave generation verification to the fresh guest probes.
        let repaired = wire::rebooted(release, &receipt.system)?;
        ensure!(
            boot::finish_selection(&checked, &boot, release, repaired),
            "booted selection has no matching verified intent"
        );
        let pool = sysroot.join(host::POOL.trim_start_matches('/'));
        write(&pool.join("host/selected.json"), receipt, 0o644)?;
        boundary(RestoreBoundary::Completed(1))?;
        let status = machine
            .join("transactions")
            .join(&release.status.attempt)
            .join("status.json");
        atomic(&status, release.status.document.as_bytes(), 0o600)?;
        boundary(RestoreBoundary::Completed(2))?;
        completed = 2;
    }
    let mut plan = Restoration::reconcile(&checked, &boot, release.as_ref())
        .context("inconsistent or incomplete machine boot binding; use independent recovery")?;

    mkdir_all(&machine)?;
    preserve_deployment(&machine)?;
    while let Some(effect) = plan.next_effect() {
        apply(&machine, &storage, effect, || {
            boundary(RestoreBoundary::ControllerRenamed).map_err(std::io::Error::other)
        })?;
        completed += 1;
        boundary(RestoreBoundary::Completed(completed))?;
    }
    Ok(())
}

/// Publish only payloads chosen by the verified restoration plan. Errors stop stage one.
/// Successful replay overwrites the same documents and link; it never copies private guest data.
fn apply(
    machine: &Path,
    storage: &Path,
    request: RestoreRequest,
    before_controller_sync: impl FnOnce() -> std::io::Result<()>,
) -> Result<()> {
    match request.into_effect() {
        Effect::Selection(document) => publish(&machine.join("selection.json"), document),
        Effect::Latest(document) => publish(&machine.join("latest.json"), document),
        Effect::Guests(document) => publish(&storage.join("boot-staged.json"), Some(document)),
        Effect::Controller(system) => {
            let target = Path::new(&system).join("sw/bin/airlock-dom0-service");
            airlock_fs::replace_symlink_with(
                &machine.join("controller"),
                &target,
                airlock_fs::ParentSymlinks::Reject,
                || Ok::<(), std::io::Error>(()),
                before_controller_sync,
            )?;
            Ok(())
        }
    }
}

/// Both creation and removal are durable before the next publication is requested.
fn publish(path: &Path, document: Option<String>) -> Result<()> {
    if let Some(document) = document {
        atomic(path, format!("{document}\n").as_bytes(), 0o644)
    } else {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        sync_dir(path.parent().context("publication has no parent")?)
    }
}

#[cfg(test)]
mod tests;
