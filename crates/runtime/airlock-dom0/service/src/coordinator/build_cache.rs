//! A source approval permits publishing inputs of that exact completed build, never activation.
//! Existing verified review equality and publication gates carry the protected binding through
//! durable intent to pool effects. Nix's graph/validity results, hashing, locks and filesystem
//! acknowledgments are trusted adapters; this does not attest compiler output correctness.

use super::*;
use airlock_deployment_core::publication::{Event, Publication};
use airlock_nix_core::{
    build_cache::{
        BuildPreparation, BuildPublicationReceipt, PreparedBuild, PublicationSchema,
        PublishedBuild, Request, Tools,
    },
    identity::LockHash,
};
use std::fs::File;

mod journal;

mod retention;

pub(super) use retention::CacheMaintenance;

use journal::{Attempt, Journal, Stage};

/// Temporary Nix roots are owned by protected preparation records, never by the guest.
const METADATA_ROOTS: &str = "/nix/var/nix/gcroots/airlock-build-publications";

impl Coordinator {
    /// Classify the wire scope without granting authority; ReviewBinding equality is verified.
    pub(crate) fn build_binding(request: &Request) -> ReviewBinding {
        ReviewBinding {
            revision: request.revision.clone(),
            lock_hash: request.lock_hash.clone(),
            target: match &request.target {
                Some(target) => ReviewTarget::Guest {
                    target: target.clone(),
                },
                None => ReviewTarget::Machine { target: () },
            },
            extra: BTreeMap::new(),
        }
    }

    /// Bind reusable compiled inputs to protected review before any bulk bytes enter the pool.
    pub fn prepare_build_cache(&self) -> Result<BuildPreparation> {
        let request: Request = reviews::input(airlock_nix_core::runtime::process::LIMIT as u64)?;
        request.validate()?;
        let _guard = MachineLock::acquire(
            &self.state,
            "Build publication preparation",
            "Bind compilation inputs to the original reviewed build",
            MachineOperation::Admission,
        )?;
        self.ensure_no_pruning()?;
        let approval = self.approved_review(
            &request.review_authorization,
            &request.revision,
            &request.lock_hash,
        )?;
        ensure!(
            approval.binding == Self::build_binding(&request),
            "publication scope differs from review"
        );
        let fingerprint = request.fingerprint()?;
        let directory = self.state.join("build-publications");
        let path = directory.join(format!("{fingerprint}.json"));
        let previous: Option<Journal> = state::optional(&path)?;
        let approval_hash: LockHash = state::digest(&serde_json::to_value(&approval)?)?.parse()?;
        let boot_id = state::boot_id()?;
        if let Some(previous) = &previous {
            previous.check_request(&fingerprint)?;
            ensure!(
                previous.request == request,
                "build preparation identity conflict"
            );
            ensure!(
                !matches!(previous.stage, Stage::Retiring),
                "build preparation is retiring; finish retirement before preparing again"
            );
            if let Stage::Committed { receipt, .. } = &previous.stage
                && airlock_deployment_core::publication::completion_matches(
                    true,
                    previous.request_hash.as_str(),
                    fingerprint.as_str(),
                    previous.approval_hash.as_str(),
                    approval_hash.as_str(),
                    previous.boot_id.as_str(),
                    boot_id.as_str(),
                )
                && crate::store::completed_build_cache(&request, receipt)?
            {
                release_metadata_root(&fingerprint)?;
                let mut published = receipt.build_publication.clone();
                published.reused = Some(true);
                return Ok(BuildPreparation::Published(Box::new(published)));
            }
        }
        Tools {
            nix: "nix",
            nix_store: "nix-store",
        }
        .prepare(&request)?;
        // A direct Nix GC root retains the recipe itself and its references.
        // --realise on a .drv would instead request its compiled outputs in dom0.
        let roots = Path::new(METADATA_ROOTS);
        state::directory(&directory)?;
        state::directory(roots)?;
        retention::capacity(&directory, roots, &fingerprint)?;
        let pin = roots.join(fingerprint.as_str());
        if pin.is_symlink() {
            ensure!(
                fs::read_link(&pin)? == Path::new(request.derivation.as_str()),
                "build metadata root differs"
            );
        } else {
            std::os::unix::fs::symlink(request.derivation.as_str(), &pin)?;
        }
        File::open(roots)?.sync_all()?;
        let record = Journal {
            schema: PublicationSchema::V1,
            request,
            request_hash: fingerprint,
            approval_hash,
            boot_id,
            metadata_root: pin,
            stage: Stage::Prepared,
            previous_progress: previous.and_then(|journal| journal.stage.into_progress()),
        };
        state::save(&path, &record)?;
        Ok(BuildPreparation::Pending(PreparedBuild::new(
            record.request_hash,
            record.request.result,
        )))
    }

    /// Receive directly into the shared pool, then reconcile additive successors under fresh approval.
    pub fn receive_build_cache(
        &self,
        token: &LockHash,
        caller: &str,
    ) -> Result<BuildPublicationReceipt> {
        ensure!(caller == "sys-ctrl", "build publication requires sys-ctrl");
        let _guard = MachineLock::acquire(
            &self.state,
            "Build publication",
            "Admit reviewed compilation inputs without activating software",
            MachineOperation::Admission,
        )?;
        self.ensure_no_pruning()?;
        let journal = self
            .state
            .join("build-publications")
            .join(format!("{token}.json"));
        state::trusted(&journal)?;
        let mut record: Journal = state::read(&journal)?;
        ensure!(
            !matches!(record.stage, Stage::Retiring),
            "build preparation is retiring; prepare the approved build again"
        );
        record.check_request(token)?;
        ensure!(
            record.boot_id == state::boot_id()?,
            "build preparation is stale"
        );
        let request = &record.request;
        let approval = self.approved_review(
            &request.review_authorization,
            &request.revision,
            &request.lock_hash,
        )?;
        ensure!(
            approval.binding == Self::build_binding(request)
                && record.approval_hash.as_str()
                    == state::digest(&serde_json::to_value(&approval)?)?,
            "protected source approval changed before build admission"
        );
        Tools {
            nix: "nix",
            nix_store: "nix-store",
        }
        .prepare(request)?;
        let attempt = format!(
            "{boot}:{pid}:{time}",
            boot = state::boot_id()?,
            pid = std::process::id(),
            time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        );
        #[derive(serde::Serialize)]
        struct PublicationBinding<'a> {
            // Exact request held in the publication journal.
            request: &'a Request,
            // Complete protected approval checked before receiving.
            approval: &'a ApprovalRecord,
        }

        let binding: LockHash = state::digest_record(&PublicationBinding {
            request,
            approval: &approval,
        })?
        .parse()?;
        let mut gate = Publication::new(attempt.clone(), binding.to_string());
        let active = Attempt {
            attempt: attempt.clone(),
            binding: binding.clone(),
            progress: Default::default(),
        };
        record.stage = Stage::Receiving { active };
        state::save(&journal, &record)?;
        gate.advance(Event::IntentSaved);
        let Stage::Receiving { active } = record.stage else {
            bail!("publication intent was not saved");
        };
        record.stage = Stage::Authorized { active };
        state::save(&journal, &record)?;
        gate.advance(Event::ApprovalSaved);
        ensure!(
            gate.begin(&attempt, binding.as_str()),
            "publication intent was not acknowledged"
        );
        let _recording = self.progress(&format!(
            "build-{review}",
            review = request.review_authorization
        ));
        // Keep the immutable transfer request separate from the journal updates saved by the callback.
        let transfer_request = record.request.clone();
        let received = crate::store::receive_build_cache(
            crate::rpc::publication_input,
            &transfer_request,
            &gate,
            &attempt,
            binding.as_str(),
            |observation| {
                let Stage::Authorized { active } = &mut record.stage else {
                    bail!("publication attempt is not authorized");
                };
                active.progress.record(observation);
                state::save(&journal, &record)
            },
        );
        let Stage::Authorized { active } = record.stage else {
            bail!("publication attempt lost its authorization");
        };
        match received {
            Ok((admission, views)) => {
                gate.advance(Event::Verified);
                let receipt = BuildPublicationReceipt {
                    admission,
                    build_publication: PublishedBuild::new(
                        token.clone(),
                        record.request.result.clone(),
                        views,
                    ),
                };
                record.stage = Stage::Committed {
                    active,
                    receipt: Box::new(receipt),
                };
                state::save(&journal, &record)?;
                // Committed pool generations now retain the source and recipe objects.
                release_metadata_root(token)?;
                let Stage::Committed { receipt, .. } = record.stage else {
                    bail!("publication receipt was not committed");
                };
                Ok(*receipt)
            }
            Err(error) => {
                gate.advance(Event::Interrupted);
                record.stage = Stage::Interrupted {
                    active,
                    error: format!("{error:#}"),
                };
                state::save(&journal, &record)?;
                Err(error
                    .context("admission/publication may be partial; retry the same approved build"))
            }
        }
    }
}

/// A committed pool receipt owns these objects before temporary host roots are
/// released. Retry also closes the crash window between receipt and root removal.
fn release_metadata_root(token: &LockHash) -> Result<()> {
    let roots = Path::new(METADATA_ROOTS);
    if !roots.try_exists()? {
        return Ok(());
    }
    match fs::remove_file(roots.join(token.as_str())) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    File::open(roots)?.sync_all()?;
    Ok(())
}
