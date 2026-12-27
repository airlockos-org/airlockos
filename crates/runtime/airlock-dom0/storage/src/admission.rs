//! Local verification and the transfer protocol supply one complete closure.
//! Only this module reserves a generation, installs its objects, builds the
//! canonical view and publishes a manifest under the caller's pool lock.

use super::{
    fs::*,
    progress,
    records::{
        self,
        manifest::{
            GenerationDetails, GenerationKernel, GenerationManifest, GenerationRoot, Retention,
        },
    },
    segments::{self, ObjectAdmission, ReceivedFragment},
    views,
};
use airlock_deployment_core::storage::generation::Plan;
use airlock_machine_core::model::{GenerationApproval, GenerationProvenance, VerificationReport};
use airlock_nix_core::{
    artifact::RootDescriptor, configuration::CheckOutcome, identity::GenerationId,
    runtime::progress as transfer, store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

/// Closure identity and evidence supplied by an authenticated admission source.
pub(super) struct Validated<'a> {
    /// Domain or administrative pool namespace.
    pub(super) domain: &'a str,
    /// Exact store root included in the closure.
    pub(super) system: StorePath,
    /// Sorted, distinct members of the complete closure.
    pub(super) paths: Vec<String>,
    /// Logical boot source included in the closure hash.
    pub(super) root_source: &'a str,
    /// Installed sparse disk if the generation has a root.
    pub(super) artifact: Option<RootDescriptor>,
    /// Kernel identity included in the closure hash.
    pub(super) kernel: &'a str,
    /// Reviewed closure source recorded in the view.
    pub(super) source: &'a str,
    /// Approval attached to this exact publication.
    pub(super) approval: GenerationApproval,
    /// Verification observations made before reservation.
    pub(super) verification: VerificationReport<CheckOutcome>,
    /// Segment rollover bound set by the receiving pool.
    pub(super) target: u64,
    /// Previously authenticated index for incremental view construction.
    pub(super) previous_index: Option<&'a views::ViewBinding>,
    /// Guest metadata volume address.
    pub(super) device: &'a str,
    /// Guest data volume address.
    pub(super) blob_device: &'a str,
    /// Immutable store location in the guest.
    pub(super) mountpoint: &'a str,
    /// Exact Nix registration required before this generation commits.
    pub(super) registration: Option<&'a str>,
    /// Source-specific backing and permissions.
    pub(super) origin: Origin<'a>,
}

/// Local incremental admission reuses checked object records. Transfers move
/// whole staged segments and can only create retained, inactive generations.
pub(super) enum Origin<'a> {
    /// Verified local source tree and any incremental cache hits.
    Local {
        /// Boot choices to resume if the host writer is interrupted.
        boot: Option<&'a super::host::BootPlan>,
        /// Directory containing the verified local package tree.
        physical: &'a Path,
        /// Local authorization to switch after commitment.
        activate: bool,
        /// Explicit pin requested by the local caller.
        retain: bool,
        /// Previously admitted records excluded from incremental verification.
        cached: BTreeMap<String, ObjectAdmission>,
    },
    /// Complete validated transfer, including objects pinned during negotiation.
    Transfer {
        /// Staged segments grouped by their physical backing.
        groups: BTreeMap<&'a Path, Vec<ReceivedFragment<'a>>>,
        /// Previously published objects matched by tree identity.
        existing: BTreeSet<String>,
        /// Untrusted cache claims bound to newly transferred application objects.
        binaries: Vec<crate::worker::binaries::Binary>,
        /// Reviewed source revision and transfer schema.
        provenance: GenerationProvenance,
    },
}

/// One publication with the actual selection and the evidence for its receipt.
pub(super) struct Published {
    /// Path to the finalized manifest.
    pub(super) path: PathBuf,
    /// Manifest acknowledged by the durable writer.
    pub(super) manifest: GenerationManifest,
    /// Selection before reserving this generation.
    pub(super) previous: Option<GenerationId>,
    /// Independent readback after publication.
    pub(super) current: Option<GenerationId>,
    /// Whether this admission confirmed a requested switch.
    pub(super) activated: bool,
    /// Digest binding all closure inputs to the view.
    pub(super) closure: String,
    /// Count of new objects across either source.
    pub(super) added: usize,
    /// New records included in a local receipt.
    pub(super) admitted: Vec<ObjectAdmission>,
    /// Existing records included in a local receipt.
    pub(super) reused: Vec<ObjectAdmission>,
    /// Whether this admission assembled the canonical view.
    pub(super) created: bool,
    /// Size of the canonical metadata image.
    pub(super) view_size: u64,
    /// Index preparation observations.
    pub(super) preparation: views::IndexPreparation,
    /// Elapsed time installing closure objects.
    pub(super) object_seconds: f64,
    /// Elapsed time preparing the view.
    pub(super) view_seconds: f64,
}

#[derive(Default)]
struct Installed {
    // Paths whose object identity was checked during ingestion.
    trusted: BTreeSet<String>,
    // Number of newly published objects, including staged members.
    added: usize,
    // Local receipt records for new placements.
    admitted: Vec<ObjectAdmission>,
    // Local receipt records for existing placements.
    reused: Vec<ObjectAdmission>,
}

impl Validated<'_> {
    /// Reserve only after input validation and settle selection after commitment.
    pub(super) fn publish(self, root: &Path) -> Result<Published> {
        let domain = self.domain;
        let system = &self.system;
        ensure!(
            self.paths
                .binary_search_by(|path| path.as_str().cmp(system.as_str()))
                .is_ok(),
            "closure lacks system"
        );
        let (transferred, requested, retain) = match &self.origin {
            Origin::Local {
                activate, retain, ..
            } => (false, *activate, *retain),
            Origin::Transfer { .. } => (true, false, true),
        };

        let number = records::next(root, domain)?;
        let previous = records::current(root, domain)?;
        let plan = Plan::new(number, previous, transferred, requested, retain)
            .context("invalid generation plan")?;
        let id = transaction(&format!("{domain}:{number}:{system}"))?;
        let mut publication =
            records::GenerationPublication::begin(root, domain, plan, &id, transferred)?;
        let result = self.install(
            root,
            &mut publication,
            &id,
            previous.map(TryInto::try_into).transpose()?,
        );
        if transferred && result.is_err() {
            publication.abort_if_pending()?;
        }
        result
    }

    fn install(
        mut self,
        root: &Path,
        publication: &mut records::GenerationPublication<'_>,
        id: &str,
        previous: Option<GenerationId>,
    ) -> Result<Published> {
        let domain = self.domain;
        let directory = publication.directory()?;
        let start = Instant::now();
        let objects = self.install_objects(root, id)?;
        let object_seconds = start.elapsed().as_secs_f64();
        let closure = closure_hash(
            &self.paths,
            self.system.as_str(),
            self.root_source,
            self.kernel,
        );

        let start = Instant::now();
        let views::MaterializedView {
            mut store,
            created,
            preparation,
        } = self.build_view(root, directory, id, &closure, &objects.trusted)?;
        let view_seconds = start.elapsed().as_secs_f64();
        let view_size = fs::metadata(
            store
                .canonical_image
                .as_ref()
                .context("missing canonical image")?,
        )?
        .len();

        let registration_sha256 = if let Some(data) = self.registration {
            use sha2::{Digest, Sha256};
            atomic(&directory.join("registration"), data.as_bytes(), 0o444)?;
            Some(hex(&Sha256::digest(data)).parse()?)
        } else {
            None
        };

        let (provenance, binaries) = match self.origin {
            Origin::Transfer {
                provenance,
                binaries,
                ..
            } => {
                store.observations.image_created = Some(Some(created));
                store.observations.preparation = Some(Some(preparation.clone()));
                failpoint("artifact-before-generation-commit")?;
                (Some(provenance), binaries)
            }
            Origin::Local { boot, .. } => {
                if let Some(plan) = boot {
                    plan.reserve(
                        root,
                        id,
                        publication.plan().number(),
                        registration_sha256
                            .as_ref()
                            .context("host registration missing")?,
                    )?;
                    failpoint("host-after-registration")?;
                }
                (None, Vec::new())
            }
        };

        let details = GenerationDetails {
            binaries,
            registration_sha256,
            root: Some(GenerationRoot {
                source: Some(self.root_source.into()),
                artifact: Some(self.artifact),
            }),
            kernel: Some(GenerationKernel {
                name: self.kernel.into(),
            }),
            approval: Some(self.approval),
            provenance,
            verification: Some(self.verification),
            builder: None,
            build_seed: None,
            previous_generation: Some(previous),
            created_at: Some(Some(now())),
        };
        let plan = publication.plan();
        let prepared = GenerationManifest::prepared(
            domain,
            plan.number(),
            id,
            self.system,
            store,
            Retention::new(plan.retained()),
            details,
        )?;
        let (path, manifest) = publication.commit(prepared)?;
        let (observed, activated) = publication.confirm_selection(&manifest)?;

        Ok(Published {
            path,
            manifest,
            previous,
            current: observed.map(TryInto::try_into).transpose()?,
            activated,
            closure,
            added: objects.added,
            admitted: objects.admitted,
            reused: objects.reused,
            created,
            view_size,
            preparation,
            object_seconds,
            view_seconds,
        })
    }

    fn build_view(
        &self,
        root: &Path,
        directory: &Path,
        id: &str,
        closure: &str,
        trusted: &BTreeSet<String>,
    ) -> Result<views::MaterializedView> {
        let domain = self.domain;
        let build = || {
            views::materialize(views::ViewRequest {
                root,
                generation_dir: directory,
                paths: &self.paths,
                closure,
                transaction: id,
                target: self.target,
                trusted,
                previous: self.previous_index,
                builder: domain == airlock_nix_core::builder_store::DOMAIN,
                source: self.source,
                device: self.device,
                blob_device: self.blob_device,
                mountpoint: self.mountpoint,
            })
        };
        match &self.origin {
            Origin::Local { .. } => {
                progress::phase(&format!("{domain}: preparing storage index"), build)
            }
            Origin::Transfer { .. } => transfer::phase("indexing_closure", build),
        }
    }

    fn install_objects(&mut self, root: &Path, id: &str) -> Result<Installed> {
        let domain = self.domain;
        let paths = &self.paths;
        let mut result = Installed::default();
        match &mut self.origin {
            Origin::Local {
                physical, cached, ..
            } => {
                failpoint("admit-after-tx-create")?;
                progress::phase(&format!("{domain}: admitting objects"), || {
                    for (index, path) in paths.iter().enumerate() {
                        progress::detail(&format!(
                            "{index}/{total} objects, {added} added, {reused} reused | {path}",
                            total = paths.len(),
                            added = result.admitted.len(),
                            reused = result.reused.len()
                        ));
                        let object = match cached.remove(path) {
                            Some(object) => {
                                result.trusted.insert(path.clone());
                                object
                            }
                            None => segments::admit(root, path, physical, id, self.target)?,
                        };
                        if object.admitted {
                            result.admitted.push(object);
                        } else {
                            result.reused.push(object);
                        }
                    }
                    result.added = result.admitted.len();
                    progress::detail(&format!(
                        "{total}/{total} objects, {added} added, {reused} reused",
                        total = paths.len(),
                        added = result.added,
                        reused = result.reused.len()
                    ));
                    Ok(())
                })?;
            }
            Origin::Transfer {
                groups, existing, ..
            } => {
                result.trusted = std::mem::take(existing);
                for (path, fragments) in groups {
                    let received = transfer::phase("publishing_segment", || {
                        segments::publish_received(root, path, fragments, id, self.target)
                    })?;
                    result.added += received.len();
                    for path in received {
                        ensure!(result.trusted.insert(path), "duplicate object placement");
                    }
                }
                ensure!(
                    result.trusted.iter().eq(paths),
                    "published objects differ from validated closure"
                );
                failpoint("artifact-after-object-import")?;
            }
        }
        Ok(result)
    }
}
