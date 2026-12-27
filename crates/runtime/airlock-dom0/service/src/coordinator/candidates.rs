//! Assemble immutable local release candidates from independently checked pool receipts.
//! A receipt identifies admitted storage; it does not authorize activation.

mod factory;
mod receipt;

use crate::store::HostReceiptExt;

use super::*;
use crate::{model::MachineBinding, store::AdmissionReceipt};
use airlock_nix_core::{
    admission::BoundSet, identity::BaselineFingerprint, root_artifact::RootDescriptor,
};
use receipt::{CheckedAdmission, GenerationBinding};

/// Reverification refreshes verified_at in both journal copies. Only normalize
/// that clock when both copies agree on a fully verified generation. Preserve
/// missing evidence, recovery state, observations and every extension field.
fn preparation_journals(
    mut latest: Option<Value>,
    mut intent: Option<Value>,
) -> (Option<Value>, Option<Value>) {
    if let (Some(a), Some(b)) = (&mut latest, &mut intent)
        && a == b
        && a["phase"] == "complete"
        && a["verified_at"].as_f64().is_some_and(|t| t > 0.0)
        && a["generation_verified_at"]
            .as_f64()
            .is_some_and(|t| t > 0.0)
    {
        a["verified_at"] = a["generation_verified_at"].clone();
        b["verified_at"] = a["verified_at"].clone();
    }
    (latest, intent)
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
/// Checked deployment effects and the state fingerprint required for prepared apply.
pub(crate) struct PreparedCheck {
    // Complete validated effects, compared again immediately before apply.
    pub(crate) plan: crate::model::Plan,
    // Fingerprint of runtime state and retained artifacts used for that plan.
    pub(crate) state: BaselineFingerprint,
}

fn check_update_account(name: &GuestName, before: &Domain, account: &str) -> Result<()> {
    before.prefs.check_guest_account(&before.features, account)
        .with_context(|| format!("{name}: guest-only updates must keep the deployed account; use a machine deployment to change it"))
}

impl Coordinator {
    pub(super) fn local_candidate(&self, path: &Path) -> Result<PathBuf> {
        let r = Release::load(path)?;
        r.trust()?;
        self.publish_candidate(&r.manifest, r.topology_document(), None)
    }

    pub(super) fn pin(&self, name: &str, path: &Path) -> Result<()> {
        ensure!(
            !name.is_empty()
                && !matches!(name, "." | "..")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "invalid root name"
        );
        let roots = self.state.join("roots");
        state::directory(&roots)?;
        self.runner.pin_candidate(&roots.join(name), path)?;
        airlock_fs::sync_published_parent(&roots.join(name))?;
        Ok(())
    }

    pub(super) fn generation_info(
        &self,
        name: &GuestName,
        generation: GenerationId,
    ) -> Result<GenerationInfo> {
        let info = self.store().describe(name, generation)?;
        ensure!(
            info.domain.as_str() == crate::store::runtime_namespace(name.as_str())
                && info.generation == generation
                && info.status == CheckStatus::Passed,
            "generation identity differs"
        );
        Ok(info)
    }

    fn receipt_identity(&self, receipt: AdmissionReceipt) -> Result<CheckedAdmission> {
        let info = self.generation_info(&receipt.domain, receipt.generation)?;
        CheckedAdmission::check(receipt, info)
    }

    pub(super) fn publish_candidate(
        &self,
        manifest: &Manifest,
        topology: &Value,
        admissions: Option<BTreeMap<GuestName, GenerationBinding>>,
    ) -> Result<PathBuf> {
        // Previous candidates included transport receipts with per-attempt observations.
        // Their immutable records and outstanding approvals keep their original names.
        #[derive(serde::Serialize)]
        struct CandidateIdentity<'a> {
            // Version of the content identity.
            schema: &'static str,
            // Admitted candidate release manifest.
            release: &'a Manifest,
            // Full topology document bound to the candidate.
            topology: &'a Value,
        }

        let id = state::digest_record(&CandidateIdentity {
            schema: "airlock.candidate.v2",
            release: manifest,
            topology,
        })?;
        let parent = self.state.join("candidates");
        state::directory(&parent)?;
        let path = parent.join(&id);
        let mut files = BTreeMap::new();
        if let Some(admissions) = admissions {
            files.insert("admissions.json", serde_json::to_value(admissions)?);
        }
        files.insert("release.json", serde_json::to_value(manifest)?);
        files.insert("topology.json", topology.clone());
        files.insert(
            "staged.json",
            serde_json::to_value(&manifest.staged_generations)?,
        );
        if path.try_exists()? {
            state::trusted(&path)?;
            for (name, expected) in &files {
                ensure!(
                    state::read::<Value>(&path.join(name))? == *expected,
                    "existing candidate differs in {name}"
                );
            }
        } else {
            let temp = tempfile::Builder::new()
                .prefix(".candidate-")
                .tempdir_in(&parent)?;
            for (name, value) in files {
                state::save(&temp.path().join(name), &value)?;
            }
            let candidate = Release::load(temp.path())?;
            candidate.trust()?;
            fs::rename(temp.path(), &path)?;
            fs::File::open(parent)?.sync_all()?;
        }
        let r = Release::load(&path)?;
        self.pin(
            &crate::retention::Pin::Candidate.name(&id),
            Path::new(
                r.manifest
                    .source_release
                    .as_ref()
                    .map_or(r.manifest.host.as_str(), StorePath::as_str),
            ),
        )?;
        Ok(path)
    }

    /// Admission is revision-specific. An unchanged guest can therefore acquire a
    /// new receipt even though planning correctly leaves its running VM alone.
    /// Preserve the selected storage and its actual provenance as a pair.
    fn retain_unchanged_storage(
        &self,
        prepared: &mut Release,
        bindings: &mut BTreeMap<GuestName, GenerationBinding>,
    ) -> Result<()> {
        let baseline = self.baseline()?;
        baseline.trust()?;
        // Only a trusted selection can supply the retained receipt. Live Nix
        // roots after boot need not include every original builder seed.
        prepared.manifest.host_pool = if baseline.manifest.host == prepared.manifest.host {
            baseline.manifest.host_pool.clone()
        } else {
            None
        };
        for (name, generation) in &mut prepared.manifest.staged_generations {
            let Some(&selected) = baseline.manifest.staged_generations.get(name) else {
                continue;
            };
            if *generation == selected
                || baseline.topology.domains.get(name).map(|d| &d.backend)
                    != Some(&prepared.topology.domains[name].backend)
            {
                continue;
            }
            ensure!(
                baseline.manifest.guest_root_artifacts.get(name)
                    == prepared.manifest.guest_root_artifacts.get(name),
                "{name}: unchanged guest backend has different root evidence"
            );
            // Check retention, transfer approval and provenance against the
            // original release before also requiring live selection.
            let info = self.checked_generation(&baseline, name, selected, false)?;
            bindings
                .get_mut(name)
                .context("missing checked guest binding")?
                .retain_selected(info)
                .with_context(|| format!("{name}: checking selected storage"))?;
            *generation = selected;
            prepared.manifest.guest_provenance.insert(
                name.clone(),
                baseline
                    .manifest
                    .guest_provenance
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| Provenance {
                        revision: baseline.manifest.revision.clone(),
                        lock_hash: baseline.manifest.lock_hash.clone(),
                    }),
            );
        }
        baseline.recheck()
    }

    /// Bind exact guest receipts and the retained host view into an immutable machine candidate.
    pub fn machine_bind(
        &self,
        path: &Path,
        receipts: BTreeMap<GuestName, AdmissionReceipt>,
    ) -> Result<MachineBinding> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Candidate preparation",
            "Bind admitted guest artifacts to their machine release",
            MachineOperation::Candidate,
        )?;
        self.ensure_no_pruning()?;
        let r = Release::load(path)?;
        r.trust()?;
        self.ensure_available(&r)?;
        ensure!(
            r.manifest.guest_transport == Some(GuestTransport::DirectPoolV1),
            "release does not use direct pool admission"
        );
        let roots: BTreeMap<GuestName, RootDescriptor> =
            state::read(&r.path.join("root-artifacts.json"))?;
        let requirements = super::admission::expected_guests(&r, &roots)?;
        ensure!(
            receipts.keys().eq(requirements.keys()),
            "admission receipts or root catalog differ from guests"
        );
        let mut manifest = r.manifest.clone();
        manifest.guest_provenance.clear();
        manifest.staged_generations.clear();
        manifest.guest_root_artifacts = roots;
        let expected = requirements
            .values()
            .map(|e| e.evidence(r.fingerprint().as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut checked_receipts = BTreeMap::new();
        let mut bound = Vec::new();
        for (key, receipt) in receipts {
            ensure!(
                key == receipt.domain,
                "admission domain differs from release"
            );
            let checked = self.receipt_identity(receipt)?;
            let identity = checked.generation_binding();
            let (_, evidence) = checked.bind(&requirements[&key], r.fingerprint().as_str())?;
            checked_receipts.insert(key, identity);
            bound.push(evidence);
        }
        let admissions = BoundSet::new(&expected, bound, r.fingerprint().as_str().to_owned())
            .context("incomplete or inconsistent candidate admissions")?;
        ensure!(
            admissions.candidate() == r.fingerprint().as_str(),
            "admission set names another release"
        );
        for bound in admissions.entries() {
            let source = bound.source();
            let name: GuestName = bound.guest().parse()?;
            manifest.guest_provenance.insert(
                name.clone(),
                Provenance {
                    revision: source.revision.parse()?,
                    lock_hash: source.lock_hash.parse()?,
                },
            );
            manifest
                .staged_generations
                .insert(name, bound.generation().try_into()?);
        }
        let mut prepared = Release::load(&r.path)?;
        prepared.manifest = manifest;
        for (name, generation) in &prepared.manifest.staged_generations {
            self.validate_generation(&prepared, name, *generation, false)?;
        }
        // Only after authenticating every incoming receipt may an image
        // installation retain its independently verified local equivalents.
        let topology = self.factory_topology(&mut prepared, &mut checked_receipts)?;
        self.retain_unchanged_storage(&mut prepared, &mut checked_receipts)?;
        let mut manifest = prepared.manifest;
        r.recheck()?;

        let _recording = self.progress(&format!(
            "preparation-{revision}",
            revision = r.manifest.revision
        ));
        let mut host =
            airlock_nix_core::runtime::progress::phase(
                "publishing_host_store",
                || match &manifest.host_pool {
                    Some(expected) => self.store().validate_host(&manifest.host, expected),
                    None => self.store().publish_host(&manifest.host),
                },
            )?;
        host.observation()?;
        ensure!(
            host.system == manifest.host,
            "published host differs from candidate"
        );
        let timings = host.timings.take().unwrap_or_default();
        manifest.host_pool = Some(host);
        manifest.source_release = Some(
            r.path
                .to_str()
                .context("non-UTF-8 source release")?
                .parse()?,
        );
        let path = self.publish_candidate(&manifest, &topology, Some(checked_receipts))?;
        Ok(MachineBinding {
            candidate: ReleasePath::from_path(&path)?,
            timings,
        })
    }

    /// Create a one-guest candidate while retaining all unchanged baseline identities.
    pub fn guest_candidate(&self, receipt: AdmissionReceipt) -> Result<PathBuf> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Guest preparation",
            "Bind a guest admission to the deployed machine baseline",
            MachineOperation::Candidate,
        )?;
        self.ensure_no_pruning()?;
        let checked = self.receipt_identity(receipt)?;
        let receipt = checked.receipt();
        let info = checked.info();
        let name = &receipt.domain;
        let generation = receipt.generation;
        let revision = &receipt.source_revision;
        let lock_hash = &receipt.lock_hash;
        ensure!(
            !info.selected && receipt.current_generation != Some(generation),
            "receipt generation is already active"
        );
        let baseline = self.baseline()?;
        baseline.trust()?;
        let before = baseline
            .topology
            .domains
            .get(name)
            .context("receipt target is not declared")?;
        let topology =
            super::topology_edit::guest_sources(baseline.topology_document(), name, before, info)?;
        let account = self
            .store()
            .guest_account(name, generation, &info.system)
            .with_context(|| format!("reading {name}'s admitted primary account"))?;
        check_update_account(name, before, &account)?;
        let mut manifest = baseline.manifest.clone();
        manifest.host_repair = None;
        if let Ok(program) = std::env::var("AIRLOCK_DOM0_SERVICE") {
            manifest.coordinator = Some(program.parse()?);
        }
        manifest.revision = revision.clone();
        manifest.lock_hash = lock_hash.clone();
        manifest.base_release = Some(Some(baseline.path.clone()));
        manifest.retire_domains.clear();
        manifest.private_volume_copies.clear();
        manifest.staged_generations.insert(name.clone(), generation);
        manifest.guest_root_artifacts.insert(
            name.clone(),
            receipt
                .root_artifact
                .clone()
                .context("missing admitted root artifact")?,
        );
        manifest.guest_provenance.insert(
            name.clone(),
            Provenance {
                revision: revision.clone(),
                lock_hash: lock_hash.clone(),
            },
        );
        manifest.guest_admission = Some(GuestAdmission {
            domain: name.clone(),
            generation: Some(Some(generation)),
            manifest: Some(Some(info.manifest.clone())),
            primary_account: Some(account),
            extra: BTreeMap::new(),
        });
        let mut prepared = Release::load(&baseline.path)?;
        prepared.manifest = manifest.clone();
        prepared.topology = serde_json::from_value(topology.clone())?;
        prepared.manifest.validate(&prepared.topology)?;
        self.validate_generation(&prepared, name, generation, false)?;
        self.publish_candidate(
            &manifest,
            &topology,
            Some(BTreeMap::from([(
                name.clone(),
                checked.generation_binding(),
            )])),
        )
    }

    /// Reuse the account bound to the immutable candidate, including after a separate plan
    /// and apply. Candidates prepared by older coordinators need their first pool lookup here.
    pub(super) fn check_saved_guest_account(
        &self,
        baseline: &Release,
        candidate: &Release,
    ) -> Result<()> {
        let Some(admission) = &candidate.manifest.guest_admission else {
            return Ok(());
        };
        let name = &admission.domain;
        let before = baseline
            .topology
            .domains
            .get(name)
            .context("guest update target missing from baseline")?;
        let account = match &admission.primary_account {
            Some(account) => account.clone(),
            None => {
                let generation = candidate
                    .manifest
                    .staged_generations
                    .get(name)
                    .context("missing admitted guest generation")?;
                let domain = candidate
                    .topology
                    .domains
                    .get(name)
                    .context("guest update target missing from candidate")?;
                self.store()
                    .guest_account(name, *generation, &domain.backend.system.source)?
            }
        };
        check_update_account(name, before, &account)
    }

    /// Include the same release pair and complete effects bound by durable authorization.
    pub(super) fn preparation_state(&self, plan_binding: String) -> Result<BaselineFingerprint> {
        let live = self.runner.live_paths()?;
        #[derive(serde::Serialize)]
        struct PreparationState<'a> {
            // An approval exemption must not cross a policy change.
            review_required: bool,
            // Exact plan, source, target and baseline used for this attempt.
            plan_binding: String,
            // Currently selected release and transaction.
            selection: Option<Selection>,
            // Complete transaction wire document, including unknown fields.
            latest: Option<Value>,
            // A fallback boot can project a different release over the unfinished attempt.
            #[serde(skip_serializing_if = "Option::is_none")]
            deployment_intent: Option<Value>,
            // Guests observed running at preparation time.
            running: BTreeSet<GuestName>,
            // Sorted live host-store paths.
            host_live_paths: BTreeSet<&'a str>,
            // Running host system.
            booted_host: StorePath,
        }

        let journal = self.journal();
        let (latest, deployment_intent) = preparation_journals(
            state::optional(&journal.latest_path())?,
            state::optional(&journal.intent_path())?,
        );
        Ok(state::digest_record(&PreparationState {
            review_required: approval::review_required()?,
            plan_binding,
            selection: journal.selection()?,
            latest,
            deployment_intent,
            running: self.running()?,
            host_live_paths: live.lines().collect(),
            booted_host: state::host()?,
        })?
        .parse()?)
    }

    /// Revalidate admitted storage and return a mutable-state token for a later apply.
    pub fn prepared_check(&self, path: &Path) -> Result<PreparedCheck> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Candidate validation",
            "Validate prepared release before activation",
            MachineOperation::Candidate,
        )?;
        let r = Release::load(path)?;
        r.trust()?;
        self.prepared_locked(&r)
    }

    /// The no-op verification path also checks the request under the machine lock.
    pub(super) fn prepared_locked(&self, r: &Release) -> Result<PreparedCheck> {
        let baseline = self.baseline()?;
        let plan = self.plan_from(&baseline, r)?;
        self.supported_apply(r)?;
        self.check_restores(r, &plan)?;
        let binding = approval::plan_binding(
            &r.path,
            &baseline.path,
            r.fingerprint(),
            baseline.fingerprint(),
            &r.manifest.revision,
            &plan,
        )?;
        Ok(PreparedCheck {
            plan,
            state: self.preparation_state(binding)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::preparation_journals;
    use serde_json::{Value, json};

    /// The timestamp exception cannot turn a partial write or a real change
    /// into the same preparation inputs.
    #[test]
    fn only_matching_completion_clocks_can_refresh() {
        let initial = json!({"phase":"complete","verified_at":10.5,"generation_verified_at":9,
            "observed":{"usr-home":"running"},"extension":true});
        let pair = |v: &Value| preparation_journals(Some(v.clone()), Some(v.clone()));
        let mut fresh = initial.clone();
        fresh["verified_at"] = json!(11.0);
        assert_eq!(pair(&initial), pair(&fresh));
        assert_ne!(
            pair(&initial),
            preparation_journals(Some(initial.clone()), Some(fresh.clone()))
        );
        for (key, change) in [
            ("phase", json!("failed")),
            ("verified_at", Value::Null),
            ("generation_verified_at", json!(10)),
            ("extension", json!(false)),
            ("observed", json!({})),
        ] {
            let mut changed = fresh.clone();
            changed[key] = change;
            assert_ne!(pair(&initial), pair(&changed));
        }
    }
}
