//! Protect source-review decisions in dom0 before evaluation or artifact admission.
//! A review binds a source, target, boot and deployed baseline to the user's scope.

use super::*;
use airlock_nix_core::{
    identity::{BaselineFingerprint, GitRevision, LockHash, ReviewId},
    review::{Decision, Scope},
};
use std::io::{BufRead, Read};

/// Wire response selected by the review control operation.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum ReviewReply {
    /// Approved, rejected, or outstanding source review.
    Approval(Box<ApprovalRecord>),
    /// Review record with observational status and progress.
    Status(Box<ReviewStatus>),
    /// Preparation lifetime notification.
    Preparation(PreparationReply),
}

/// Result of binding approved source to an admitted release.
#[derive(serde::Serialize)]
pub(crate) struct ReviewBindReply {
    // Identity of the approved request.
    request_id: ReviewId,
    // Decision verified before publishing the binding.
    status: ApprovalStatus,
    // Effects checked against the approved scope.
    plan: Plan,
}

/// Read one bounded, newline-terminated JSON control request.
pub(crate) fn input<T: serde::de::DeserializeOwned>(limit: u64) -> Result<T> {
    let mut line = Vec::new();
    std::io::stdin()
        .lock()
        .take(limit + 1)
        .read_until(b'\n', &mut line)?;
    ensure!(
        line.len() as u64 <= limit && line.ends_with(b"\n"),
        "invalid request framing"
    );
    Ok(airlock_nix_core::state::parse_json(
        &line,
        Path::new("<request>"),
    )?)
}

/// Read observational progress while preserving any decoding failure in the status report.
fn review_progress(directory: &Path, error: &mut Option<String>) -> Option<ReviewProgress> {
    match airlock_nix_core::runtime::progress::status(directory) {
        Ok(progress) => progress,
        Err(failure) => {
            *error = Some(failure.to_string());
            None
        }
    }
}

impl Coordinator {
    pub(super) fn review_path(&self, id: &ReviewId) -> PathBuf {
        self.state
            .join("reviews/requests")
            .join(format!("{id}.json"))
    }

    pub(super) fn review_baseline(&self) -> Result<(Release, BaselineFingerprint)> {
        if let Some(latest) = self.journal().current()? {
            ensure!(
                latest.progress.phase == Phase::Complete,
                "finish or recover the older deployment and required reboot before reviewing new source"
            );
            let selected = self
                .journal()
                .selection()?
                .context("completed deployment has no selection")?;
            ensure!(
                selected.transaction == latest.intent.id
                    && selected.release == latest.intent.release,
                "deployed selection differs from current transaction"
            );
        }
        let baseline = self.baseline()?;
        baseline.trust()?;
        ensure!(
            baseline.manifest.host == state::host()?
                && baseline.manifest.profile == state::profile()?,
            "deployed baseline differs from the running host or profile"
        );
        let fingerprint = self.review_baseline_fingerprint(&baseline)?;
        Ok((baseline, fingerprint))
    }

    /// Bind review and activation to the same deployed baseline observation.
    pub(super) fn review_baseline_fingerprint(
        &self,
        baseline: &Release,
    ) -> Result<BaselineFingerprint> {
        #[derive(serde::Serialize)]
        struct ReviewBaseline<'a> {
            // Selected deployment when review starts.
            selection: Option<Selection>,
            // Boot instance that owns the approval.
            boot_id: BootId,
            // System running on the host.
            host: StorePath,
            // Baseline source revision.
            revision: &'a GitRevision,
            // Baseline dependency lock.
            lock_hash: &'a LockHash,
        }

        Ok(state::digest_record(&ReviewBaseline {
            selection: self.journal().selection()?,
            boot_id: state::boot_id()?,
            host: state::host()?,
            revision: &baseline.manifest.revision,
            lock_hash: &baseline.manifest.lock_hash,
        })?
        .parse()?)
    }

    pub(super) fn approved_review(
        &self,
        id: &ReviewId,
        revision: &GitRevision,
        lock_hash: &LockHash,
    ) -> Result<ApprovalRecord> {
        let path = self.review_path(id);
        state::trusted(&path)?;
        let record: ApprovalRecord = state::read(&path)?;
        ensure!(
            record.request_id == *id
                && record.status == ApprovalStatus::Approved
                && record.review_fingerprint.is_some(),
            "review is not approved"
        );
        ensure!(
            record.binding.revision == *revision && record.binding.lock_hash == *lock_hash,
            "source differs from approved candidate"
        );
        ensure!(
            record.baseline_state == self.review_baseline()?.1,
            "stale_review: deployed baseline changed"
        );
        Ok(record)
    }

    /// Handle a bounded protected review request; only status avoids mutation exclusion.
    pub(crate) fn review_control(&self) -> Result<ReviewReply> {
        let request: ReviewControl = input(65536)?;
        let lock = || {
            MachineLock::acquire(
                &self.state,
                "Source approval",
                "Validate or update a source review authorization",
                MachineOperation::Review,
            )
        };
        match request {
            ReviewControl::Status { request_id } => self.review_status(request_id),
            ReviewControl::Preparation {
                request_id,
                revision,
                lock_hash,
            } => self.review_preparation(&request_id, &revision, &lock_hash),
            ReviewControl::Context {
                revision,
                lock_hash,
                family,
                target,
            } => {
                let _guard = lock()?;
                let target = match (family, target) {
                    (ReviewFamily::Machine, None) => ReviewTarget::Machine { target: () },
                    (ReviewFamily::Guest, Some(target)) => ReviewTarget::Guest { target },
                    _ => bail!("invalid source review target"),
                };
                let binding = ReviewBinding {
                    revision,
                    lock_hash,
                    target,
                    extra: BTreeMap::new(),
                };
                let (baseline, fingerprint) = self.review_baseline()?;
                let directory = self.state.join("reviews/requests");
                if directory.try_exists()? {
                    let mut paths: Vec<_> = fs::read_dir(&directory)?
                        .map(|e| e.map(|e| e.path()))
                        .collect::<std::io::Result<_>>()?;
                    paths.sort();
                    for path in paths
                        .into_iter()
                        .rev()
                        .filter(|p| p.extension().is_some_and(|e| e == "json"))
                    {
                        state::trusted(&path)?;
                        let saved: ApprovalRecord = state::read(&path)?;
                        ensure!(
                            path == self.review_path(&saved.request_id),
                            "review filename differs from identity"
                        );
                        if saved.binding.matches_context(
                            &saved.baseline_state,
                            &binding,
                            &fingerprint,
                        ) {
                            return Ok(ReviewReply::Approval(Box::new(saved)));
                        }
                    }
                }

                let mut entropy = [0u8; 32];
                fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
                let request_id: ReviewId = entropy
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    .parse()?;
                let record = ApprovalRecord {
                    request_id,
                    binding,
                    review_fingerprint: None,
                    baseline_state: fingerprint,
                    baseline: Some(baseline.manifest.revision),
                    scope: Scope::new(
                        baseline
                            .topology
                            .domains
                            .keys()
                            .map(|n| n.as_str().parse())
                            .collect::<airlock_nix_core::Result<_>>()?,
                        true,
                    )?,
                    status: ApprovalStatus::AwaitingApproval,
                    release: None,
                    started_at: None,
                    deployment_operation: None,
                    created_at: Some(Some(state::now())),
                    decided_at: None,
                    plan: None,
                    extra: BTreeMap::new(),
                };
                state::save(&self.review_path(&record.request_id), &record)?;
                Ok(ReviewReply::Approval(Box::new(record)))
            }
            ReviewControl::Decide {
                request_id,
                decision,
                scope,
                review_fingerprint,
            } => {
                let _guard = lock()?;
                let path = self.review_path(&request_id);
                state::trusted(&path)?;
                let mut record: ApprovalRecord = state::read(&path)?;
                ensure!(
                    record.request_id == request_id
                        && record.status == ApprovalStatus::AwaitingApproval,
                    "review has already been decided or differs"
                );
                if decision == Decision::Approve {
                    ensure!(
                        record.baseline_state == self.review_baseline()?.1,
                        "stale_review: deployed baseline changed before approval"
                    );
                }
                record.status = match decision {
                    Decision::Approve => ApprovalStatus::Approved,
                    Decision::Reject => ApprovalStatus::Rejected,
                    Decision::Cancelled => ApprovalStatus::Cancelled,
                };
                record.scope = scope;
                record.review_fingerprint = Some(review_fingerprint);
                record.decided_at = Some(Some(state::now()));
                state::save(&path, &record)?;
                Ok(ReviewReply::Approval(Box::new(record)))
            }
            ReviewControl::Check {
                request_id,
                revision,
                lock_hash,
            } => {
                let _guard = lock()?;
                Ok(ReviewReply::Approval(Box::new(self.approved_review(
                    &request_id,
                    &revision,
                    &lock_hash,
                )?)))
            }
        }
    }
    fn review_status(&self, request_id: ReviewId) -> Result<ReviewReply> {
        let path = self.review_path(&request_id);
        state::trusted(&path)?;
        let record: ApprovalRecord = state::read(&path)?;
        ensure!(record.request_id == request_id, "review identity differs");
        let mut result = ReviewStatus {
            approval: record,
            deployment_phase: None,
            progress: None,
            build_progress: None,
            preparation_progress: None,
            progress_error: None,
            lock: lock::status(&self.state.join("lock"))?.map(Into::into),
        };
        let progress_dir = self.state.join("progress");
        match self.journal().current() {
            Ok(Some(current)) => {
                let matches = matches!(&current.intent.operation.authority, OperationAuthority::Reviewed { request_id, .. } if *request_id == result.approval.request_id);
                if matches {
                    result.deployment_phase = Some(current.progress.phase);
                    result.progress = review_progress(
                        &progress_dir.join(current.intent.id.as_str()),
                        &mut result.progress_error,
                    );
                }
            }
            Ok(None) => (),
            Err(error) => result.progress_error = Some(error.to_string()),
        }
        result.build_progress = review_progress(
            &progress_dir.join(format!("build-{request_id}")),
            &mut result.progress_error,
        );
        result.preparation_progress = review_progress(
            &progress_dir.join(format!(
                "preparation-{revision}",
                revision = result.approval.binding.revision
            )),
            &mut result.progress_error,
        );
        Ok(ReviewReply::Status(Box::new(result)))
    }
    fn review_preparation(
        &self,
        request_id: &ReviewId,
        revision: &GitRevision,
        lock_hash: &LockHash,
    ) -> Result<ReviewReply> {
        let _preparation = crate::lock::PreparationLock::acquire(&self.state, false)?;
        {
            let _guard = MachineLock::acquire(
                &self.state,
                "Build preparation",
                "Authenticate the controller's preparation lifetime",
                MachineOperation::Review,
            )?;
            self.approved_review(request_id, revision, lock_hash)?;
        }
        airlock_nix_core::artifact::write_message(
            &mut std::io::stdout().lock(),
            &PreparationReply::Preparing {
                request_id: request_id.clone(),
            },
        )?;
        // EOF releases the kernel lock after success, failure, cancellation or
        // controller death. There is no persistent lease to expire or recover.
        let mut extra = [0];
        ensure!(
            std::io::stdin().lock().read(&mut extra)? == 0,
            "unexpected preparation channel payload"
        );
        Ok(ReviewReply::Preparation(PreparationReply::Released {
            request_id: request_id.clone(),
        }))
    }

    /// Bind admitted artifacts to an approved source and enforce the actual deployment scope.
    pub(crate) fn review_bind(&self, id: &ReviewId, path: &Path) -> Result<ReviewBindReply> {
        let _guard = MachineLock::acquire(
            &self.state,
            "Source approval",
            "Bind admitted output to its source approval",
            MachineOperation::Review,
        )?;
        let r = Release::load(path)?;
        r.trust()?;
        let mut record = self.approved_review(id, &r.manifest.revision, &r.manifest.lock_hash)?;
        if let ReviewTarget::Guest { target } = &record.binding.target {
            ensure!(
                r.manifest.guest_admission.as_ref().map(|g| &g.domain) == Some(target),
                "guest approval differs from deployment target"
            );
        }
        let plan = self.plan(&r)?;
        if let Err(error) = record.scope.check(&plan) {
            record.status = ApprovalStatus::ScopeExceeded;
            record.plan = Some(Some(plan));
            state::save(&self.review_path(id), &record)?;
            return Err(anyhow::anyhow!("scope_exceeded: {error}"));
        }

        let binding = ReleaseBinding {
            request_id: id.clone(),
            release: ReleasePath::from_path(&r.path)?,
            revision: r.manifest.revision.clone(),
            lock_hash: r.manifest.lock_hash.clone(),
        };
        let key = format!(
            "{:x}",
            Sha256::digest(r.path.as_os_str().as_encoded_bytes())
        );
        state::save(
            &self
                .state
                .join("reviews/bindings")
                .join(format!("{key}.json")),
            &binding,
        )?;
        Ok(ReviewBindReply {
            request_id: id.clone(),
            status: ApprovalStatus::Approved,
            plan,
        })
    }
}
