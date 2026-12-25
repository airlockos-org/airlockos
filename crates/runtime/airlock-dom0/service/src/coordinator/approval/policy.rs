//! Authorize the exact release pair and planned effects under the installed review policy.

use super::*;

pub(super) const REVIEW_POLICY: &str = "/etc/airlock/deployment-review.json";

/// Only a deliberate opt-out from the installed, immutable NixOS configuration
/// exempts a deployment. Missing configuration keeps review enabled, while an
/// unreadable, mutable or unsupported policy cannot grant either mode.
pub(crate) fn review_required() -> Result<bool> {
    let path = Path::new(REVIEW_POLICY);
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    state::trusted(Path::new("/etc/airlock"))?;
    match state::immutable_configuration::<String>(path)?.as_str() {
        "required-v1" => Ok(true),
        "exempt-v1" => Ok(false),
        _ => bail!("unsupported deployment review policy"),
    }
}

/// Constructed at the machine entry point, before any administrative preparation.
pub(in crate::coordinator) struct Access(
    // True only after checking local root and the development-mode marker.
    bool,
);

impl Access {
    pub(in crate::coordinator) fn request(administrative: bool) -> Result<Self> {
        if administrative {
            ensure!(
                rustix::process::geteuid().is_root()
                    && Path::new("/etc/airlock/dev-mode").is_file(),
                "administrative repair requires dom0 root in development mode"
            );
        }
        Ok(Self(administrative))
    }

    pub(in crate::coordinator) fn administrative(&self) -> bool {
        self.0
    }
}

/// Keep the protected decision and its journal identity inseparable.
pub(super) struct Grant(
    // Only this module may issue a policy decision.
    Decision,
);

enum Decision {
    Administrative,
    ReviewNotRequired,
    Reviewed {
        // The original human decision, retained for status publication.
        approval: Box<ApprovalRecord>,
        // Digest of the immutable reviewed fields.
        decision: ApprovalFingerprint,
        // Original candidate, also on rollback.
        release: ReleasePath,
        // Candidate contents checked against the protected binding.
        fingerprint: ReleaseFingerprint,
    },
}

impl Grant {
    pub(super) fn authority(&self) -> OperationAuthority {
        match &self.0 {
            Decision::Administrative => OperationAuthority::Administrative,
            Decision::ReviewNotRequired => OperationAuthority::ReviewNotRequired,
            Decision::Reviewed {
                approval,
                decision,
                release,
                fingerprint,
            } => OperationAuthority::Reviewed {
                request_id: approval.request_id.clone(),
                decision: decision.clone(),
                release: release.clone(),
                fingerprint: fingerprint.clone(),
            },
        }
    }

    pub(super) fn into_approval(self) -> Option<ApprovalRecord> {
        match self.0 {
            Decision::Reviewed { approval, .. } => Some(*approval),
            Decision::Administrative | Decision::ReviewNotRequired => None,
        }
    }
}

/// Hash decision inputs only: deployment status and timestamps are derived output.
pub(super) fn decision(approval: &ApprovalRecord) -> Result<ApprovalFingerprint> {
    #[derive(serde::Serialize)]
    struct DecisionBinding<'a> {
        // Identity of the reviewed submission.
        request_id: &'a airlock_nix_core::identity::ReviewId,
        // Exact reviewed source and target.
        binding: &'a ReviewBinding,
        // Digest of what the user saw, null until decided.
        review_fingerprint: &'a Option<airlock_nix_core::identity::ReviewFingerprint>,
        // Baseline bound to the review.
        baseline_state: &'a airlock_nix_core::identity::BaselineFingerprint,
        // Maximum effects authorized by the human decision.
        scope: &'a airlock_nix_core::review::Scope,
    }

    state::digest_record(&DecisionBinding {
        request_id: &approval.request_id,
        binding: &approval.binding,
        review_fingerprint: &approval.review_fingerprint,
        baseline_state: &approval.baseline_state,
        scope: &approval.scope,
    })?
    .parse()
}

/// Retain GUI grouping from the same wire plan used for complete impact projection.
fn gui_plan(plan: &Plan) -> Vec<GuiPreservation> {
    plan.gui_reconnect
        .iter()
        .map(|(provider, clients)| GuiPreservation {
            provider: provider.as_str().to_owned(),
            clients: clients.iter().map(|v| v.as_str().to_owned()).collect(),
        })
        .collect()
}

/// Pure authorization checks shared by initial publication and every recovery attempt.
pub(super) fn check_review(
    approval: &ApprovalRecord,
    binding: &ReleaseBinding,
    reviewed: &Release,
    plan: &Plan,
    baseline: Option<&BaselineFingerprint>,
    previous: Option<&Record>,
    plan_binding: PlanBinding,
) -> Result<AuthorizedPlan> {
    let gui = gui_plan(plan);
    let review = review::Review {
        request: approval.request_id.as_str(),
        revision: approval.binding.revision.as_str(),
        lock: approval.binding.lock_hash.as_str(),
        guest: match &approval.binding.target {
            ReviewTarget::Guest { target } => Some(target.as_str()),
            ReviewTarget::Machine { .. } => None,
        },
        baseline: approval.baseline_state.as_str(),
        fingerprint: approval.review_fingerprint.as_ref().map(|v| v.as_str()),
        status: match approval.status {
            ApprovalStatus::Approved => review::Status::Approved,
            ApprovalStatus::DeploymentStarted => review::Status::Started,
            ApprovalStatus::AwaitingApproval
            | ApprovalStatus::Rejected
            | ApprovalStatus::Cancelled
            | ApprovalStatus::ScopeExceeded => review::Status::Denied,
        },
        release: approval.release.as_ref().map(|v| v.as_str()),
        operation: approval.deployment_operation.as_ref().map(|v| v.as_str()),
        allowed: approval
            .scope
            .allowed_vms()
            .iter()
            .map(|v| v.as_str())
            .collect(),
        allow_reboot: approval.scope.allows_reboot(),
    };
    let bound = review::Binding {
        request: binding.request_id.as_str(),
        release: binding.release.as_str(),
        revision: binding.revision.as_str(),
        lock: binding.lock_hash.as_str(),
    };
    let candidate = review::Identity {
        release: reviewed.path.to_str().context("non-UTF8 release path")?,
        revision: reviewed.manifest.revision.as_str(),
        lock: reviewed.manifest.lock_hash.as_str(),
        guest: reviewed
            .manifest
            .guest_admission
            .as_ref()
            .map(|a| a.domain.as_str()),
        baseline: baseline.map(|v| v.as_str()),
        previous_operation: previous.map(|r| r.intent.operation.id.as_str()),
    };
    let checked = AuthorizedPlan::reviewed(
        &review,
        &bound,
        &candidate,
        &plan.effects(),
        gui,
        plan_binding,
    );
    checked.map_err(|reason| {
        let message = match reason {
            review::Denial::Unsupported => "deployment contains unclassified effects",
            review::Denial::Candidate => "approved release identity changed",
            review::Denial::Review => "source has no approved review",
            review::Denial::Source => "approval source differs",
            review::Denial::Guest => "guest approval target differs",
            review::Denial::Baseline => "stale_review: deployed baseline changed",
            review::Denial::StartedCandidate => "started approval candidate differs",
            review::Denial::Operation => "approval belongs to another durable operation",
            review::Denial::Scope => {
                // Preserve existing structured RPC diagnostics, but never turn
                // a verified denial into success if the diagnostic code disagrees.
                return approval
                    .scope
                    .check(plan)
                    .err()
                    .map(anyhow::Error::from)
                    .unwrap_or_else(|| {
                        anyhow::anyhow!("deployment effects exceed approved scope")
                    });
            }
        };
        anyhow::anyhow!(message)
    })
}

impl Coordinator {
    pub(super) fn evaluate_policy(
        &self,
        release: &Release,
        baseline: &Release,
        plan: &Plan,
        previous: Option<&Record>,
        access: Access,
    ) -> Result<(AuthorizedPlan, Grant)> {
        ensure!(
            plan.revision
                .as_ref()
                .is_none_or(|revision| revision == &release.manifest.revision),
            "plan revision differs from deployment target"
        );
        let plan_binding = plan_binding(
            &release.path,
            &baseline.path,
            release.fingerprint(),
            baseline.fingerprint(),
            &release.manifest.revision,
            plan,
        )?;

        let binding = PlanBinding::new(plan_binding);
        let decision = if access.administrative() {
            Decision::Administrative
        } else if !review_required()? {
            Decision::ReviewNotRequired
        } else {
            return self.reviewed_authorization(release, baseline, plan, previous, binding);
        };
        let checked = AuthorizedPlan::policy_exempt(&plan.effects(), gui_plan(plan), binding)
            .context("unclassified effects or invalid shutdown preservation plan")?;
        Ok((checked, Grant(decision)))
    }

    /// Load and validate the protected decision, returning its bound plan and audit authority.
    /// Recovery uses the original reviewed release; fresh review also checks the live baseline.
    fn reviewed_authorization(
        &self,
        release: &Release,
        baseline: &Release,
        plan: &Plan,
        previous: Option<&Record>,
        plan_binding: PlanBinding,
    ) -> Result<(AuthorizedPlan, Grant)> {
        let recovery_release = previous
            .map(|old| {
                let path = match &old.intent.operation.authority {
                    OperationAuthority::Reviewed { release, .. } => release,
                    _ => &old.intent.release,
                };
                Release::load(path.as_path())
            })
            .transpose()?;
        let reviewed = recovery_release.as_ref().unwrap_or(release);
        reviewed.trust()?;

        let digest = Sha256::digest(reviewed.path.as_os_str().as_encoded_bytes());
        let key = format!("{digest:x}");
        let bp = self
            .state
            .join("reviews/bindings")
            .join(format!("{key}.json"));
        state::trusted(&bp).context("activation requires a human-approved source and scope")?;
        let binding: ReleaseBinding = state::read(&bp)?;
        let rp = self.review_path(&binding.request_id);
        state::trusted(&rp)?;
        let approval: ApprovalRecord = state::read(&rp)?;

        let fingerprint: Option<BaselineFingerprint> = if previous.is_none() {
            Some(self.review_baseline_fingerprint(baseline)?)
        } else {
            None
        };
        let checked_plan = check_review(
            &approval,
            &binding,
            reviewed,
            plan,
            fingerprint.as_ref(),
            previous,
            plan_binding,
        )?;

        let grant = Grant(Decision::Reviewed {
            decision: decision(&approval)?,
            approval: Box::new(approval),
            release: binding.release,
            fingerprint: reviewed.fingerprint().clone(),
        });
        Ok((checked_plan, grant))
    }
}
