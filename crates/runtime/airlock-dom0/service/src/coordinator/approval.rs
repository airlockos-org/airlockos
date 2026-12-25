//! Validate authority without consuming it; publish intent before updating its status.
//! The machine lock must span validation, publication and all external effects.
//!
//! `deployment-intent.json` holds the authoritative unfinished operation. Its preflight record
//! binds both release fingerprints, the planned effects, the protected decision
//! digest and a stable operation ID. Transaction history and `DeploymentStarted`
//! are projections: publish current intent, then the live projection, history and approval status.
//! Only successful completion of those writes yields `DurableAuthorization`.
//! A crash at any later point leaves a discoverable operation to resume/rollback.
//! Recovery creates a new attempt but preserves the operation and authority;
//! it rechecks the protected decision and bounds the newly observed plan again.
//!
//! A phase means an effect may have started, not that it completed. Neither an
//! I/O error nor a subprocess error proves that nothing happened. Resume uses
//! the Qubes/storage observation and reconciliation paths; completion
//! is recorded only after their verification. There is no exactly-once claim.
//!
//! Native v3 journals persist a stable operation identity and the complete
//! guest generation snapshot needed for recovery.
//!
//! `airlock-deployment-core` contains the Verus-checked executable review predicate,
//! complete classified effect projection and scope checks, recovery evidence/endpoint
//! decisions, owned operation identity, publication gate and exact lifecycle requests.
//! Recovery consumes that decision before publication.
//! This adapter owns
//! decoding/classification of complete wire fields, canonical hashing, policy exceptions
//! and truthful I/O acknowledgments; it is not itself verified by Verus.
//! See that crate's README for the exact theorem and trusted-boundary inventory.
//! Filesystem crash consistency, helper fencing, external replay safety
//! and eventual progress are outside the proof boundary.

use super::*;
use airlock_deployment_core::{
    effects::{GuiPreservation, ShutdownObservation, ShutdownRequest, StartRequest},
    engine::{Command as DeploymentCommand, Engine, Evidence, Route},
    operation::{
        AttemptId, AuthorityBinding, AuthorizedOperation, DurableOperation, IntentBinding,
        OperationId, PlanBinding,
    },
    plan::AuthorizedPlan,
    publication::Event,
    recovery::RecoveryDecision,
    review,
};
use airlock_nix_core::identity::BaselineFingerprint;

mod dispatch;
mod execution;
mod policy;
mod publication;
mod resources;

pub(super) use dispatch::Dispatch;
pub(crate) use execution::Configuring;
pub(super) use policy::Access;
use policy::Grant;
pub(crate) use policy::review_required;
use resources::EffectPlans;

pub(super) struct CheckedAuthorization {
    // Reviewed identity and its required status projection travel together.
    grant: Grant,
    // Complete checked impact and its immutable candidate/baseline/plan binding.
    plan: AuthorizedPlan,
    // All checked resource plans travel together across this transition.
    effects: EffectPlans,
    // Captured recovery inputs cannot be dropped to mint a fresh operation after review.
    recovery: Option<RecoveryAuthorization>,
}

/// Immutable recovery evidence captured with the freshly checked effect scope.
struct RecoveryAuthorization {
    // Prior intent supplied to the approval check, not a later caller-selected journal.
    prior: airlock_deployment_core::recovery::Journal,
    // Target loaded and fingerprinted when this plan was authorized.
    release: airlock_deployment_core::recovery::Release,
    // Possible live baseline used by this exact planning attempt.
    baseline: airlock_deployment_core::recovery::Release,
}

/// Only successful intent and approval publication permits entering activation.
pub(crate) struct DurableAuthorization {
    // Can only be constructed by consuming the checked operation and scope.
    operation: DurableOperation,
    // All checked resource plans travel together across this transition.
    effects: EffectPlans,
}

/// Checked operation identity and scope, required by the persistence adapter.
pub(super) struct AuthorizedDeployment {
    // Opaque verified value; neither journal decoding nor this adapter can construct its fields.
    operation: AuthorizedOperation,
    // All checked resource plans travel together across this transition.
    effects: EffectPlans,
    // Reviewed identity and its required status projection travel together.
    grant: Grant,
}

impl CheckedAuthorization {
    /// Allocate a fresh operation; recovery uses the decision-consuming constructor instead.
    pub(super) fn operation(self, attempt: &TransactionId) -> Result<AuthorizedDeployment> {
        ensure!(
            self.recovery.is_none(),
            "recovery requires a checked reconciliation decision"
        );
        let operation = self
            .plan
            .operation(
                AttemptId::new(attempt.as_str().to_owned()),
                AuthorityBinding::new(serde_json::to_string(&self.grant.authority())?),
            )
            .context("new deployment authority rejected")?;
        Ok(AuthorizedDeployment {
            operation,
            effects: self.effects,
            grant: self.grant,
        })
    }

    /// Recovery must consume the accepted record reconciliation as well as fresh scope checks.
    pub(super) fn recover(
        self,
        attempt: &TransactionId,
        decision: RecoveryDecision,
    ) -> Result<AuthorizedDeployment> {
        let recovery = self
            .recovery
            .context("new authorization cannot be used as recovery")?;
        let operation = self
            .plan
            .recover(
                decision,
                &recovery.prior,
                &recovery.release,
                &recovery.baseline,
                AttemptId::new(attempt.as_str().to_owned()),
                AuthorityBinding::new(serde_json::to_string(&self.grant.authority())?),
            )
            .context("recovery identity, authority or release pair changed")?;
        Ok(AuthorizedDeployment {
            operation,
            effects: self.effects,
            grant: self.grant,
        })
    }
}

impl AuthorizedDeployment {
    /// Read-only resolution uses the same original definitions later consumed by execution.
    pub(super) fn storage_plan(&self) -> &airlock_deployment_core::storage::StoragePlan {
        &self.effects.storage
    }

    /// Serialize the selected identity; the record is evidence, not an execution token.
    pub(super) fn record(&self) -> Result<DeploymentOperation> {
        Ok(DeploymentOperation {
            id: self.operation.id().as_str().to_owned().try_into()?,
            authority: self.grant.authority(),
        })
    }
}

/// Bind an attempt to the exact reviewed inputs used for pinning and execution.
pub(super) fn effect_context(
    intent: &DeploymentIntent,
) -> Result<airlock_deployment_core::operation::ExecutionContext> {
    let operation = &intent.operation;
    Ok(airlock_deployment_core::operation::ExecutionContext {
        attempt: AttemptId::new(intent.id.as_str().to_owned()),
        operation: OperationId::new(operation.id.as_str().to_owned()),
        authority: AuthorityBinding::new(serde_json::to_string(&operation.authority)?),
        plan: PlanBinding::new(record_plan_binding(intent)?),
    })
}

/// Bind the plan to both release snapshots before any journal or status publication.
pub(super) fn plan_binding(
    release: &Path,
    baseline: &Path,
    fingerprint: &ReleaseFingerprint,
    previous_fingerprint: &ReleaseFingerprint,
    revision: &airlock_nix_core::identity::GitRevision,
    plan: &Plan,
) -> Result<String> {
    #[derive(serde::Serialize)]
    struct PlanInputs<'a> {
        // Candidate release path.
        release: &'a Path,
        // Retained baseline release path.
        baseline: &'a Path,
        // Candidate manifest and topology identity.
        fingerprint: &'a ReleaseFingerprint,
        // Baseline manifest and topology identity.
        previous_fingerprint: &'a ReleaseFingerprint,
        // Exact reviewed source revision.
        revision: &'a airlock_nix_core::identity::GitRevision,
        // Complete planned effects, including retained observations.
        plan: &'a Plan,
    }

    state::digest_record(&PlanInputs {
        release,
        baseline,
        fingerprint,
        previous_fingerprint,
        revision,
        plan,
    })
}

/// Project only immutable execution inputs; phase and outcome observations may change.
pub(super) fn record_plan_binding(intent: &DeploymentIntent) -> Result<String> {
    plan_binding(
        intent.release.as_path(),
        intent.previous.as_path(),
        &intent.release_fingerprint,
        &intent.previous_fingerprint,
        &intent.revision,
        &intent.plan,
    )
}

impl Coordinator {
    /// Check the applicable review policy, then capture every resource plan before publication.
    pub(super) fn authorize(
        &self,
        release: &Release,
        baseline: &Release,
        plan: &Plan,
        previous: Option<&Record>,
        access: Access,
    ) -> Result<CheckedAuthorization> {
        let (checked, grant) = self.evaluate_policy(release, baseline, plan, previous, access)?;
        let recovery = previous
            .map(|previous| -> Result<_> {
                Ok(RecoveryAuthorization {
                    prior: super::recovery::journal(previous)?,
                    release: super::recovery::release(release)?,
                    baseline: super::recovery::release(baseline)?,
                })
            })
            .transpose()?;

        let effects =
            self.capture_resources(&checked, release, baseline, plan, recovery.is_some())?;
        Ok(CheckedAuthorization {
            grant,
            plan: checked,
            effects,
            recovery,
        })
    }
}

#[cfg(test)]
mod tests;
