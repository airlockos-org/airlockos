//! Publish intent and every required projection before issuing a durable execution token.

use super::*;

/// The typed records written during one durable authorization publication.
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(super) enum IntentWrite<'a> {
    /// Authoritative deployment intent or its history copy.
    Journal(&'a Record),
    /// Protected approval status projected from the recorded intent.
    Approval(&'a ApprovalRecord),
}

impl Coordinator {
    /// Publish the authoritative intent and repairable projections before effects.
    ///
    /// An error may follow a successful rename. Never infer non-publication from
    /// an error: discard the in-memory attempt and recover from the protected deployment journal.
    pub(in crate::coordinator) fn publish_intent(
        &self,
        record: &Record,
        authorization: AuthorizedDeployment,
    ) -> Result<DurableAuthorization> {
        self.publish_intent_with(record, authorization, &mut |path, value| {
            state::save(path, &value)
        })
    }

    pub(super) fn publish_intent_with(
        &self,
        record: &Record,
        authorization: AuthorizedDeployment,
        save: &mut impl FnMut(&Path, IntentWrite<'_>) -> Result<()>,
    ) -> Result<DurableAuthorization> {
        crate::coordinator::staging::current_snapshot(&record.intent)?;
        let operation = &record.intent.operation;
        ensure!(
            operation.authority == authorization.grant.authority(),
            "intent authority differs"
        );
        if matches!(operation.authority, OperationAuthority::ReviewNotRequired) {
            ensure!(
                !review_required()?,
                "deployment review exemption was revoked"
            );
        }
        ensure!(
            record.progress.phase == Phase::Preflight,
            "intent must precede activation"
        );
        let mut durable = authorization
            .operation
            .publication(
                &AttemptId::new(record.intent.id.as_str().to_owned()),
                &OperationId::new(operation.id.as_str().to_owned()),
                &AuthorityBinding::new(serde_json::to_string(&operation.authority)?),
                &PlanBinding::new(record_plan_binding(&record.intent)?),
                IntentBinding::new(state::digest(&serde_json::to_value(record)?)?),
            )
            .context("authorized operation or plan differs from intent")?;
        self.journal()
            .write_projections(record, |path, record| {
                save(path, IntentWrite::Journal(record))
            })
            .inspect_err(|_| durable.advance(Event::Interrupted))?;
        durable.advance(Event::IntentSaved);

        if let Some(mut approval) = authorization.grant.into_approval() {
            let OperationAuthority::Reviewed { release, .. } = &operation.authority else {
                bail!("reviewed intent required");
            };
            approval.status = ApprovalStatus::DeploymentStarted;
            approval.release = Some(release.clone());
            approval.started_at.get_or_insert_with(state::now);
            approval.deployment_operation = Some(operation.id.clone());
            save(
                &self.review_path(&approval.request_id),
                IntentWrite::Approval(&approval),
            )
            .inspect_err(|_| durable.advance(Event::Interrupted))?;
        }
        durable.advance(Event::ApprovalSaved);
        Ok(DurableAuthorization {
            operation: durable,
            effects: authorization.effects,
        })
    }
}
