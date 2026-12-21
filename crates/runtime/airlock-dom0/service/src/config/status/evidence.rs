//! Decode producer reports and interpret deployment identities, stages and restart evidence.

use super::*;

/// Preserve a complete producer report or the fields from a partial status snapshot.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum AttemptEvidence<T> {
    Report(Box<T>),
    Summary(AttemptObservation),
}

#[derive(Deserialize, Serialize)]
pub(super) struct AttemptObservation {
    /// Report family when old or partial evidence includes its schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: Option<AttemptSchema>,
    /// Observed outcome of the attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<CheckStatus>,
    /// Correlation identity when the attempt recorded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    deployment_id: Option<String>,
    /// Candidate spelling, which need not be an admitted revision in display-only evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate_commit: Option<String>,
    /// Optional diagnostics from a partial producer record.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl AttemptEvidence<ApplyReport> {
    pub(super) fn passed(&self) -> bool {
        match self {
            Self::Report(report) => {
                report.attempt.schema == AttemptSchema::Apply
                    && report.attempt.status == CheckStatus::Passed
                    && matches!(report.stage.as_str(), "full" | "deploy")
            }
            Self::Summary(summary) => {
                summary.schema == Some(AttemptSchema::Apply)
                    && summary.status == Some(CheckStatus::Passed)
                    && summary
                        .details
                        .get("stage")
                        .is_none_or(|stage| matches!(stage.as_str(), Some("full" | "deploy")))
            }
        }
    }
}

/// Native setup emits a complete report. The aggregate boot and early setup paths emit summaries.
#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum SetupEvidence {
    Native(Box<report::SetupReport>),
    Summary(SetupObservation),
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct SetupObservation {
    /// Outcome supplied by complete and partial setup producers.
    #[serde(flatten)]
    summary: SetupSummary,
    /// Deferred restart evidence included by some producers.
    #[serde(flatten)]
    restarts: RestartObservation,
    /// Extra details included by the aggregate boot and setup reporters.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl SetupEvidence {
    pub(super) fn passed(&self) -> bool {
        match self {
            Self::Native(report) => report.status == CheckStatus::Passed,
            Self::Summary(report) => report.summary.status == AttemptStatus::Passed,
        }
    }

    pub(super) fn restarts(&self) -> RestartObservation {
        match self {
            Self::Native(report) => RestartObservation {
                restart_required: Some(report.restart_required),
                restart_actions: Some(report.restart_actions.clone()),
            },
            Self::Summary(report) => report.restarts.clone(),
        }
    }
}

/// Allow a complete evaluated plan and partial observational receipts from the host path.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(super) enum PlanEvidence {
    Full(SystemPlan),
    Partial(PartialPlan),
}

#[derive(Deserialize, Serialize)]
pub(super) struct PartialPlan {
    /// Pending reboot observations may precede capture of a full evaluated plan.
    #[serde(flatten)]
    reboot: RebootEvidence,
    /// Live actions when a partial writer has already supplied them.
    #[serde(skip_serializing_if = "Option::is_none")]
    live_actions: Option<Vec<PlanAction>>,
    /// Other evaluator metadata kept for the operator.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl PlanEvidence {
    pub(super) fn reboot(&self) -> RebootEvidence {
        match self {
            Self::Full(plan) => RebootEvidence::from(plan),
            Self::Partial(plan) => plan.reboot.clone(),
        }
    }
}

/// Status includes the evaluated host declaration, whose open component settings remain evidence.
#[derive(Deserialize, Serialize)]
pub(super) struct SystemEvidence {
    /// Version of the normalized machine declaration.
    schema: system::Schema,
    /// Evaluator-generated host component settings, including upstream extensions.
    dom0: BTreeMap<String, Value>,
    /// Evaluated plan when included in the saved declaration.
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<PlanEvidence>,
    /// Other properties emitted by the evaluator.
    #[serde(flatten)]
    details: BTreeMap<String, Value>,
}

impl DeploymentEvidence {
    /// Missing pairs are allowed. A present record must match its companion.
    pub(super) fn validate(&self) -> Result<()> {
        for (record, receipt) in [
            (&self.current, &self.current_apply),
            (&self.last_attempt, &self.last_apply_result),
        ] {
            let identity = match record {
                Some(AttemptEvidence::Report(value)) => Some(value.attempt.deployment_id.as_str()),
                Some(AttemptEvidence::Summary(value)) => value.deployment_id.as_deref(),
                None => None,
            };
            let confirmed = match receipt {
                Some(AttemptEvidence::Report(value)) => Some(value.attempt.deployment_id.as_str()),
                Some(AttemptEvidence::Summary(value)) => value.deployment_id.as_deref(),
                None => None,
            };
            ensure!(
                (record.is_none() && receipt.is_none())
                    || (identity.is_some_and(|id| !id.is_empty()) && identity == confirmed),
                "inconsistent deployment and apply receipt"
            );
        }

        Ok(())
    }
}
