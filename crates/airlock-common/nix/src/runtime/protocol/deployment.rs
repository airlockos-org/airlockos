//! Result envelopes for the existing machine and guest deployment RPCs.
//! The caller still checks the source and authorised impact of the returned plan.

use super::super::{Error, Result, require};
use crate::review::DeploymentPlan;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Systemd unit created by dom0 for one detached deployment command.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct DeploymentUnit(
    /// Existing wire spelling, without the implicit systemd service suffix.
    String,
);

impl DeploymentUnit {
    /// Construct the same unit name passed to systemd-run.
    pub fn new(pid: u32, timestamp: u128) -> Self {
        Self(format!("airlock-machine-deploy-{pid}-{timestamp}"))
    }

    /// Borrow the name used to start the unit.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DeploymentUnit {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        let parsed = value
            .strip_prefix("airlock-machine-deploy-")
            .and_then(|s| s.split_once('-'))
            .and_then(|(pid, stamp)| Some(Self::new(pid.parse().ok()?, stamp.parse().ok()?)));
        parsed
            .filter(|unit| unit.as_str() == value)
            .ok_or_else(|| Error::Message("invalid detached deployment unit".into()))
    }
}

/// Effects returned by a completed planning request and its transport-specific metadata.
#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "PlanFields")]
pub struct PlannedDeployment(PlanFields);

#[derive(Debug, Serialize, Deserialize)]
struct PlanFields {
    /// Required on every successful plan, including a plan with no changes.
    plan: DeploymentPlan,
    /// Additional fields for the particular guest or machine transport.
    #[serde(flatten)]
    details: Map<String, Value>,
}

impl TryFrom<PlanFields> for PlannedDeployment {
    type Error = Error;

    fn try_from(fields: PlanFields) -> Result<Self> {
        require(
            !fields.details.contains_key("unit") && !fields.details.contains_key("plan"),
            "planning metadata cannot supply a deployment unit or a second plan",
        )?;
        Ok(Self(fields))
    }
}

impl PlannedDeployment {
    /// Assemble a planning result using the plan produced by the coordinator.
    pub fn new(plan: DeploymentPlan, metadata: Value) -> Result<Self> {
        PlanFields {
            plan,
            details: serde_json::from_value(metadata)?,
        }
        .try_into()
    }

    /// Borrow the effects for source binding and approval scope checks.
    pub fn plan(&self) -> &DeploymentPlan {
        &self.0.plan
    }
}

/// Receipt for a detached activation. The unit identifies the accepted start request.
#[derive(Debug, Serialize, Deserialize)]
pub struct StartedDeployment {
    /// Candidate effects associated with this activation.
    #[serde(flatten)]
    pub planned: PlannedDeployment,
    /// Unit handed back only after systemd accepted the command.
    pub unit: DeploymentUnit,
}
