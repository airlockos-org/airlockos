//! Result envelopes for the existing machine and guest deployment RPCs.
//! The caller still checks the source and authorised impact of the returned plan.

use super::super::{Error, Result, require};
use crate::{
    admission::{AdmissionReceipt, TransferCounts},
    identity::{GitRevision, GuestName, LockHash, PreparedPlanId, ReviewId},
    review::DeploymentPlan,
    store_path::StorePath,
    wire::string_enum,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Dom0's request for the missing subset of a frozen release or build inventory.
#[derive(Deserialize, Serialize)]
pub struct MissingTransferPaths {
    /// Version echoed from the operation that opened the transport.
    pub schema: String,
    /// Distinct store paths required by the receiver.
    pub missing: Vec<StorePath>,
}

impl MissingTransferPaths {
    /// Check that this reply belongs to the transport and only requests offered objects.
    pub fn check(&self, schema: &str, offered: &BTreeMap<StorePath, u64>) -> Result<()> {
        require(
            self.schema == schema,
            "unsupported inventory response schema",
        )?;
        require(
            self.missing.iter().collect::<BTreeSet<_>>().len() == self.missing.len()
                && self.missing.iter().all(|path| offered.contains_key(path)),
            "invalid dom0 missing-object inventory",
        )
    }
}

string_enum! {
    /// Supported machine release transfer protocol.
    pub enum MachineDeploymentSchema ("machine deployment schema") {
        /// Transport release with separate guest storage admissions.
        V2 => "airlock.sys-ctrl-machine-release.v2",
    }
}

string_enum! {
    /// Runtime family selected by the installed system.
    #[derive(Default)]
    pub enum ReleaseProfile ("machine deployment profile") {
        /// Physical machine booted from the live USB image.
        #[default]
        UsbLab => "usb-lab",
        /// Locally virtualized machine used for development.
        QemuLab => "qemu-lab",
    }
}

/// Header shared by sys-ctrl and dom0 for both streamed and prepared deployment requests.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineDeploymentRequest {
    /// Exact supported transport release protocol.
    pub schema: MachineDeploymentSchema,
    /// Immutable Nix transport object that contains the release manifest.
    pub release: StorePath,
    /// Exact source commit approved for the operation.
    pub revision: GitRevision,
    /// Dependency lock associated with the approved source.
    pub lock_hash: LockHash,
    /// Machine family that must match the manifest and local system.
    pub profile: ReleaseProfile,
    /// Complete transfer inventory, present for streamed requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<BTreeMap<StorePath, u64>>,
    /// Guest artifact claims that dom0 checks against protected storage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipts: Option<BTreeMap<GuestName, AdmissionReceipt>>,
    /// Existing checked plan to revalidate before applying without a stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared: Option<PreparedPlanId>,
    /// Correlation identity of the human approval to verify in dom0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_authorization: Option<ReviewId>,
}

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

/// Measurements made during planning and artifact import, in seconds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PlanningTimings {
    /// Time spent validating the missing-object inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inventory_validation_seconds: Option<f64>,
    /// Time spent receiving, decompressing and importing the payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer_decompress_import_seconds: Option<f64>,
    /// Time spent checking a previously prepared plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared_check_seconds: Option<f64>,
    /// Time spent querying package metadata on the controller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_metadata_seconds: Option<f64>,
    /// Other named duration measurements reported by host publication.
    #[serde(flatten)]
    pub host: BTreeMap<String, f64>,
}

/// Time spent building, preserving the integer zero used when compilation was skipped.
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BuildSeconds {
    /// Whole seconds reported for an operation that skipped compilation.
    Whole(
        /// Seconds encoded as a JSON integer, normally zero.
        u64,
    ),
    /// Measured time spent compiling artifacts, in seconds.
    Measured(
        /// Elapsed duration with subsecond precision.
        f64,
    ),
}

/// Fields reported by the guest and machine planning transports.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PlanReport {
    /// Transport version, included with machine release evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<MachineDeploymentSchema>,
    /// Local candidate produced by machine admission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<PathBuf>,
    /// Transfer counts, present for a machine transport.
    #[serde(flatten)]
    pub counts: Option<TransferCounts>,
    /// Timing measurements collected for this route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<PlanningTimings>,
    /// Whether a saved candidate passed a fresh state check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepared_reused: Option<bool>,
    /// Whether the request changed only runtime settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings_only: Option<bool>,
    /// Time spent compiling artifacts, including zero for build-free routes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_seconds: Option<BuildSeconds>,
}

/// Effects returned by a completed planning request and its typed report.
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    try_from = "PlanFields<Report, C>",
    bound(deserialize = "Report: Deserialize<'de>, C: Deserialize<'de>")
)]
pub struct PlannedDeployment<Report, C>(
    /// Required effects and transport report.
    PlanFields<Report, C>,
);

#[derive(Debug, Serialize, Deserialize)]
struct PlanFields<Report, C> {
    /// Required on every successful plan, including a plan with no changes.
    plan: DeploymentPlan<C>,
    /// Transport artifact tied to this plan, when the request transferred a release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_release: Option<StorePath>,
    /// Protected plan token published for a later apply.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "prepared_token"
    )]
    prepared: Option<PreparedPlanId>,
    /// Candidate published by the local guest-plan endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    candidate: Option<PathBuf>,
    /// A detached unit is only accepted by the activation reply.
    #[serde(
        rename = "unit",
        default,
        skip_serializing,
        deserialize_with = "unexpected_unit"
    )]
    _unit: (),
    /// Route-specific evidence carried at the top level on the wire.
    #[serde(flatten)]
    report: Report,
}

impl<Report, C> TryFrom<PlanFields<Report, C>> for PlannedDeployment<Report, C> {
    type Error = Error;

    fn try_from(fields: PlanFields<Report, C>) -> Result<Self> {
        require(
            fields.prepared.is_none() || fields.source_release.is_some(),
            "prepared plan is missing its transport release",
        )?;
        Ok(Self(fields))
    }
}

/// Reject a detached unit when decoding a plan directly.
fn unexpected_unit<'de, D: serde::Deserializer<'de>>(_: D) -> std::result::Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "unexpected unit in planning reply",
    ))
}

impl<Report, C> PlannedDeployment<Report, C> {
    /// Assemble a planning result with its transport report.
    pub fn new(plan: DeploymentPlan<C>, report: Report) -> Self {
        Self(PlanFields {
            plan,
            source_release: None,
            prepared: None,
            candidate: None,
            _unit: (),
            report,
        })
    }

    /// Borrow transfer evidence alongside the checked plan.
    pub fn report(&self) -> &Report {
        &self.0.report
    }

    /// Borrow the report to add observations without changing the checked effects.
    pub fn report_mut(&mut self) -> &mut Report {
        &mut self.0.report
    }

    /// Bind the result to the transported release and its reusable plan, if one was saved.
    pub fn for_release(mut self, release: StorePath, prepared: Option<PreparedPlanId>) -> Self {
        self.0.source_release = Some(release);
        self.0.prepared = prepared;
        self
    }

    /// Attach the local candidate produced by guest planning.
    pub fn for_candidate(mut self, candidate: PathBuf) -> Self {
        self.0.candidate = Some(candidate);
        self
    }

    /// Borrow the guest candidate path so a caller can verify its local namespace.
    pub fn candidate(&self) -> Option<&Path> {
        self.0.candidate.as_deref()
    }

    /// Return a reusable token only for the matching transport release.
    pub fn prepared_for(&self, release: &StorePath) -> Option<&PreparedPlanId> {
        self.0
            .source_release
            .as_ref()
            .filter(|source| *source == release)?;
        self.0.prepared.as_ref()
    }

    /// Borrow the effects for source binding and approval scope checks.
    pub fn plan(&self) -> &DeploymentPlan<C> {
        &self.0.plan
    }
}

/// Refuse a present null token. Omission selects ordinary planning or activation.
fn prepared_token<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> std::result::Result<Option<PreparedPlanId>, D::Error> {
    PreparedPlanId::deserialize(decoder).map(Some)
}

/// Receipt for a detached activation. The unit identifies the accepted start request.
#[derive(Debug, Serialize, Deserialize)]
#[serde(bound(deserialize = "Report: Deserialize<'de>, C: Deserialize<'de>"))]
pub struct StartedDeployment<Report, C> {
    /// Unit handed back only after systemd accepted the command.
    pub unit: DeploymentUnit,
    /// Candidate effects associated with this activation.
    #[serde(flatten)]
    pub planned: PlannedDeployment<Report, C>,
}
