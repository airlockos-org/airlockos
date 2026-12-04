//! Domain reference observations shared by dom0 and the configuration vault.

use crate::admission::CheckStatus;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Version of the domain reference report.
#[derive(Debug, Deserialize, Serialize)]
pub enum ReferenceSchema {
    /// Report shared with the original shell setup tools.
    #[serde(rename = "airlock.domain-references.v1")]
    V1,
}

/// Setting or runtime check that produced a reference.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReferenceKind {
    /// A guest's upstream network VM.
    Netvm,
    /// A guest's GUI provider.
    Guivm,
    /// Template from which a guest inherits its system.
    Template,
    /// Provider of a configured device.
    DeviceBackend,
    /// Host-wide setting that names a VM.
    GlobalPref,
    /// Source of a qrexec policy rule.
    QrexecSource,
    /// Target of a qrexec policy rule.
    QrexecTarget,
    /// Forwarding capability of an external network VM.
    NetworkCapability,
    /// Expected upstream configuration of the stock networking VMs.
    StockNetworkChain,
}

/// One topology reference or the subject of a related runtime check.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DomainReference {
    /// Source of the observation.
    pub kind: ReferenceKind,
    /// Guest whose setting was inspected, or null for a host-wide check.
    pub domain: Option<String>,
    /// Setting name or indexed path in the evaluated topology.
    pub field: String,
    /// Referenced identity or diagnostic subject in a runtime failure.
    pub target: String,
}

/// Reference that could not be resolved or used.
#[derive(Debug, Deserialize, Serialize)]
pub struct ReferenceFailure {
    /// Reference or runtime check for which evidence failed.
    #[serde(flatten)]
    pub reference: DomainReference,
    /// Actual runtime value, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Required runtime value, when a value comparison was performed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// Diagnostic explanation, omitted for plain missing references.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<DomainReference> for ReferenceFailure {
    fn from(reference: DomainReference) -> Self {
        Self {
            reference,
            value: None,
            expected: None,
            reason: None,
        }
    }
}

/// Recorded resolution of the references in a topology. It confers no deployment authority.
#[derive(Debug, Deserialize, Serialize)]
pub struct ReferenceReport {
    /// Exact report protocol.
    pub schema: ReferenceSchema,
    /// Overall outcome, which must agree with the failure list.
    pub status: CheckStatus,
    /// Explanation of the outcome.
    pub reason: String,
    /// Topology file inspected by the reporting process.
    pub topology: PathBuf,
    /// References found in the topology.
    pub references: Vec<DomainReference>,
    /// Qubes domain names present when the check ran.
    pub existing_domains: Vec<String>,
    /// Missing references or unusable providers.
    pub missing: Vec<ReferenceFailure>,
}

impl ReferenceReport {
    /// Accept a successful report only when it records no unresolved reference.
    pub fn passed(&self) -> bool {
        self.status == CheckStatus::Passed && self.missing.is_empty()
    }
}
