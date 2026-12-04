//! Common header for VM setup evidence consumed by configuration apply and archival.

use super::AttemptStatus;
use serde::{Deserialize, Serialize};

/// Envelope version of the setup command, shared by setup and its observers.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum SetupSchema {
    /// Native and compatibility setup results.
    #[serde(rename = "airlock.setup-config.v1")]
    V1,
}

/// Outcome available from native reports, legacy reports and the pending placeholder.
/// This is a summary of progress, independent of boot's checked run and topology bindings.
#[derive(Clone, Deserialize, Serialize)]
pub struct SetupSummary {
    /// Supported setup result format.
    pub schema: SetupSchema,
    /// Explicit outcome of the attempt.
    pub status: AttemptStatus,
    /// Explanation where the writer provided one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
