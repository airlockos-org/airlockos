//! Freeze the journal inputs after preflight or when reopening an attempt for verification.
//! The context is evidence only. Every effect still requires its own durable authorization.

use super::*;
use airlock_deployment_core::operation::ExecutionContext;

/// One attempt whose progress may advance without changing the inputs to its effect checks.
pub(super) struct Deployment {
    // Keep ownership here so nothing can replace the plan under a cached context.
    record: Record,
    // Derived once from this exact attempt, including its authority and canonical plan digest.
    context: ExecutionContext,
}

impl Deployment {
    pub(super) fn new(record: Record) -> Result<Self> {
        let context = approval::effect_context(&record.intent)?;
        Ok(Self { record, context })
    }

    pub(super) fn intent(&self) -> &DeploymentIntent {
        &self.record.intent
    }

    /// New activations always capture the pre-disruption guest set, even when empty.
    pub(super) fn gui_snapshots(&self) -> Result<&BTreeMap<GuestName, GuiSnapshot>> {
        self.intent()
            .gui_preserved
            .as_ref()
            .context("missing preflight GUI snapshots")
    }

    pub(super) fn context(&self) -> &ExecutionContext {
        &self.context
    }

    pub(super) fn progress_mut(&mut self) -> &mut DeploymentProgress {
        &mut self.record.progress
    }

    pub(super) fn record(&self) -> &Record {
        &self.record
    }

    pub(super) fn into_record(self) -> Record {
        self.record
    }
}
