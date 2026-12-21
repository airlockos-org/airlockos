//! Transport for the setup session and its locally selected reconciliation helpers.
use super::*;

impl crate::setup_config::Invocation<'_> {
    pub(crate) fn execute(self) -> Result<Captured> {
        self.runner().capture_inner(
            OsStr::new(self.program()),
            self.args(),
            Duration::from_secs(600),
            self.environment(),
        )
    }
}

use airlock_machine_planning::ipc_policy::{RefreshKind, RefreshRequest};

impl Runner {
    /// The upstream request fixes the service name and allowed policy transitions.
    pub(crate) fn refresh_policy(
        request: &RefreshRequest,
        kind: Option<RefreshKind>,
    ) -> Result<bool> {
        let args = match kind {
            Some(kind) => request.arguments(kind),
            None => request.active_arguments(),
        }
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>();
        let output = Self::default().capture("systemctl", &args, Duration::from_secs(60), &[])?;
        Ok(!output.limited && output.status.success())
    }
}
