//! Reuse machine transport without granting deployment or a general import endpoint.
//! The wrapper admits only sys-ctrl; protected review is mandatory even on development images.

use super::*;
use airlock_nix_core::{
    admission::TransferCounts,
    build_cache::{
        BuildPreparationTimings, MAX_BYTES, Request, SCHEMA, TransferredBuildPreparation,
    },
};

impl Receiver {
    /// Authenticate before receiving bytes, then let the locked coordinator publish checked inputs.
    pub(super) fn build_cache(
        &self,
        input: &mut transfer::Input,
    ) -> Result<TransferredBuildPreparation> {
        let request: Request = message(input, process::LIMIT as u64)?;
        request.validate()?;
        let mut lock = self.transfer_lock(Some(&request.review_authorization))?;
        let approval = self.check_approval(
            &request.review_authorization,
            &request.revision,
            &request.lock_hash,
        )?;
        ensure!(
            approval.binding == crate::coordinator::Coordinator::build_binding(&request),
            "build publication differs from approved source or target"
        );
        let imported =
            self.import_paths(&request.metadata, SCHEMA, input, Some(&mut lock), MAX_BYTES)?;
        lock.update_phase("Preparing pool build admission".into())?;
        let preparation =
            self.engine_json(&self.engine, EngineAction::PrepareBuild, Some(&request))?;

        Ok(TransferredBuildPreparation {
            counts: TransferCounts {
                paths_transferred: imported.missing.len(),
                nar_bytes: imported.imported.nar_bytes,
                compressed_bytes: imported.imported.compressed_bytes,
            },
            timings: BuildPreparationTimings {
                inventory_seconds: imported.inventory_seconds,
                import_seconds: imported.import_seconds,
            },
            preparation,
        })
    }
}
