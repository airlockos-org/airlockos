//! Pool lifecycle operations run under a single admission lock. Collection must
//! finish tracing every protection before the first deletion. Compaction discards
//! its planning snapshot and observes fresh physical pins after publication.

mod collection;

mod compaction;

mod inventory;

mod recovery;

mod retirement;

mod status;

pub use collection::CollectionReport;
pub(super) use compaction::Compaction;

use crate::{
    fs::LockedPool,
    segments::{self, VerifiedOperation},
};
use airlock_deployment_core::retention::Protection;
use anyhow::Result;

impl LockedPool {
    pub(crate) fn status(&self) -> Result<status::PoolStatus> {
        status::observe(self.root())
    }

    pub(crate) fn collect(
        &self,
        keep: usize,
        references: Vec<Protection>,
    ) -> Result<VerifiedOperation<CollectionReport>> {
        segments::with_verification(|| collection::collect(self.root(), keep, references))
    }

    pub(crate) fn recover(&self) -> Result<VerifiedOperation<recovery::RecoveryReport>> {
        segments::with_verification(|| recovery::recover(self.root()))
    }

    pub(crate) fn compact(
        &self,
        request: Compaction,
    ) -> Result<VerifiedOperation<compaction::CompactionReport>> {
        segments::with_verification(|| request.execute(self.root()))
    }
}
