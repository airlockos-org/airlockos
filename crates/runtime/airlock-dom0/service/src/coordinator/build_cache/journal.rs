//! Durable stages shared by preparation, receive, retry, and retirement.

use super::*;
use crate::store::BuildPublicationObservation;
use airlock_nix_core::{
    admission::AdmissionReceipt,
    build_cache::{BuildPublicationReceipt, BuilderDescriptor, PublicationSchema},
};
use serde::{Deserialize, Serialize};

/// Source, boot and review identity that must remain valid on each attempt.
#[derive(Deserialize, Serialize)]
pub(super) struct Journal {
    /// The recognized build-publication format.
    pub(super) schema: PublicationSchema,
    /// Exact requested build and object inventory.
    pub(super) request: Request,
    /// Content digest of the original request.
    pub(super) request_hash: LockHash,
    /// Digest of the checked dom0 approval record.
    pub(super) approval_hash: LockHash,
    /// Boot whose review permitted this request.
    pub(super) boot_id: BootId,
    /// Host GC root that retains the recipe until pool admission owns it.
    pub(super) metadata_root: PathBuf,
    /// Durable publication state and the evidence required by that state.
    #[serde(flatten)]
    pub(super) stage: Stage,
    /// Informational progress retained from the preceding attempt.
    pub(super) previous_progress: Option<Progress>,
}

/// Completed steps retained for display after a build publication is interrupted.
#[derive(Default, Deserialize, Serialize)]
pub(super) struct Progress {
    /// Admission receipt from the pool.
    #[serde(skip_serializing_if = "Option::is_none")]
    admission: Option<AdmissionReceipt>,
    /// Controller's new verified builder descriptor.
    #[serde(rename = "sys-ctrl", skip_serializing_if = "Option::is_none")]
    controller: Option<BuilderDescriptor>,
    /// Assistant's new verified builder descriptor.
    #[serde(rename = "usr-assistant", skip_serializing_if = "Option::is_none")]
    assistant: Option<BuilderDescriptor>,
}

impl Progress {
    /// Replace the observation for the corresponding completed step.
    pub(super) fn record(&mut self, observation: BuildPublicationObservation<'_>) {
        match observation {
            BuildPublicationObservation::Admission(receipt) => {
                self.admission = Some(receipt.clone())
            }
            BuildPublicationObservation::Controller(view) => self.controller = Some(view.clone()),
            BuildPublicationObservation::Assistant(view) => self.assistant = Some(view.clone()),
        }
    }
}

/// Exact attempt acknowledged by the publication gate.
#[derive(Deserialize, Serialize)]
pub(super) struct Attempt {
    /// Boot, process and clock identity of this invocation.
    pub(super) attempt: String,
    /// Digest binding this invocation to its request and approval.
    pub(super) binding: LockHash,
    /// Observation of each completed storage step.
    pub(super) progress: Progress,
}

/// A durable outcome carries the fields that its recovery path needs.
#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Stage {
    /// Recipe is pinned, with no bulk transfer in progress.
    Prepared,
    /// Intent is saved before approving the start of transfer.
    Receiving {
        /// Attempt whose intent has been saved.
        #[serde(flatten)]
        active: Attempt,
    },
    /// Intent and source approval were saved before storage effects.
    Authorized {
        /// Attempt authorized to produce the storage observations.
        #[serde(flatten)]
        active: Attempt,
    },
    /// Failed attempt that retains its inputs for a fresh authorization check.
    Interrupted {
        /// Attempt that encountered an error.
        #[serde(flatten)]
        active: Attempt,
        /// Error reported to the caller and preserved for diagnosis.
        error: String,
    },
    /// Both views and the completed pool receipt are durable.
    Committed {
        /// Successful attempt that committed the receipt.
        #[serde(flatten)]
        active: Attempt,
        /// Commit evidence used to check a later cache hit.
        receipt: Box<BuildPublicationReceipt>,
    },
    /// Storage cleanup owns the remaining root and must finish retirement.
    Retiring,
}

impl Journal {
    /// Recheck the filename's content identity before using a durable record.
    pub(super) fn check_request(&self, identity: &LockHash) -> Result<()> {
        self.request.validate()?;
        ensure!(
            self.request_hash == *identity && self.request.fingerprint()? == *identity,
            "build preparation record identity differs"
        );
        Ok(())
    }
}

impl Stage {
    /// Keep progress separate from the durable receipt.
    pub(super) fn into_progress(self) -> Option<Progress> {
        match self {
            Self::Receiving { active }
            | Self::Authorized { active }
            | Self::Interrupted { active, .. }
            | Self::Committed { active, .. } => Some(active.progress),
            Self::Prepared | Self::Retiring => None,
        }
    }
}
