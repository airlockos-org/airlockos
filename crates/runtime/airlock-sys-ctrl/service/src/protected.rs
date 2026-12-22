//! Protected review RPCs and the preparation lease held across build and submission.
use crate::{Error, Result, decode, process, require, review::Grant};
use airlock_machine_core::model::{
    MachineFailureStatus, PreparationReply, ReviewControl, ReviewStatus,
};
use airlock_nix_core::identity::ReviewId;
use serde::de::DeserializeOwned;
use std::{thread, time::Duration};

pub(crate) fn control<T: DeserializeOwned>(request: &ReviewControl) -> Result<T> {
    let started = std::time::Instant::now();
    let mut waiting = None;
    loop {
        match airlock_nix_core::runtime::process::rpc_decoded(
            "airlock.Ctrl.ReviewControl",
            request,
            Some(Duration::from_secs(10)),
        ) {
            Err(Error::Remote { details, .. })
                if details
                    .process_reply::<MachineFailureStatus>()
                    .is_some_and(|status| status.maintenance_is_busy())
                    && started.elapsed() < Duration::from_secs(900) =>
            {
                waiting.get_or_insert_with(|| {
                    airlock_nix_core::runtime::progress::Span::start("waiting_for_maintenance")
                });
                thread::sleep(Duration::from_secs(1));
            }
            result => {
                if let Some(waiting) = waiting {
                    waiting.complete();
                }
                return result;
            }
        }
    }
}

/// Own the existing authenticated control channel while a reviewed build is active.
/// Closing it releases dom0's shared preparation lock even after controller death.
pub(crate) struct Preparation {
    // The guarded qrexec child owns both pipe ends until release is acknowledged.
    child: process::OwnedChild,
    // Review that must match both ends of the lease.
    review: ReviewId,
    // Retain the response pipe so normal release cannot cause SIGPIPE in dom0.
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl Preparation {
    /// Wait for earlier maintenance, then require protected source authentication.
    pub(crate) fn start(grant: &Grant) -> Result<Self> {
        use std::process::{Command, Stdio};
        let mut child = process::OwnedChild(
            Command::new("qrexec-client-vm")
                .args(["dom0", "airlock.Ctrl.ReviewControl"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        airlock_nix_core::artifact::write_message(
            child
                .0
                .stdin
                .as_mut()
                .ok_or_else(|| Error::Message("preparation stdin unavailable".into()))?,
            &ReviewControl::Preparation {
                request_id: grant.id().clone(),
                revision: grant.header().revision.clone(),
                lock_hash: grant.header().lock_hash.clone(),
            },
        )
        .map_err(|error| Error::Message(error.to_string()))?;
        let mut output = std::io::BufReader::new(
            child
                .0
                .stdout
                .take()
                .ok_or_else(|| Error::Message("preparation stdout unavailable".into()))?,
        );
        let ready: PreparationReply = airlock_nix_core::artifact::read_message(&mut output)
            .map_err(|error| Error::Message(error.to_string()))?;
        require(
            matches!(ready, PreparationReply::Preparing { request_id } if request_id == *grant.id()),
            "preparation lifetime was not authenticated",
        )?;
        Ok(Self {
            child,
            review: grant.id().clone(),
            output,
        })
    }

    /// Close the lease explicitly and check acknowledgement on the normal path.
    pub(crate) fn finish(mut self) -> Result<()> {
        drop(self.child.0.stdin.take());
        use std::io::Read;
        let mut bytes = Vec::new();
        self.output.by_ref().take(65537).read_to_end(&mut bytes)?;
        require(
            bytes.len() <= 65536,
            "preparation release exceeds response limit",
        )?;
        let released: PreparationReply = decode(&bytes)?;
        require(
            matches!(released, PreparationReply::Released { request_id } if request_id == self.review)
                && self.child.0.wait()?.success(),
            "preparation lifetime release failed",
        )
    }
}

pub(crate) fn deployment_status(auth: &ReviewId) -> Result<ReviewStatus> {
    let latest: ReviewStatus = control(&ReviewControl::Status {
        request_id: auth.clone(),
    })?;
    require(
        latest.approval.request_id == *auth,
        "review status belongs to a different job",
    )?;
    Ok(latest)
}
