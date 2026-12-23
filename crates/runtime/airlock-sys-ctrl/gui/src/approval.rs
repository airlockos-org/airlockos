//! The review window displays a source-bound request and returns a human decision.
//! Wire validation is shared with the controller; only dom0 grants authority.

use crate::model::Review;
use airlock_nix_core::{
    identity::{GuestName, ReviewId},
    review::{DeploymentTarget, ResponseSchema, ReviewRequest, ReviewResponse, Scope},
    state::read_json,
};
use anyhow::{Result, anyhow, ensure};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

pub use airlock_nix_core::review::Decision as ApprovalDecision;

/// Shared decision slot read by the launcher after the review window closes.
pub type Reply = Arc<Mutex<ReviewResponse>>;

pub const REBOOT_NOTICE: &str =
    "May be required. Confirmed after building; you choose when to restart.";

/// Validated approval request, editable scope and response slot for one review window.
pub struct Session {
    /// Validated launch request bound to the displayed source review.
    request: ReviewRequest,
    /// Editable VM scope text parsed when constructing the final decision.
    pub allowed_vms: String,
    /// Shared response slot consumed by the launching controller after window exit.
    reply: Reply,
    // Source visibility is fixed when the request is bound to the displayed review.
    opaque: Option<&'static str>,
}

impl Session {
    /// Bind the reply to the validated input once. Closing without a choice cancels it.
    pub fn load(path: &Path, review: &Review) -> Result<Self> {
        let request: ReviewRequest = read_json(path, 65536)?;
        ensure!(
            request.baseline().as_str() == review.baseline.commit
                && request.source().revision.as_str() == review.candidate.commit
                && Some(request.source().lock_hash.as_str()) == review.lock_hash.as_deref(),
            "approval request differs from reviewed source"
        );

        Self::new(request, review)
    }

    fn new(request: ReviewRequest, review: &Review) -> Result<Self> {
        let allowed_vms = request
            .scope()
            .allowed_vms()
            .iter()
            .map(|name| name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let reply = ReviewResponse {
            schema: ResponseSchema::V1,
            request_id: request.request_id().clone(),
            revision: request.source().revision.clone(),
            lock_hash: request.source().lock_hash.clone(),
            review_fingerprint: review.fingerprint().parse()?,
            decision: ApprovalDecision::Cancelled,
            scope: request.scope().clone(),
        };
        Ok(Self {
            request,
            allowed_vms,
            reply: Arc::new(Mutex::new(reply)),
            opaque: review.opaque_blocker(),
        })
    }

    /// Keep the result available to the launcher after the window is dropped.
    pub fn reply(&self) -> Reply {
        Arc::clone(&self.reply)
    }

    /// Parse edited names with the controller's VM grammar and scope constraints.
    ///
    /// Approval covers a possible required reboot; the user still controls when it happens.
    fn scope(&self) -> Option<Scope> {
        let names = self
            .allowed_vms
            .split([',', ' ', '\n'])
            .filter(|s| !s.is_empty())
            .map(str::parse)
            .collect::<airlock_nix_core::Result<Vec<_>>>()
            .ok()?;
        Scope::new(names, true).ok()
    }

    /// Check the same pre-build conditions for button state and final submission.
    pub fn approval_scope(&self) -> std::result::Result<Scope, &'static str> {
        let scope = self
            .scope()
            .ok_or("Enter valid permitted VM names in Deployment scope.")?;
        if let Some(reason) = self.opaque {
            return Err(reason);
        }
        Ok(scope)
    }

    /// Only an explicit approval can change the scope supplied by the controller.
    pub fn finish(&self, decision: ApprovalDecision) -> Result<()> {
        let scope = if decision == ApprovalDecision::Approve {
            self.approval_scope()
                .map_err(|reason| anyhow!("{reason}"))?
        } else {
            self.request.scope().clone()
        };
        let mut reply = self
            .reply
            .lock()
            .map_err(|_| anyhow!("approval reply is unavailable"))?;
        ensure!(
            reply.decision == ApprovalDecision::Cancelled,
            "approval already recorded"
        );
        reply.scope = scope;
        reply.decision = decision;
        Ok(())
    }

    /// Append the current approval scope to the complete review text for clipboard inspection.
    pub fn copy_text(&self, base_report: &str) -> Result<String> {
        let (family, target) = match self.request.target() {
            DeploymentTarget::Machine => ("machine", None),
            DeploymentTarget::Guest(name) => ("guest", Some(name)),
        };

        #[derive(serde::Serialize)]
        struct ClipboardScope<'a> {
            /// Review request bound to the source and displayed permissions.
            request_id: &'a ReviewId,
            /// Whether planning affects the whole machine or one guest.
            family: &'static str,
            /// Guest selected for guest-only planning.
            target: Option<&'a GuestName>,
            /// Allowed changes entered in the current review window.
            scope: Option<Scope>,
            /// Operator-facing explanation of reboot handling.
            system_reboot: &'static str,
            /// What the operator is allowing while the final plan is still being computed.
            purpose: &'static str,
        }

        let mut report = base_report.to_owned();
        report.push_str("\n## Approval scope\n\n");
        report.push_str(&serde_json::to_string_pretty(&ClipboardScope {
            request_id: self.request.request_id(),
            family,
            target,
            scope: self.scope(),
            system_reboot: REBOOT_NOTICE,
            purpose: "Approval permits evaluation, building and deployment within this scope, including changes that require a reboot. The final deployment plan is not yet known.",
        })?);
        report.push('\n');
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Model a bound controller request with an initially unedited scope.
    fn session() -> Result<Session> {
        let request: ReviewRequest = serde_json::from_value(serde_json::json!({
            "schema": "airlock.ctrl-approval-request.v1", "request_id": "a".repeat(64),
            "baseline": "b".repeat(40), "revision": "c".repeat(40), "lock_hash": "d".repeat(64),
            "family": "machine", "target": null,
            "scope": {"allowed_vms": ["usr-home"], "allow_reboot": false}
        }))?;
        Session::new(request, &Review::demo())
    }

    /// Neither an invalid edit nor invisible source can be approved by bypassing the button.
    #[test]
    fn invalid_approval_preserves_cancellation_and_original_rejection_scope() -> Result<()> {
        let mut session = session()?;
        session.allowed_vms = "bad/name".into();
        assert!(session.finish(ApprovalDecision::Approve).is_err());
        session.allowed_vms = "sys-ctrl".into();
        session.opaque = Some("opaque");
        assert!(session.finish(ApprovalDecision::Approve).is_err());
        assert_eq!(
            session.reply.lock().unwrap().decision,
            ApprovalDecision::Cancelled
        );
        session.finish(ApprovalDecision::Reject)?;
        let reply = session.reply.lock().unwrap();
        assert_eq!(reply.decision, ApprovalDecision::Reject);
        assert_eq!(&reply.scope, session.request.scope());
        Ok(())
    }

    /// The launcher sees one decision, with the scope the operator approved.
    #[test]
    fn approval_commits_edited_scope_once() -> Result<()> {
        let mut session = session()?;
        let reply = session.reply();
        session.allowed_vms = "sys-ctrl".into();
        session.finish(ApprovalDecision::Approve)?;
        assert!(session.finish(ApprovalDecision::Reject).is_err());
        let reply = reply.lock().unwrap();
        assert_eq!(reply.decision, ApprovalDecision::Approve);
        assert_eq!(reply.scope, session.scope().unwrap());
        Ok(())
    }
}
