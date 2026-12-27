//! Job freshness includes durable approval state and every retained observation without JSON comparison.

use airlock_nix_core::job::{ApprovedStatus, JobOutcome, JobSnapshot as Snapshot};

/// Outcome placeholder for these diagnostics-only records.
#[derive(Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
struct NoOutput {}

impl JobOutcome for NoOutput {
    fn completed_status(&self) -> ApprovedStatus {
        ApprovedStatus::Built
    }
}

type JobSnapshot = Snapshot<NoOutput>;
use serde_json::{Value, json};

/// A worker failure can still retain an earlier human approval and its protected review identity.
fn approved_failure() -> Value {
    json!({"request_id":"1".repeat(32), "status":"failed", "decision":"approved", "authorization_id":"a".repeat(64),
        "updated_at":1.5, "extension":{"progress":[1,2], "message":"retained"}})
}

/// Observed worker progress, authority and additional fields all invalidate a stale snapshot.
#[test]
fn job_equality_covers_identity_approval_phase_and_all_details() -> Result<(), serde_json::Error> {
    let original = approved_failure();
    let saved: JobSnapshot = serde_json::from_value(original.clone())?;
    let reply = serde_json::to_value(saved.submission_reply())?;
    assert_eq!(reply["status"], "approved");
    assert_eq!(reply["job_status"], "failed");
    assert_eq!(reply["continuing"], false);
    assert_eq!(
        reply["status_command"],
        format!(
            "airlock deploy status --request-id {id}",
            id = saved.request_id()
        )
    );
    assert_eq!(reply["extension"], original["extension"]);

    assert_eq!(
        saved,
        serde_json::from_value::<JobSnapshot>(original.clone())?
    );
    for (field, value) in [
        ("request_id", json!("2".repeat(32))),
        ("authorization_id", json!("b".repeat(64))),
        ("status", json!("built")),
        ("decision", Value::Null),
        ("updated_at", json!(2.5)),
        ("retry_of", json!("3".repeat(32))),
        ("error", json!("worker failed")),
        ("control_error", Value::Null),
        ("extension", json!({"progress":[2,1], "message":"retained"})),
        ("new_detail", json!(true)),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        let current: JobSnapshot = serde_json::from_value(changed)?;
        assert_ne!(saved, current, "ignored {field}");
        assert_ne!(
            serde_json::to_value(&saved)?,
            serde_json::to_value(current)?
        );
    }
    Ok(())
}

/// Pending legacy omissions and explicit nulls normalize to the same validated state.
#[test]
fn canonical_job_state_preserves_legacy_optional_field_semantics() -> Result<(), serde_json::Error>
{
    let pending: JobSnapshot =
        serde_json::from_value(json!({"request_id":"1".repeat(32),"status":"queued"}))?;
    let explicit: JobSnapshot =
        serde_json::from_value(json!({"request_id":"1".repeat(32),"status":"queued",
        "decision":null,"authorization_id":null}))?;
    assert_eq!(pending, explicit);
    Ok(())
}

/// Saved failure metadata round-trips alongside independent, opaque extensions.
#[test]
fn saved_job_metadata_keeps_wire_fields_and_extension_data() -> Result<(), serde_json::Error> {
    let mut original = approved_failure();
    let previous = "a".repeat(32);
    original["retry_of"] = json!(previous);
    original["error"] = json!("source import failed");
    original["control_error"] = Value::Null;
    let saved: JobSnapshot = serde_json::from_value(original.clone())?;
    assert_eq!(
        saved.retry_of().map(|id| id.as_str()),
        Some(previous.as_str())
    );
    assert_eq!(saved.failure_message(), Some("source import failed"));
    assert_eq!(saved.control_error(), Some(None));
    assert_eq!(serde_json::to_value(saved)?, original);
    original["retry_of"] = json!("not a job id");
    assert!(serde_json::from_value::<JobSnapshot>(original).is_err());
    Ok(())
}

/// Preparation cannot finish with a build receipt, on disk or in a running worker.
#[cfg(feature = "job-writer")]
#[test]
fn reject_cross_action_results_and_terminal_rewrites() -> Result<(), Box<dyn std::error::Error>> {
    let request = json!({
        "schema": "airlock.sys-ctrl-guest-request.v1", "action": "machine-prepare",
        "revision": "a".repeat(40), "lock_hash": "b".repeat(64), "archive_bytes": 42,
    });
    let mut job = JobSnapshot::queued("1".repeat(32).parse()?);
    job.record_submission(serde_json::from_value(request)?, 1.0)?;
    let review: airlock_nix_core::identity::ReviewId = "c".repeat(64).parse()?;
    job.awaiting(review.clone())?;
    job.approved(&review)?;
    assert!(job.finish_with_result(NoOutput {}).is_err());
    assert_eq!(job.status(), airlock_nix_core::job::JobStatus::Building);

    let mut saved = serde_json::to_value(&job)?;
    saved["status"] = json!("built");
    saved["result"] = json!({});
    assert!(serde_json::from_value::<JobSnapshot>(saved.clone()).is_err());
    saved["request"]["action"] = json!("machine-build");
    assert!(serde_json::from_value::<JobSnapshot>(saved).is_ok());

    use airlock_nix_core::job::StopReason;
    let mut pending = JobSnapshot::queued("2".repeat(32).parse()?);
    pending.stop(StopReason::Cancelled)?;
    assert!(pending.stop(StopReason::Failed).is_err());
    assert_eq!(
        pending.status(),
        airlock_nix_core::job::JobStatus::Cancelled
    );
    Ok(())
}
