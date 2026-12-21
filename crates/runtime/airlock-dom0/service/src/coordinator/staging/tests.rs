//! Endpoint-registry validation is exercised independently of filesystem and Qubes execution.

use super::*;

/// Construct inert v3 intent with one complete (empty) storage namespace per endpoint.
fn record() -> Record {
    let operation = json!({"id":"100", "authority":{"kind":"review_not_required"}});
    serde_json::from_value(json!({
        "id":"101", "boot_id":"00000000-0000-0000-0000-000000000001",
        "release":"/candidate", "previous":"/baseline", "revision":"a".repeat(40),
        "phase":"preflight", "plan":Plan::default(),
        "native_coordinator":"airlock-dom0-service-v3", "operation":operation,
        "release_fingerprint":"a".repeat(64), "previous_fingerprint":"b".repeat(64),
        "guest_generations":[
            {"operation":operation,"release":"/candidate","fingerprint":"a".repeat(64),"entries":[]},
            {"operation":operation,"release":"/baseline","fingerprint":"b".repeat(64),"entries":[]},
        ],
    })).unwrap()
}

/// A lagging copy may differ in diagnostics, but even the other endpoint's pins must agree.
#[test]
fn journal_identity_includes_retained_pins_and_excludes_progress() -> Result<()> {
    let previous = record();
    let mut attempt = Deployment::new(previous.clone())?;
    let progress = attempt.progress_mut();
    progress.phase = Phase::Failed;
    progress.details.failed_phase = Some(Phase::Staging);
    progress.details.error = Some("stage interrupted".into());
    let mut latest: Record = serde_json::from_value(serde_json::to_value(attempt.record())?)?;
    Coordinator::same_intent(&previous, &latest)?;

    latest.intent.guest_generations[1]
        .entries
        .push(GuestGenerationEntry::NonNative {
            domain: "usr-home".parse()?,
        });
    assert!(Coordinator::same_intent(&previous, &latest).is_err());
    Ok(())
}

/// Rollback changes direction, without dropping or rewriting either original target snapshot.
#[test]
fn both_endpoints_survive_direction_changes() -> Result<()> {
    let mut r = record();
    let original = serde_json::to_value(retained_snapshots(&r.intent)?)?;
    assert_eq!(
        current_snapshot(&r.intent)?.target,
        target(&r.intent.release, &"a".repeat(64).parse()?)?
    );
    std::mem::swap(&mut r.intent.release, &mut r.intent.previous);
    let native = &mut r.intent;
    std::mem::swap(
        &mut native.release_fingerprint,
        &mut native.previous_fingerprint,
    );
    assert_eq!(
        serde_json::to_value(retained_snapshots(&r.intent)?)?,
        original
    );
    assert_eq!(
        current_snapshot(&r.intent)?.target,
        target(&r.intent.release, &"b".repeat(64).parse()?)?
    );
    Ok(())
}

/// A corrupted registry cannot supply another endpoint, operation, scope or missing current target.
#[test]
fn invalid_endpoint_registry_fails_closed() {
    for change in [
        "operation",
        "authority",
        "release",
        "fingerprint",
        "duplicate",
        "missing",
        "empty",
    ] {
        let mut r = record();
        let s = &mut r.intent.guest_generations;
        match change {
            "operation" => s[0].operation.id = "999".to_owned().try_into().unwrap(),
            "authority" => s[0].operation.authority = OperationAuthority::Administrative,
            "release" => s[0].release = "/foreign".parse().unwrap(),
            "fingerprint" => s[0].fingerprint = "c".repeat(64).parse().unwrap(),
            "duplicate" => s[1] = s[0].clone(),
            "missing" => {
                s.remove(0);
            }
            _ => s.clear(),
        }
        assert!(current_snapshot(&r.intent).is_err(), "accepted {change}");
    }
}
