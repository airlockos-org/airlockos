//! The current journal requires complete typed authority and guest selections.

use airlock_machine_core::model::{MachineStatusJournal, Plan, Record};
use serde_json::{Value, json};

/// Current journal, including an explicit accounted-for nonnative VM.
fn journal() -> Value {
    let operation = json!({"id":"100", "authority":{"kind":"review_not_required"}});
    json!({
        "id":"101", "boot_id":"00000000-0000-0000-0000-000000000001",
        "release":"/var/lib/airlock/candidate", "previous":"/baseline", "revision":"a".repeat(40),
        "phase":"preflight", "plan":Plan::default(), "observed":{},
        "host_running":null,"host_selected":null,"verified_at":null,"generation_verified_at":null,
        "maintenance_error":null, "extension":{"value":true},
        "native_coordinator":"airlock-dom0-service-v3",
        "release_fingerprint":"a".repeat(64), "previous_fingerprint":"b".repeat(64),
        "operation":operation,
        "guest_generations":[{"operation":operation, "release":"/var/lib/airlock/candidate",
            "fingerprint":"a".repeat(64), "entries":[{"kind":"non_native", "domain":"usr-home"}]}],
    })
}

/// Only the stored journal round-trips unknown extensions. Status exposes declared fields.
#[test]
fn journal_and_status_keep_their_flat_wire_formats() {
    let mut raw = journal();
    raw["recovery_of"] = json!("99");
    raw["administrative"] = json!(false);
    raw["gui_preserved"] = json!({});
    raw["gui_reconnected"] = json!({});
    let decoded: Record = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), raw);
    assert_eq!(
        serde_json::to_value(&decoded.progress.details).unwrap(),
        json!({"maintenance_error":null,"gui_reconnected":{}, "extension":{"value":true}})
    );
    let published = MachineStatusJournal::from(decoded);
    for field in ["phase", "revision", "extension"] {
        raw.as_object_mut().unwrap().remove(field);
    }
    assert_eq!(serde_json::to_value(published).unwrap(), raw);
    let received: MachineStatusJournal = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(serde_json::to_value(received).unwrap(), raw);
}

/// Missing/null evidence and a downgraded protocol cannot turn v3 into a legacy fallback.
#[test]
fn current_journal_requires_guest_selections_and_closed_classification() {
    for change in [
        "authority",
        "administrative",
        "missing",
        "null",
        "unknown",
        "malformed",
        "downgrade",
    ] {
        let mut changed = journal();
        match change {
            "authority" => {
                changed.as_object_mut().unwrap().remove("operation");
            }
            "administrative" => changed["administrative"] = json!(true),
            "missing" => {
                changed.as_object_mut().unwrap().remove("guest_generations");
            }
            "null" => changed["guest_generations"] = Value::Null,
            "unknown" => {
                changed["guest_generations"][0]["entries"][0]["kind"] = json!("maybe_native")
            }
            "malformed" => {
                changed["guest_generations"][0]["entries"][0]["domain"] = json!("../other")
            }
            _ => changed["native_coordinator"] = json!("airlock-dom0-service-v2"),
        }
        assert!(
            serde_json::from_value::<Record>(changed).is_err(),
            "accepted {change}"
        );
    }
}
