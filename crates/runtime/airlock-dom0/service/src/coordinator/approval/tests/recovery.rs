use super::*;

/// An interrupted recovery publication preserves the operation even if its attempt changes.
pub(super) fn recovery_publication() -> Result<()> {
    for boundary in 0..5 {
        let fixture = Fixture::new()?;
        let (old, checked) = fixture.intent(None, "100")?;
        fixture.coordinator.publish_intent(&old, checked)?;
        let (next, checked) = fixture.intent(Some(&old), "101")?;
        let mut writes = 0;
        let result = fixture
            .coordinator
            .publish_intent_with(&next, checked, &mut |path, value| {
                ensure!(writes != boundary, "interrupted recovery publication");
                state::save(path, &value)?;
                writes += 1;
                Ok(())
            });
        assert!(result.is_err());
        let current = fixture
            .coordinator
            .journal()
            .current()?
            .context("lost recovery intent")?;
        assert_eq!(current.intent.operation, old.intent.operation);
        let (next, checked) = fixture.intent(Some(&current), "102")?;
        fixture.coordinator.publish_intent(&next, checked)?;
        let (collision, checked) = fixture.intent(Some(&next), "100")?;
        assert!(
            fixture
                .coordinator
                .publish_intent(&collision, checked)
                .is_err()
        );
    }
    Ok(())
}

/// Reproduce the old handoff state: direct same-boot retry works, normal checks and a new boot do not.
pub(super) fn started_without_intent() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut approval = fixture.approval()?;
    approval.status = ApprovalStatus::DeploymentStarted;
    approval.release = Some(ReleasePath::from_path(&fixture.release.path)?);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    assert!(fixture.coordinator.journal().current()?.is_none());
    assert!(
        fixture
            .coordinator
            .approved_review(
                &fixture.request,
                &fixture.release.manifest.revision,
                &fixture.release.manifest.lock_hash
            )
            .is_err()
    );
    assert!(
        fixture
            .intent(None, "100")
            .err()
            .context("accepted started approval without an operation")?
            .to_string()
            .contains("approval belongs to another durable operation")
    );
    Ok(())
}

/// Recovery never creates approval or widens the original decision's identity and scope.
pub(super) fn invalid_authority() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&record, checked)?;
    let original = serde_json::to_value(fixture.approval()?)?;
    let path = fixture.coordinator.review_path(&fixture.request);
    for (key, value) in [
        ("status", json!("rejected")),
        ("review_fingerprint", json!("e".repeat(64))),
        ("deployment_operation", json!("999")),
        ("deployment_operation", Value::Null),
        ("release", json!("/different/candidate")),
        (
            "scope",
            json!({"allowed_vms": ["sys-net"], "allow_reboot": true}),
        ),
    ] {
        let mut damaged = original.clone();
        damaged[key] = value;
        state::save(&path, &damaged)?;
        assert!(
            fixture.intent(Some(&record), "101").is_err(),
            "accepted changed {key}"
        );
    }
    state::save(&path, &original)?;
    let mut plan = Plan::default();
    plan.stop.push("sys-net".parse()?);
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                Some(&record),
                Access::request(false)?
            )
            .is_err()
    );
    assert!(fixture.intent(None, "101").is_err());
    let mut wrong = record.clone();
    wrong.intent.operation.authority = OperationAuthority::Administrative;
    assert!(fixture.intent(Some(&wrong), "101").is_err());
    let mut manifest: Value = state::read(&fixture.release.path.join("release.json"))?;
    manifest["trashRetentionDays"] = json!(31);
    state::save(&fixture.release.path.join("release.json"), &manifest)?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    Ok(())
}

/// Missing projections are repairable; missing or conflicting authority fails closed.
pub(super) fn damaged_records() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&record, checked)?;
    let history = fixture
        .coordinator
        .state
        .join("transactions/100/status.json");
    state::unlink(&history)?;
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .record(&record.intent.id)?
            .intent
            .id,
        record.intent.id
    );
    assert!(
        fixture
            .coordinator
            .release_inventory()?
            .contains_key(record.intent.release.as_str())
    );
    fixture.coordinator.journal().persist(&record)?;
    let mut old = record.clone();
    old.progress.phase = Phase::Failed;
    state::save(&history, &old)?;
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .record(&record.intent.id)?
            .progress
            .phase,
        Phase::Preflight
    );
    old.intent.release = "/different/candidate".parse()?;
    state::save(&history, &old)?;
    assert!(fixture.coordinator.journal().current().is_err());
    fs::write(&history, b"{")?;
    assert!(fixture.coordinator.journal().current().is_err());
    state::save(&history, &record)?;
    let latest = fixture.coordinator.state.join("latest.json");
    state::unlink(&latest)?;
    assert_eq!(
        fixture.coordinator.journal().current()?.unwrap().intent.id,
        record.intent.id
    );
    state::unlink(&fixture.coordinator.journal().intent_path())?;
    assert!(fixture.coordinator.journal().current().is_err());
    fs::write(&latest, b"{")?;
    assert!(fixture.coordinator.journal().current().is_err());
    state::save(&latest, &record)?;
    fs::write(fixture.coordinator.review_path(&fixture.request), b"{")?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    state::unlink(&fixture.coordinator.review_path(&fixture.request))?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    let mut raw = serde_json::to_value(record)?;
    let mut missing = raw.clone();
    missing.as_object_mut().unwrap().remove("operation");
    assert!(serde_json::from_value::<Record>(missing).is_err());
    let mut downgraded = raw.clone();
    downgraded["native_coordinator"] = json!("airlock-dom0-service-v1");
    assert!(serde_json::from_value::<Record>(downgraded).is_err());
    raw["operation"] = Value::Null;
    assert!(serde_json::from_value::<Record>(raw).is_err());
    Ok(())
}
