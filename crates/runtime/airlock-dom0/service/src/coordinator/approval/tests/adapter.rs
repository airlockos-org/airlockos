use super::*;

/// Exercise conversions outside the proof boundary, including every VM effect source.
pub(super) fn verified_adapter() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let attempt = TransactionId::try_from("101".to_owned())?;
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &record.intent.plan,
                Some(&record),
                Access::request(false)?
            )?
            .operation(&attempt)
            .is_err()
    );
    let checked = fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &record.intent.plan,
        Some(&record),
        Access::request(false)?,
    )?;
    let mut substituted = record.clone();
    substituted.intent.plan.start.push("usr-home".parse()?);
    let decision = fixture.coordinator.recovery_decision(
        &substituted,
        airlock_deployment_core::recovery::Mode::Resume,
    )?;
    assert!(checked.recover(&attempt, decision).is_err());
    for field in [
        "configure",
        "changed",
        "stage",
        "stop",
        "start",
        "affected",
        "retire",
        "restore",
    ] {
        let mut raw = serde_json::to_value(Plan::default())?;
        raw[field] = json!(["sys-net"]);
        let plan = serde_json::from_value(raw)?;
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &plan,
                    Some(&record),
                    Access::request(false)?,
                )
                .is_err_and(|error| matches!(
                    error.downcast_ref::<airlock_nix_core::Error>(),
                    Some(airlock_nix_core::Error::ScopeExceeded { .. })
                )),
            "omitted scope field {field}"
        );
    }
    for (source, target) in [("sys-net", "usr-home"), ("usr-home", "sys-net")] {
        let plan = Plan {
            private_copies: serde_json::from_value(json!([
                {"source": {"domain": source}, "target_name": target}
            ]))?,
            ..Plan::default()
        };
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &plan,
                    Some(&record),
                    Access::request(false)?,
                )
                .is_err(),
            "omitted private-copy endpoint"
        );
    }

    // Device ownership is independent of the lifecycle lists and needs both endpoints.
    for (source, target) in [("sys-net", "usr-home"), ("usr-home", "sys-net")] {
        let plan = Plan {
            pci_handoff: Some(airlock_nix_core::review::PciHandoff {
                from: source.parse()?,
                to: target.parse()?,
            }),
            ..Plan::default()
        };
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
    }
    let mut unclassified = serde_json::to_value(Plan::default())?;
    unclassified["future_effect"] = json!({"vm": "sys-net"});
    assert!(serde_json::from_value::<Plan>(unclassified).is_err());

    // Explicit policy exemptions retain their meaning for a completely classified plan.
    assert!(Access::request(true).is_err());
    fs::write("/etc/airlock/dev-mode", "enabled")?;
    let exempt = Plan {
        changed: vec!["sys-net".parse()?],
        ..Plan::default()
    };
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &exempt,
        None,
        Access::request(true)?,
    )?;
    fs::remove_file("/etc/airlock/dev-mode")?;
    assert!(policy::review_required()?);
    fs::write(policy::REVIEW_POLICY, br#""exempt-v1""#)?;
    assert!(policy::review_required().is_err());
    fs::remove_file(policy::REVIEW_POLICY)?;
    super::exempt()?;
    let other = Fixture::new()?;
    let (unpublished, grant) = other.intent(None, "201")?;
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &exempt,
        None,
        Access::request(false)?,
    )?;
    fs::remove_file(policy::REVIEW_POLICY)?;
    assert!(
        other
            .coordinator
            .publish_intent(&unpublished, grant)
            .is_err_and(|error| error.to_string().contains("exemption was revoked"))
    );
    assert!(other.coordinator.journal().current()?.is_none());

    // The approved record cannot be exchanged under an already published token.
    let mut changed = record.clone();
    changed.intent.plan.start.push("sys-net".parse()?);
    assert!(durable.check(&changed).is_err());
    changed = record.clone();
    changed.intent.operation.authority = OperationAuthority::Administrative;
    assert!(durable.check(&changed).is_err());
    durable.begin(&record)?;
    assert!(durable.begin(&record).is_err());
    durable.operation.advance(Event::Verified);
    assert!(durable.check(&record).is_err());

    // Fresh review mapping still requires explicit reboot approval and the same baseline.
    let fixture = Fixture::new()?;
    let mut approval = serde_json::to_value(fixture.approval()?)?;
    approval["scope"]["allow_reboot"] = json!(false);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let mut plan = Plan {
        host_reboot_required: Some(true),
        ..Plan::default()
    };
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                None,
                Access::request(false)?,
            )
            .is_err_and(|error| matches!(
                error.downcast_ref::<airlock_nix_core::Error>(),
                Some(airlock_nix_core::Error::RebootNotApproved)
            ))
    );
    plan.host_reboot_required = Some(false);
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &plan,
        None,
        Access::request(false)?,
    )?;
    approval["baseline_state"] = json!("0".repeat(64));
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                None,
                Access::request(false)?,
            )
            .is_err()
    );
    Ok(())
}
