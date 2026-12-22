use super::*;

/// Exercise the complete production adapter with a bounded fake Qubes executable.
/// The fake records no VM effects; the real command journal records exact dispatch arguments.
pub(super) fn effect_requests() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut topology = lifecycle_topology(&fixture)?;
    let home = topology.domains.get_mut(&"usr-home".parse()?).unwrap();
    home.netvm = VmReference::Named("sys-net".parse()?);
    home.prefs.autostart = Some(crate::model::BootFlag::Boolean(true));
    let dependency_plan = planning::plan(&topology, &topology, &BTreeSet::new(), &[], false)?;
    assert_eq!(
        dependency_plan
            .start
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["sys-net", "usr-home"]
    );
    let mut changed = topology.clone();
    set_feature(
        changed.domains.get_mut(&"sys-net".parse()?).unwrap(),
        "test-change",
        json!("1"),
    )?;
    let dependent_stops = planning::plan(
        &topology,
        &changed,
        &BTreeSet::from(["usr-home".parse()?, "sys-net".parse()?]),
        &[],
        false,
    )?;
    assert_eq!(
        dependent_stops
            .stop
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["usr-home", "sys-net"]
    );
    let provider_review = Fixture::new()?;
    let mut approval = serde_json::to_value(provider_review.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-net"]);
    state::save(
        &provider_review
            .coordinator
            .review_path(&provider_review.request),
        &approval,
    )?;
    assert!(provider_review.coordinator.authorize(&provider_review.release, &provider_review.baseline,
        &dependent_stops, None, Access::request(false)?).is_err_and(|error| matches!(
            error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
                if names.iter().any(|name| name.as_str() == "usr-home")
        )));
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &dependency_plan,
                None,
                Access::request(false)?,
            )
            .is_err()
    );
    // A preserved GUI client is an interruption effect, even when it never stops.
    let gui_review = Fixture::new()?;
    let mut gui_baseline = lifecycle_topology(&gui_review)?;
    let home = gui_baseline.domains.get_mut(&"usr-home".parse()?).unwrap();
    home.prefs.references.guivm = VmReference::Named("sys-gui".parse()?).into();
    set_feature(home, "airlock-gui-reconnect", json!("1"))?;
    let mut gui_candidate = gui_baseline.clone();
    set_feature(
        gui_candidate.domains.get_mut(&"sys-gui".parse()?).unwrap(),
        "update",
        json!("1"),
    )?;
    let gui_plan = planning::plan(
        &gui_baseline,
        &gui_candidate,
        &BTreeSet::from(["sys-gui".parse()?, "usr-home".parse()?]),
        &[],
        false,
    )?;
    assert_eq!(
        gui_plan.gui_reconnect[&"sys-gui".parse()?],
        vec!["usr-home".parse::<GuestName>()?]
    );
    assert!(!gui_plan.stop.contains(&"usr-home".parse()?));
    let mut approval = serde_json::to_value(gui_review.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-gui"]);
    state::save(
        &gui_review.coordinator.review_path(&gui_review.request),
        &approval,
    )?;
    assert!(gui_review.coordinator.authorize(&gui_review.release, &gui_review.baseline,
        &gui_plan, None, Access::request(false)?).is_err_and(|error| matches!(
            error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
                if names.iter().any(|name| name.as_str() == "usr-home")
        )));

    // Carry a real planner result through publication, dispatch and recovery below.
    topology
        .domains
        .retain(|name, _| name.as_str() == "usr-home");
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    let mut changed = topology.clone();
    set_feature(
        changed.domains.get_mut(&"usr-home".parse()?).unwrap(),
        "test-change",
        json!("1"),
    )?;
    let plan = planning::plan(
        &topology,
        &changed,
        &BTreeSet::from(["usr-home".parse()?]),
        &[],
        false,
    )?;
    state::save(&fixture.release.path.join("topology.json"), &changed)?;
    fixture.release = Release::load(&fixture.release.path)?;
    let (record, checked) = fixture.intent_plan(None, "200", plan)?;

    // The opaque operation cannot be published under a different ID or expanded plan.
    let mut substituted = record.clone();
    substituted.intent.operation.id = "999".to_owned().try_into()?;
    let mut writes = 0;
    assert!(
        fixture
            .coordinator
            .publish_intent_with(&substituted, checked, &mut |_, _| {
                writes += 1;
                Ok(())
            })
            .is_err()
    );
    assert_eq!(writes, 0);
    let (_, checked) = fixture.intent_plan(None, "200", record.intent.plan.clone())?;
    substituted = record.clone();
    substituted.intent.plan.start.push("sys-net".parse()?);
    assert!(
        fixture
            .coordinator
            .publish_intent(&substituted, checked)
            .is_err()
    );
    assert!(fixture.coordinator.journal().current()?.is_none());

    let (_, checked) = fixture.intent_plan(None, "200", record.intent.plan.clone())?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let active = Deployment::new(record.clone())?;
    let target = "usr-home".parse()?;
    let no_dependents = ShutdownObservation::new("usr-home".into(), vec![]);
    assert!(durable.start(&active, &target).is_err());
    assert!(durable.shutdown(&active, &target, &no_dependents).is_err());
    let mut dispatch = durable.begin(&record)?;
    // A callback for the wrong step must never run.
    assert!(
        dispatch
            .perform(Evidence::Published, |_| -> Result<()> {
                panic!("publication ran before staging");
            })
            .is_err()
    );
    assert_eq!(dispatch.command(), DeploymentCommand::Stage);
    assert!(dispatch.start(&active, &target).is_err());
    assert!(dispatch.shutdown(&active, &target, &no_dependents).is_err());
    reach_start(&mut dispatch);

    assert!(dispatch.start(&active, &"sys-net".parse()?).is_err());
    for field in [
        "id",
        "release",
        "previous",
        "revision",
        "release_fingerprint",
        "previous_fingerprint",
    ] {
        let mut raw = serde_json::to_value(&record)?;
        raw[field] = match field {
            "id" => json!("999"),
            "release" | "previous" => json!("/different/release"),
            "revision" => json!("e".repeat(40)),
            _ => json!("e".repeat(64)),
        };
        let changed = Deployment::new(serde_json::from_value(raw)?)?;
        assert!(
            dispatch.start(&changed, &target).is_err(),
            "accepted changed {field}"
        );
        assert!(
            dispatch
                .durable
                .shutdown(&changed, &target, &no_dependents)
                .is_err(),
            "shutdown accepted changed {field}"
        );
    }
    let mut changed = record.clone();
    changed.intent.operation.id = "999".to_owned().try_into()?;
    let changed = Deployment::new(changed)?;
    assert!(dispatch.start(&changed, &target).is_err());
    assert!(
        dispatch
            .durable
            .shutdown(&changed, &target, &no_dependents)
            .is_err()
    );
    let mut changed = record.clone();
    changed.intent.operation.authority = OperationAuthority::Administrative;
    let changed = Deployment::new(changed)?;
    assert!(dispatch.start(&changed, &target).is_err());
    assert!(
        dispatch
            .durable
            .shutdown(&changed, &target, &no_dependents)
            .is_err()
    );

    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    let runner = &fixture.coordinator.runner;
    assert!(runner.require_local().is_err());
    assert!(
        runner
            .enter_deployment(fixture.coordinator.state.join("other"))
            .is_err()
    );
    assert_eq!(
        runner.configuration_log_directory()?,
        fixture.coordinator.state.join("setup")
    );
    // Even the regular storage client cannot publish or select through a reviewed run.
    assert!(
        fixture
            .coordinator
            .store()
            .publish_host(&fixture.release.manifest.host)
            .is_err()
    );
    assert_eq!(fs::read_dir(&commands)?.count(), 0);

    // Reuse the repository's inert Rust command peer with literal argument matching.
    let helpers = Path::new("/var/lib/airlock/helpers");
    fs::create_dir_all(helpers)?;
    let helper = helpers.join("qvm-start");
    std::os::unix::fs::symlink(
        std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing Rust command peer")?,
        &helper,
    )?;
    for exit in [0, 1] {
        state::save(
            &helpers.join("replies.json"),
            &json!({
                "commands": {"qvm-start": [{"args": ["usr-home"], "exit": exit}]},
            }),
        )?;
        let result = fixture
            .coordinator
            .runner
            .start_deployment(dispatch.start(&active, &target)?);
        assert_eq!(result.is_ok(), exit == 0, "command peer: {result:?}");
    }
    // A self-referential helper fails at exec, before an exit status exists.
    fs::remove_file(&helper)?;
    std::os::unix::fs::symlink(&helper, &helper)?;
    assert!(
        runner
            .start_deployment(dispatch.start(&active, &target)?)
            .is_err()
    );
    let mut statuses = Vec::new();
    for entry in fs::read_dir(&commands)? {
        let command: Value = state::read(&entry?.path())?;
        assert_eq!(command["program"], "qvm-start");
        assert_eq!(command["args"], json!(["usr-home"]));
        assert_eq!(command["status"].is_null(), command["error"].is_string());
        statuses.push(command["status"].as_i64());
    }
    statuses.sort();
    assert_eq!(statuses, [None, Some(0), Some(1)]);
    // A returned error stops the engine even if the caller tries the same command again.
    assert!(
        dispatch
            .perform(Evidence::Started, |_| -> Result<()> {
                anyhow::bail!("lost start response")
            })
            .is_err()
    );
    assert_eq!(dispatch.command(), DeploymentCommand::RecordFailure);
    assert!(
        dispatch
            .perform(Evidence::Started, |_| -> Result<()> {
                panic!("start replayed after a lost response");
            })
            .is_err()
    );
    assert!(dispatch.start(&active, &target).is_err());
    let engine = dispatch.into_engine();
    durable.finish(&engine);
    drop(_session);
    runner.require_local()?;
    assert!(runner.configuration_log_directory().is_err());

    assert!(durable.start(&active, &target).is_err());
    fs::remove_file(helper)?;

    // A fresh recovery gate keeps the operation, requires new publication, and rejects old attempts.
    let (retry, checked) = fixture.intent_plan(Some(&record), "201", record.intent.plan.clone())?;
    let mut recovered = fixture.coordinator.publish_intent(&retry, checked)?;
    let resumed = Deployment::new(retry.clone())?;
    assert!(recovered.start(&resumed, &target).is_err());
    let mut dispatch = recovered.begin(&retry)?;
    reach_start(&mut dispatch);

    assert!(dispatch.start(&active, &target).is_err());
    assert_eq!(dispatch.start(&resumed, &target)?.target(), "usr-home");
    recovered.operation.advance(Event::Verified);
    assert!(recovered.start(&resumed, &target).is_err());
    Ok(())
}
