use super::*;

/// Exercise real shutdown argument dispatch and GUI observation without touching live Qubes.
pub(super) fn shutdown_requests() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut topology = lifecycle_topology(&fixture)?;
    let helpers = Path::new("/var/lib/airlock/helpers");
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing Rust command peer")?;
    for program in ["qvm-shutdown", "qvm-ls", "qvm-prefs", "qrexec-client"] {
        match fs::symlink_metadata(helpers.join(program)) {
            Ok(_) => fs::remove_file(helpers.join(program))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        std::os::unix::fs::symlink(&peer, helpers.join(program))?;
    }
    let mut replies = json!({"commands": {
        "qvm-ls": [{"args": ["--raw-data", "--fields", "NAME,STATE"],
            "stdout": "usr-home|Running\n"}],
        "qvm-shutdown": [{"args": ["--wait", "--timeout", "120", "usr-home"]}],
        "qvm-prefs": [{"args": ["usr-home", "guivm"], "stdout": "sys-gui\n"}],
    }});
    state::save(&helpers.join("replies.json"), &replies)?;
    let normal = Plan {
        stop: vec!["usr-home".parse()?],
        ..Plan::default()
    };
    let (record, checked) = fixture.intent_plan(None, "300", normal)?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut dispatch = durable.begin(&record)?;
    reach_stop(&mut dispatch);

    let mut active = Deployment::new(record)?;
    active.progress_mut().phase = Phase::Stopping;
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    let target = "usr-home".parse()?;
    let observation = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    let request = dispatch.shutdown(&active, &target, &observation)?;
    assert!(!request.forced());
    fixture.coordinator.runner.shutdown_deployment(request)?;
    durable.operation.advance(Event::Verified);
    assert!(durable.shutdown(&active, &target, &observation).is_err());

    // Review scope must include GUI clients even when start/affected lists omit them.
    let fixture = Fixture::new()?;
    let mut approval = serde_json::to_value(fixture.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-gui"]);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let gui_plan = Plan {
        stop: vec!["sys-gui".parse()?],
        gui_reconnect: BTreeMap::from([("sys-gui".parse()?, vec!["usr-home".parse()?])]),
        ..Plan::default()
    };
    assert!(fixture.intent_plan(None, "310", gui_plan.clone()).is_err_and(|error| matches!(
        error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
            if names.iter().any(|name| name.as_str() == "usr-home")
    )));
    // Simulate a human decision covering both effects; authorization never widens it itself.
    approval["scope"]["allowed_vms"] = json!(["sys-gui", "usr-home"]);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let (record, checked) = fixture.intent_plan(None, "310", gui_plan)?;
    let active = Deployment::new(record.clone())?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut dispatch = durable.begin(&record)?;
    reach_stop(&mut dispatch);

    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Running\n");
    replies["commands"]["qvm-shutdown"][0]["args"] =
        json!(["--force", "--wait", "--timeout", "120", "sys-gui"]);
    state::save(&helpers.join("replies.json"), &replies)?;
    let target = "sys-gui".parse()?;
    let observed = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        observed
            .domains()
            .iter()
            .any(|row| row.name == "usr-home" && row.gui_provider.as_deref() == Some("sys-gui"))
    );
    assert!(observed.domains().iter().all(|row| !row.hard_dependent));
    fixture
        .coordinator
        .runner
        .shutdown_deployment(dispatch.shutdown(&active, &target, &observed)?)?;
    assert!(
        dispatch
            .shutdown(&active, &"usr-home".parse()?, &observed)
            .is_err()
    );

    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Running\n");
    replies["commands"]["qvm-prefs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"args": ["usr-other", "guivm"], "stdout": "sys-gui\n"}));
    state::save(&helpers.join("replies.json"), &replies)?;
    let unexpected = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        unexpected
            .domains()
            .iter()
            .any(|row| row.name == "usr-other" && row.gui_provider.as_deref() == Some("sys-gui"))
    );
    assert!(dispatch.shutdown(&active, &target, &unexpected).is_err());

    // A declared paused peer is still a GUI client, independently of unknown-domain blocking.
    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nsys-net|Paused\n");
    replies["commands"]["qvm-prefs"][1]["args"] = json!(["sys-net", "guivm"]);
    state::save(&helpers.join("replies.json"), &replies)?;
    let paused = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(paused.domains().iter().any(|row| row.name == "sys-net"
        && row.needs_probe("sys-gui")
        && row.declared
        && row.gui_provider.as_deref() == Some("sys-gui")));
    assert!(dispatch.shutdown(&active, &target, &paused).is_err());

    // Pausing an already approved client does not remove its observation or expand authority.
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Paused\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let paused = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(dispatch.shutdown(&active, &target, &paused)?.forced());

    // Unsupported states and failed probes never become permission to dispatch.
    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Unknown\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let uncertain = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(dispatch.shutdown(&active, &target, &uncertain).is_err());
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Paused\n");
    replies["commands"]["qvm-prefs"][0]["exit"] = json!(1);
    state::save(&helpers.join("replies.json"), &replies)?;
    assert!(
        fixture
            .coordinator
            .shutdown_observation(&topology, &target)
            .is_err()
    );
    replies["commands"]["qvm-prefs"][0]["exit"] = json!(0);

    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Paused\n");
    replies["commands"]["qvm-prefs"][1]["args"] = json!(["usr-other", "guivm"]);
    // An unknown running VM also blocks force when it is not observed as a GUI client.
    replies["commands"]["qvm-prefs"][1]["stdout"] = json!("none\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let unclassified = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        unclassified
            .domains()
            .iter()
            .any(|row| row.name == "usr-other" && !row.declared)
    );
    assert!(dispatch.shutdown(&active, &target, &unclassified).is_err());

    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Running\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Named("sys-gui".parse()?);
    let hard = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        hard.domains()
            .iter()
            .any(|row| row.name == "usr-home" && row.hard_dependent)
    );
    assert!(dispatch.shutdown(&active, &target, &hard).is_err());
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    let mut altered = record.clone();
    altered
        .intent
        .plan
        .gui_reconnect
        .get_mut(&target)
        .unwrap()
        .push("sys-net".parse()?);
    assert!(
        dispatch
            .shutdown(&Deployment::new(altered)?, &target, &observed)
            .is_err()
    );

    // Only the admitted GUI target has reached the process adapter so far.
    let dispatched: Vec<Value> = fs::read_dir(&commands)?
        .map(|entry| state::read(&entry?.path()))
        .collect::<Result<_>>()?;
    let shutdowns: Vec<_> = dispatched
        .iter()
        .filter(|v| v["program"] == "qvm-shutdown")
        .collect();
    assert_eq!(shutdowns.len(), 1);
    assert_eq!(
        shutdowns[0]["args"],
        replies["commands"]["qvm-shutdown"][0]["args"]
    );

    replies["commands"]["qvm-shutdown"][0]["exit"] = json!(1);
    state::save(&helpers.join("replies.json"), &replies)?;
    assert!(
        fixture
            .coordinator
            .runner
            .shutdown_deployment(dispatch.shutdown(&active, &target, &observed)?)
            .is_err()
    );
    durable.operation.advance(Event::Interrupted);
    assert!(durable.shutdown(&active, &target, &observed).is_err());

    let (retry, checked) = fixture.intent_plan(Some(&record), "311", record.intent.plan.clone())?;
    assert_eq!(retry.intent.operation, record.intent.operation);
    let mut recovered = fixture.coordinator.publish_intent(&retry, checked)?;
    let resumed = Deployment::new(retry.clone())?;
    assert!(recovered.shutdown(&resumed, &target, &observed).is_err());
    let mut dispatch = recovered.begin(&retry)?;
    reach_stop(&mut dispatch);

    assert!(dispatch.shutdown(&active, &target, &observed).is_err());
    assert!(dispatch.shutdown(&resumed, &target, &observed)?.forced());
    recovered.operation.advance(Event::Verified);
    assert!(recovered.shutdown(&resumed, &target, &observed).is_err());
    let client: GuestName = "usr-home".parse()?;
    let boot: BootId = "11111111-1111-1111-1111-111111111111".parse()?;
    let snapshots = BTreeMap::from([(
        client,
        GuiSnapshot {
            provider: target,
            boot_id: boot.clone(),
        },
    )]);
    let probes = json!({"commands": {
        "qvm-ls": [{"args": ["--raw-data", "--fields", "NAME,XID", "sys-gui"],
            "stdout": "sys-gui|007\n"}],
        "qrexec-client": [
            {"args": ["-d", "usr-home", "user:/run/current-system/sw/bin/cat /proc/sys/kernel/random/boot_id"],
             "stdout": boot.as_str()},
            {"args": ["-d", "usr-home", "user:/run/current-system/sw/bin/cat /run/qubes/gui-reconnect-status"],
             "stdout": "connected 007"},
        ],
    }});
    state::save(&helpers.join("replies.json"), &probes)?;
    let mut details = DeploymentProgress::preflight().details;
    details.gui_reconnected = Some(fixture.coordinator.gui_verify(&snapshots)?);
    let journal = serde_json::to_value(&details)?;
    assert_eq!(
        journal["gui_reconnected"],
        json!({"usr-home": {
            "provider": "sys-gui", "boot_id": boot, "gui_xid": "007", "status": "connected 007"
        }}),
    );
    details = serde_json::from_value(journal.clone())?;
    assert_eq!(serde_json::to_value(details)?, journal);

    let mut changed = probes;
    changed["commands"]["qrexec-client"][0]["stdout"] =
        json!("22222222-2222-2222-2222-222222222222");
    state::save(&helpers.join("replies.json"), &changed)?;
    let error = fixture.coordinator.gui_verify(&snapshots).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("guest restarted during GUI update")
    );

    for program in ["qvm-shutdown", "qvm-ls", "qvm-prefs", "qrexec-client"] {
        fs::remove_file(helpers.join(program))?;
    }
    Ok(())
}
