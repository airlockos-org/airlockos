use super::*;

/// Declared configuration passes through protected approval, intent and typed dispatch.
pub(super) fn configuration_requests() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut topology = serde_json::to_value(lifecycle_topology(&fixture)?)?;
    topology["domains"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "usr-home");
    topology["domains"]["usr-home"]["label"] = json!("green");
    topology["domains"]["usr-home"]["prefs"] = json!({"memory":1024});
    topology["domains"]["usr-home"]["features"] = json!({"role":"home"});
    topology["domains"]["usr-home"]["services"] = json!({"qrexec":true});
    state::save(&fixture.release.path.join("topology.json"), &topology)?;
    fixture.release = Release::load(&fixture.release.path)?;
    let plan = Plan {
        changed: vec!["usr-home".parse()?],
        configure: vec!["usr-home".parse()?],
        ..Plan::default()
    };

    // Exemptions bypass review, but still need the complete configuration namespace.
    fs::write("/etc/airlock/dev-mode", "enabled")?;
    for administrative in [true, false] {
        if !administrative {
            fs::remove_file("/etc/airlock/review-required")?;
        }
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &Plan::default(),
                    None,
                    Access::request(administrative)?,
                )
                .is_err_and(|error| error.to_string()
                    == "device definitions differ from checked configuration scope")
        );

        let checked = fixture.coordinator.authorize(
            &fixture.release,
            &fixture.baseline,
            &plan,
            None,
            Access::request(administrative)?,
        )?;

        assert_eq!(
            checked.grant.authority(),
            if administrative {
                OperationAuthority::Administrative
            } else {
                OperationAuthority::ReviewNotRequired
            }
        );
        assert!(checked.grant.into_approval().is_none());
    }
    fs::remove_file("/etc/airlock/dev-mode")?;
    fs::write("/etc/airlock/review-required", "")?;

    let (record, checked) = fixture.intent_plan(None, "310", plan)?;
    let mut lock = MachineLock::acquire(
        &fixture.coordinator.state,
        "Configuration",
        "Test configuration entry",
        MachineOperation::Apply,
    )?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut deployment = Deployment::new(record)?;
    let helpers = Path::new("/var/lib/airlock/helpers");
    fs::create_dir_all(helpers)?;
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing native command peer")?;
    for program in [
        "qvm-ls",
        "qvm-create",
        "qvm-prefs",
        "qvm-features",
        "qvm-service",
    ] {
        match fs::symlink_metadata(helpers.join(program)) {
            Ok(_) => fs::remove_file(helpers.join(program))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        std::os::unix::fs::symlink(&peer, helpers.join(program))?;
    }
    let mut replies = json!({"commands":{
        "qvm-ls":[{"args":["--raw-data","--fields","NAME,STATE"],"stdout":"usr-home|Halted\n"}],
        "qvm-create":[{"args":["--class","StandaloneVM","--label","green","usr-home"]}],
        "qvm-prefs":[{"args":["usr-home","memory","1024"]}],
        "qvm-features":[{"args":["usr-home","role","home"]}],
        "qvm-service":[{"args":["usr-home","qrexec","on"]}]
    }});
    let replies_path = helpers.join("replies.json");
    state::save(&replies_path, &replies)?;
    assert!(
        durable
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    for phase in [Phase::Complete, Phase::RebootRequired] {
        assert!(
            fixture
                .coordinator
                .publish_phase(&mut deployment, phase, &mut lock)
                .is_err()
        );
        assert_eq!(deployment.record().progress.phase, Phase::Preflight);
    }
    let mut dispatch = durable.begin(deployment.record())?;
    assert!(
        dispatch
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    reach_stop(&mut dispatch);
    dispatch.require_stopped_for_retirement(&fixture.coordinator)?;
    dispatch.observe(Evidence::Stopped);
    dispatch.observe(Evidence::Retired);
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("usr-home|Running\n");
    state::save(&replies_path, &replies)?;
    assert!(
        dispatch
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err_and(|error| error.to_string().contains("shutdown is incomplete"))
    );
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .current()?
            .unwrap()
            .progress
            .phase,
        Phase::Preflight
    );
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("usr-home|Halted\n");
    state::save(&replies_path, &replies)?;
    let permission =
        dispatch.enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)?;
    let published = fixture.coordinator.journal().current()?.unwrap();
    assert_eq!(published.progress.phase, Phase::Configuring);
    assert_eq!(permission.attempt(), &published.intent.id);
    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    fixture
        .coordinator
        .runner
        .create_deployment(permission.create(0, false)?.unwrap())?;
    for (kind, setting) in [
        (airlock_deployment_core::configuration::Kind::Property, 1),
        (airlock_deployment_core::configuration::Kind::Feature, 0),
        (airlock_deployment_core::configuration::Kind::Service, 0),
    ] {
        let selection = airlock_deployment_core::configuration::Selection {
            domain: 0,
            kind,
            setting,
        };
        let observation = airlock_deployment_core::configuration::SettingObservation {
            name: "usr-home",
            current: None,
            explicit: true,
            power: Some(airlock_deployment_core::inventory::PowerState::classify(
                "Halted",
            )),
        };
        let request = permission.setting(selection, &observation)?.unwrap();
        fixture.coordinator.runner.setting_deployment(request)?;
    }
    assert_eq!(fs::read_dir(commands)?.count(), 4);
    durable.operation.advance(Event::Interrupted);
    assert!(
        durable
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    Ok(())
}

/// Waiting cleanup must leave machine mutation available to the active builder;
/// once that builder exits, cleanup can acquire its exclusive preparation guard.
pub(super) fn preparation_defers_maintenance() -> Result<()> {
    let fixture = Fixture::new()?;
    let root = fixture.coordinator.state.clone();
    let builder = crate::lock::PreparationLock::acquire(&root, false)?;
    let (acquired, receipt) = std::sync::mpsc::channel();
    std::thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| -> Result<()> {
            let _cleanup = crate::lock::PreparationLock::acquire(&root, true)?;
            acquired
                .send(())
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            Ok(())
        });
        let overlapped = receipt.recv_timeout(Duration::from_millis(50)).is_ok();
        let machine = MachineLock::acquire(
            &root,
            "Builder",
            "Continue active preparation",
            MachineOperation::Candidate,
        );
        drop(builder);
        receipt.recv_timeout(Duration::from_secs(3))?;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("cleanup worker panicked"))??;
        drop(machine?);
        ensure!(!overlapped, "cleanup overlapped a live preparation");
        Ok(())
    })
}
