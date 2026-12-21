use super::*;
use background::{order_background_workers, start_batches};

/// Ready network providers can precede two independent application boots in one batch.
#[test]
fn startup_batches_keep_dependencies_and_bound_concurrency() -> Result<()> {
    let net: GuestName = "sys-net".parse()?;
    let firewall: GuestName = "sys-firewall".parse()?;
    let assistant: GuestName = "usr-assistant".parse()?;
    let home: GuestName = "usr-home".parse()?;
    let controller: GuestName = "sys-ctrl".parse()?;
    let starts = vec![
        net.clone(),
        firewall.clone(),
        assistant.clone(),
        home.clone(),
        controller.clone(),
    ];
    let dependencies = BTreeMap::from([
        (firewall.clone(), BTreeSet::from([net.clone()])),
        (assistant.clone(), BTreeSet::from([firewall.clone()])),
        (home.clone(), BTreeSet::from([firewall.clone()])),
        (controller.clone(), BTreeSet::from([firewall.clone()])),
    ]);
    assert_eq!(
        start_batches(&starts, &BTreeSet::new(), &dependencies)?,
        vec![
            vec![net.clone()],
            vec![firewall.clone()],
            vec![assistant.clone(), home.clone()],
            vec![controller.clone()],
        ]
    );
    assert_eq!(
        start_batches(
            &starts,
            &BTreeSet::from([net.clone(), firewall.clone()]),
            &dependencies
        )?,
        vec![
            vec![net],
            vec![firewall],
            vec![assistant, home],
            vec![controller]
        ]
    );
    Ok(())
}

/// Controller warmup waits for assistant readiness and cannot override provider order or autostart selection.
#[test]
fn controller_warmup_follows_assistant_without_starting_disabled_vms() -> Result<()> {
    let assistant: GuestName = "usr-assistant".parse()?;
    let controller: GuestName = "sys-ctrl".parse()?;
    let firewall: GuestName = "sys-firewall".parse()?;
    let starts = vec![controller.clone(), assistant.clone()];
    let original = BTreeMap::from([
        (assistant.clone(), BTreeSet::from([firewall.clone()])),
        (controller.clone(), BTreeSet::from([firewall.clone()])),
    ]);
    let mut dependencies = original.clone();
    order_background_workers(&starts, &mut dependencies)?;
    assert_eq!(
        start_batches(&starts, &BTreeSet::from([firewall.clone()]), &dependencies)?,
        vec![vec![assistant.clone()], vec![controller.clone()]]
    );
    assert_eq!(
        start_batches(
            &starts,
            &BTreeSet::from([assistant.clone(), firewall.clone()]),
            &dependencies
        )?,
        vec![vec![assistant.clone()], vec![controller.clone()]]
    );

    let mut disabled = original.clone();
    order_background_workers(std::slice::from_ref(&assistant), &mut disabled)?;
    assert_eq!(disabled, original);
    order_background_workers(std::slice::from_ref(&controller), &mut disabled)?;
    assert_eq!(disabled, original);

    let mut provider = BTreeMap::from([
        (assistant.clone(), BTreeSet::from([firewall.clone()])),
        (firewall.clone(), BTreeSet::from([controller.clone()])),
    ]);
    let before = provider.clone();
    order_background_workers(&starts, &mut provider)?;
    assert_eq!(provider, before);
    Ok(())
}

/// A GUI link can wait for handoff; network and other service providers must precede home.
#[test]
fn assistant_overlap_preserves_declared_providers_and_autostart() -> Result<()> {
    let backend = json!({
        "type":"nix-closure",
        "system":{"source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-system"},
        "root":{"source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root/root.img"},
        "kernel":{"name":"qubes-kernel"},
        "store":{"source":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-closure",
            "mode":"shared-closure", "device":"/dev/xvde", "blobDevice":"/dev/xvdf",
            "mountpoint":"/nix/store", "viewBackend":"erofs-objectmap"}
    });
    let mut raw = json!({"schema":"airlock.qubes-topology.v1", "domains":{}});
    for name in [
        "sys-net",
        "sys-firewall",
        "sys-gui",
        "usr-home",
        "usr-assistant",
        "sys-ctrl",
    ] {
        raw["domains"][name] = json!({"class":"StandaloneVM", "backend":backend,
                "netvm":null, "prefs":{"guivm":null}});
    }
    raw["domains"]["sys-firewall"]["netvm"] = json!("sys-net");
    raw["domains"]["usr-home"]["netvm"] = json!("sys-firewall");
    raw["domains"]["usr-home"]["features"] = json!({"airlock-boot-foreground":"1"});
    raw["domains"]["usr-assistant"]["netvm"] = json!("sys-firewall");
    raw["domains"]["usr-assistant"]["features"] = json!({"airlock-role":"usr-assistant"});
    raw["domains"]["usr-assistant"]["prefs"] = json!({"autostart":true,"guivm":"sys-gui"});

    let inputs = BootInputs::new(raw.clone())?;
    assert_eq!(
        inputs
            .foreground_plan()?
            .parallel_start()
            .map(|pair| (pair.home().as_str(), pair.assistant().as_str())),
        Some(("usr-home", "usr-assistant"))
    );

    let providers = verification::Providers::new(inputs.topology(), true)?;
    let home = "usr-home".parse()?;
    let mut observed = Vec::new();
    providers.check(&home, |name, _| {
        observed.push(name.to_string());
        Ok(())
    })?;
    assert_eq!(observed, ["sys-firewall"]);
    // Neither previous success nor the optional overlap can release a stale provider.
    for target in [
        &home,
        inputs
            .foreground_plan()?
            .parallel_start()
            .unwrap()
            .assistant(),
    ] {
        assert!(
            providers
                .check(target, |_, _| bail!("provider restarted"))
                .is_err()
        );
    }
    assert!(providers.check(&"missing".parse()?, |_, _| Ok(())).is_err());

    let mut deferred_provider = raw.clone();
    deferred_provider["domains"]["usr-assistant"]["netvm"] = json!("sys-ctrl");
    let inputs = BootInputs::new(deferred_provider)?;
    assert!(inputs.foreground_plan()?.parallel_start().is_none());

    let mut gui_provider = raw.clone();
    gui_provider["domains"]["sys-clipboard"] = json!({"class":"StandaloneVM", "backend":backend,
            "netvm":null, "features":{"airlock-boot-foreground":"1", "airlock-clipboard-authority":"sys-gui"}});
    gui_provider["domains"]["usr-assistant"]["features"]["airlock-clipboard-service"] =
        json!("sys-clipboard");
    let inputs = BootInputs::new(gui_provider.clone())?;
    assert!(inputs.foreground_plan()?.parallel_start().is_none());
    gui_provider["domains"]["usr-home"]["features"]["airlock-clipboard-service"] =
        json!("sys-clipboard");
    let inputs = BootInputs::new(gui_provider)?;
    assert!(inputs.foreground_plan()?.parallel_start().is_some());

    raw["domains"]["usr-assistant"]["prefs"]["autostart"] = json!(false);
    let inputs = BootInputs::new(raw)?;
    assert!(inputs.foreground_plan()?.parallel_start().is_none());
    Ok(())
}
