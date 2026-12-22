use super::*;

/// The foreground set includes the home VM's inherited network path while leaving the controller deferred.
#[test]
fn foreground_boot_includes_home_and_its_network_dependencies() -> Result<()> {
    let mut home = declaration("usr-home", 1);
    home["features"]["airlock-boot-foreground"] = json!("1");
    home.as_object_mut().unwrap().remove("netvm");
    home["prefs"]["guivm"] = json!("sys-gui");
    let mut firewall = declaration("sys-firewall", 1);
    firewall["netvm"] = json!("sys-net");
    let mut controller = declaration("sys-ctrl", 1);
    controller["prefs"]["autostart"] = json!(false);
    let raw = json!({"schema":"airlock.qubes-topology.v1", "prefs":{"default_netvm":"sys-firewall"}, "domains":{
        "sys-gui":declaration("sys-gui", 1), "usr-home":home,
        "sys-net":declaration("sys-net", 1), "sys-firewall":firewall, "sys-ctrl":controller
    }});
    let inputs = airlock_machine_core::boot::BootInputs::new(raw.clone())?;
    let names = airlock_machine_core::boot::foreground_guests(inputs.topology())?;
    let names = names.iter().map(|name| name.as_str()).collect::<Vec<_>>();
    assert_eq!(names.len(), 4);
    assert!(names.contains(&"sys-gui"));
    let position = |name| names.iter().position(|value| *value == name).unwrap();
    assert!(position("sys-net") < position("sys-firewall"));
    assert!(position("sys-firewall") < position("usr-home"));

    let mut malformed = raw;
    malformed["domains"]["usr-home"]["features"]["airlock-boot-foreground"] = json!(true);
    let malformed = airlock_machine_core::boot::BootInputs::new(malformed)?;
    assert!(airlock_machine_core::boot::foreground_guests(malformed.topology()).is_err());
    Ok(())
}

/// Mixed scoped boot accepts diskless Hermit, joins readiness once and checks artifacts before cache reuse.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_boot_cache_checks_persistent_disks_before_reuse() -> Result<()> {
    let mut machine = hermit::mixed()?;
    let path = machine.physical(&machine.baseline).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["usr-home"]["features"]["airlock-boot-foreground"] = json!("1");
    topology["domains"]["sys-clipboard"]["features"]["airlock-boot-foreground"] = json!("1");
    let mut assistant = declaration("usr-assistant", 1);
    assistant["features"]["airlock-role"] = json!("usr-assistant");
    assistant["prefs"]["guivm"] = json!("sys-gui");
    topology["domains"]["usr-assistant"] = assistant;
    save(&path, &topology)?;
    machine.configure_boot(false)?;
    machine.data["boot_unit_states"] = json!({
        "usr-home":["inactive", "active"], "usr-assistant":["activating", "active"]
    });
    machine.persist()?;
    let first = machine.setup_gui(true)?;
    let handoff_path = machine.path("startup/gui-setup-result.json");
    let applied = read(&handoff_path)?;
    assert_eq!(first["scope"], "gui");
    assert_eq!(first["reused"], false);
    assert!(
        first["domains"]
            .as_array()
            .unwrap()
            .contains(&json!("sys-clipboard"))
    );
    assert!(
        first["domains"]
            .as_array()
            .unwrap()
            .contains(&json!("usr-home"))
    );
    assert!(
        first["domains"]
            .as_array()
            .unwrap()
            .contains(&json!("usr-assistant"))
    );
    let calls = machine.calls()?;
    let starts = calls
        .iter()
        .filter(|call| call[0] == "systemctl" && call[1] == "start")
        .collect::<Vec<_>>();
    assert_eq!(
        starts,
        vec![
            &json!([
                "systemctl",
                "start",
                "--no-block",
                "airlock-boot-guest@usr-home.service"
            ]),
            &json!([
                "systemctl",
                "start",
                "--no-block",
                "airlock-boot-guest@usr-assistant.service"
            ])
        ]
    );
    // Home may finish while the assistant remains in progress. The foreground
    // command must neither join its readiness nor start it a second time.
    assert!(!calls.iter().any(|call| call[0] == "systemctl"
        && call[1] == "show"
        && call.as_array().unwrap().last()
            == Some(&json!("airlock-boot-guest@usr-assistant.service"))));
    assert_eq!(
        read(machine.path("data.json"))?["boot_unit_states"]["usr-assistant"],
        json!(["activating", "active"])
    );

    // The retained active oneshot cannot vouch for a replacement home VM.
    machine.reload()?;
    machine.data["reported_systems"] = json!({"usr-home":store("replacement-home",2)});
    machine.persist()?;
    error(&machine.setup_gui(false)?, "running generation differs");
    machine.reload()?;
    machine.data["reported_systems"] = json!({});
    machine.persist()?;

    // Real Qubes saves lazily created empty device collections and the GUI's
    // keyboard layout after the foreground receipt, before deferred setup.
    let xml_path = machine.path("qubes.xml");
    let xml = fs::read_to_string(&xml_path)?;
    let runtime_xml = xml
        .replace("</volume-config></domain>", r#"</volume-config><devices class="block"/><devices class="usb"/></domain>"#)
        .replace(
            r#"<property name="name">sys-gui</property>"#,
            r#"<property name="name">sys-gui</property><property name="keyboard_layout">us++</property>"#,
        );
    let receipt_path = machine.path("machine/boot-configuration.json");
    let receipt = read(&receipt_path)?;
    let mut legacy = receipt.clone();
    legacy.as_object_mut().unwrap().remove("details");
    save(&receipt_path, &legacy)?;
    fs::write(
        &xml_path,
        runtime_xml.replacen(
            r#"<devices class="usb"/>"#,
            r#"<devices class="usb"><device backend-domain="sys-usb" id="1-1"/></devices>"#,
            1,
        ),
    )?;
    error(
        &machine.run(
            &["boot-setup", "--background", SETUP, "--apply"],
            None,
            false,
        )?,
        "sys-clipboard: comparison details unavailable in saved receipt",
    );
    save(&receipt_path, &receipt)?;

    // A populated collection still rejects deferred setup, naming the VM and
    // configuration category rather than losing the failure behind a boolean.
    error(
        &machine.run(
            &["boot-setup", "--background", SETUP, "--apply"],
            None,
            false,
        )?,
        "sys-clipboard: configuration",
    );
    fs::write(&xml_path, &runtime_xml)?;

    let policy_path = machine.path("qubes-policy.d/90-airlock.policy");
    let policy = fs::read(&policy_path)?;
    fs::write(&policy_path, "# changed policy\n")?;
    error(
        &machine.run(
            &["boot-setup", "--background", SETUP, "--apply"],
            None,
            false,
        )?,
        "shared Qubes state: policy",
    );
    fs::write(&policy_path, policy)?;

    // Check both kinds of GUI outcome before running any background setup.
    let reused = read(&handoff_path)?;
    assert_eq!(reused["outcome"]["boot_outcome"], "reused");
    let before = fs::read(&receipt_path)?;
    let mut stale = reused.clone();
    stale["boot"] = json!("00000000-0000-4000-8000-000000000000");
    let mut wrong_selection = reused.clone();
    wrong_selection["selection"] = json!("f".repeat(64));
    let mut wrong_partition = applied;
    wrong_partition["outcome"]["topology_hash"] = json!("f".repeat(64));
    for (invalid, reason) in [
        (stale, "another boot or selection"),
        (wrong_selection, "another boot or selection"),
        (
            wrong_partition,
            "GUI setup handoff contains unfinished work",
        ),
    ] {
        save(&handoff_path, &invalid)?;
        error(
            &machine.run(
                &["boot-setup", "--background", SETUP, "--apply"],
                None,
                false,
            )?,
            reason,
        );
        assert_eq!(fs::read(&receipt_path)?, before);
    }
    save(&handoff_path, &reused)?;

    assert_eq!(
        machine.run(
            &["boot-setup", "--background", SETUP, "--apply"],
            None,
            true
        )?["status"],
        "passed"
    );
    fs::write(&xml_path, xml)?;

    machine.data = read(machine.path("data.json"))?;
    machine.data["boot_unit_states"]["usr-assistant"] = json!(["failed"]);
    machine.persist()?;
    error(
        &machine.run(&["boot-start"], None, false)?,
        "usr-assistant startup unit is failed",
    );

    machine.data = read(machine.path("data.json"))?;
    machine.data["boot_unit_states"]["usr-assistant"] = json!(["activating", "active"]);
    machine.persist()?;
    machine.run(&["boot-start"], None, true)?;
    assert!(
        !machine.calls()?.iter().any(|call| call[0] == "qvm-start"
            && call.as_array().unwrap().contains(&json!("usr-assistant"))),
        "background must join the submitted job"
    );

    assert_eq!(machine.setup_gui(true)?["reused"], true);

    let executable = machine
        .path("view")
        .join(Path::new(&store("clipboard", 1)).file_name().unwrap())
        .join("kernel.elf");
    let saved_executable = executable.with_extension("saved");
    fs::rename(&executable, &saved_executable)?;
    let missing = machine.setup_gui(false)?;
    assert!(missing["error"].as_str().unwrap().contains("No such file"));
    fs::rename(&saved_executable, &executable)?;
    error(
        &machine.run(
            &["boot-setup", "--background", SETUP, "--apply"],
            None,
            false,
        )?,
        "sys-clipboard: artifact metadata",
    );
    assert_eq!(
        machine.setup_gui(true)?["reused"],
        false,
        "restoring the executable must invalidate the saved artifact metadata"
    );

    let xml_path = machine.path("qubes.xml");
    let xml = fs::read_to_string(&xml_path)?;
    fs::write(
        &xml_path,
        xml.replace(
            r#"<domain class="HermitVM"><properties><property name="name">sys-clipboard</property></properties>
<features/><tags/><volume-config>"#,
            r#"<domain class="HermitVM"><properties><property name="name">sys-clipboard</property></properties>
<features/><tags/><volume-config><volume name="unexpected" pool="file" vid="clipboard-disk"/>"#,
        ),
    )?;
    error(&machine.setup_gui(false)?, "Hermit volumes must be empty");
    fs::write(xml_path, xml)?;

    fs::remove_file(machine.path("sys-gui-private.img"))?;
    let result = machine.setup_gui(false)?;
    let message = result["error"].as_str().unwrap();
    assert!(message.contains("No such file") || message.contains("missing"));

    let mut machine = Machine::new()?;
    machine.configure_boot(false)?;
    machine.setup_gui(true)?;
    machine.configure_boot(true)?;
    error(&machine.setup_gui(false)?, "persistent disk");
    Ok(())
}

/// The foreground receipt must survive drift while the background helper runs.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_boot_cache_guards_publication_after_setup() -> Result<()> {
    let mut machine = Machine::new()?;
    machine.configure_boot(false)?;
    let path = machine.path("qubes.xml");
    let xml = fs::read_to_string(&path)?;
    // The first background apply creates usr-home and its writable disks.
    let mut initial = xml.clone();
    let home = initial
        .find(r#"<property name="name">usr-home</property>"#)
        .context("home VM")?;
    let start = initial[..home]
        .rfind("<domain ")
        .context("home domain start")?;
    let end = home
        + initial[home..]
            .find("</domain>")
            .context("home domain end")?
        + "</domain>".len();
    initial.replace_range(start..end, "");
    fs::write(&path, &initial)?;
    let gui = machine.setup_gui(true)?;
    assert_eq!(gui["domains"], json!(["sys-gui"]));
    let receipt = machine.path("machine/boot-configuration.json");
    let before = fs::read(&receipt)?;
    let background = ["boot-setup", "--background", SETUP, "--apply"];

    for (changed, reason) in [
        (
            xml.replace(
                "sys-gui</property>",
                "sys-gui</property><property name=\"memory\">4096</property>",
            ),
            "sys-gui: configuration",
        ),
        (
            xml.replace("<labels/>", "<labels><label id=\"x\"/></labels>"),
            "shared Qubes state: labels",
        ),
    ] {
        machine.reload()?;
        machine.data["xml_during_setup"] = json!(changed);
        machine.persist()?;
        error(&machine.run(&background, None, false)?, reason);
        assert_eq!(fs::read(&receipt)?, before);
        fs::write(&path, &initial)?;
    }

    machine.reload()?;
    machine.data["xml_during_setup"] = json!(xml);
    machine.persist()?;
    let applied = machine.run(&background, None, true)?;
    assert_eq!(applied["domains"], json!(["usr-home"]));
    assert_eq!(applied["reused"], false);
    let saved = fs::metadata(&receipt)?;
    assert_eq!(machine.run(&background, None, true)?["reused"], true);
    assert_eq!(fs::metadata(&receipt)?.modified()?, saved.modified()?);

    // An existing VM needing a settings update cannot acquire a replacement private disk.
    let updated = xml.replace(
        "usr-home</property>",
        "usr-home</property><property name=\"memory\">2048</property>",
    );
    fs::write(&path, &updated)?;
    let before = fs::read(&receipt)?;
    fs::copy(
        machine.path("usr-home-private.img"),
        machine.path("replacement.img"),
    )?;
    machine.reload()?;
    machine.data["xml_during_setup"] = json!(updated.replace("usr-home-private", "replacement"));
    machine.persist()?;
    error(
        &machine.run(&background, None, false)?,
        "shared Qubes state: owners",
    );
    assert_eq!(fs::read(&receipt)?, before);
    Ok(())
}

/// GUI authority and its transitive clients start after the guarded handoff; network providers can start first.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_foreground_boot_respects_clipboard_gui_authority() -> Result<()> {
    let mut machine = hermit::mixed()?;
    let path = machine.physical(&machine.baseline).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["sys-gui"] = declaration("sys-gui", 1);
    topology["domains"]["sys-gui"]["services"]["guivm"] = json!(true);
    topology["domains"]["sys-net"] = declaration("sys-net", 1);
    topology["domains"]["usr-home"]["netvm"] = json!("sys-net");
    topology["domains"]["usr-home"]["features"]["airlock-boot-foreground"] = json!("1");
    topology["domains"]["usr-home"]["features"]["airlock-clipboard-service"] =
        json!("sys-clipboard");
    topology["domains"]["sys-clipboard"]["features"]["airlock-clipboard-authority"] =
        json!("sys-gui");
    topology["domains"]["sys-clipboard"]["prefs"]["memory"] = json!(128);
    topology["domains"]["sys-clipboard"]["prefs"]["maxmem"] = json!(128);
    topology["domains"]["sys-clipboard"]["backend"]["artifact"]["authority"] = json!("normal");
    save(path, &topology)?;
    machine.configure_boot(false)?;
    // Supply the selected Hermit artifact and current execution evidence for the
    // independent probe immediately before the home VM starts.
    save(
        machine.path("runtime/airlock/hermit/sys-clipboard.json"),
        &json!({
            "boot_id":fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim(),
            "nonce":"fixture","artifact":topology["domains"]["sys-clipboard"]["backend"]["artifact"],
            "generation":"fixture","xid":1,"inode":null,"offset":0
        }),
    )?;
    fs::create_dir_all(machine.path("clipboard-console"))?;
    fs::write(
        machine.path("clipboard-console/guest-sys-clipboard.log"),
        "AIRLOCK_CLIPBOARD_EXECUTING authority=normal readiness=connected boot=fixture
",
    )?;
    machine.data["running"] = json!([]);
    machine.persist()?;

    machine.setup_gui(true)?;
    let before = machine
        .calls()?
        .into_iter()
        .filter(|call| call[0] == "airlock-start-qube-ready")
        .map(|call| call[1].clone())
        .collect::<Vec<_>>();
    assert_eq!(before, [json!("sys-net")]);
    error(
        &machine.run(&["boot-foreground"], None, false)?,
        "sys-gui must be running",
    );

    machine.reload()?;
    machine.data["running"]
        .as_array_mut()
        .unwrap()
        .push(json!("sys-gui"));
    machine.persist()?;
    machine.data["reported_systems"] =
        json!({"sys-gui":"/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-other-gui"});
    machine.persist()?;
    error(
        &machine.run(&["boot-foreground"], None, false)?,
        "GUI running generation differs",
    );
    machine.reload()?;
    machine.data["reported_systems"] = json!({});
    machine.data["xid_observations"] = json!({"sys-gui":[1,2]});
    machine.persist()?;
    error(
        &machine.run(&["boot-foreground"], None, false)?,
        "GUI restarted during startup readiness",
    );
    machine.reload()?;
    machine.data["xid_observations"] = json!({"sys-gui":[1]});
    machine.data["restart_gui_after_start"] = json!("sys-clipboard");
    machine.persist()?;
    error(
        &machine.run(&["boot-foreground"], None, false)?,
        "GUI restarted during foreground startup",
    );
    let partial = machine
        .calls()?
        .into_iter()
        .filter(|call| call[0] == "airlock-start-qube-ready")
        .map(|call| call[1].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        partial,
        [json!("sys-net"), json!("sys-clipboard")],
        "a restarted GUI must prevent home startup"
    );
    machine.reload()?;
    machine
        .data
        .as_object_mut()
        .unwrap()
        .remove("restart_gui_after_start");
    machine.persist()?;
    // The early NetVM can be replaced while the GUI handoff is in progress.
    machine.data["reported_systems"] = json!({"sys-net":store("other-net",2)});
    machine.persist()?;
    error(
        &machine.run(&["boot-foreground"], None, false)?,
        "provider sys-net is not ready",
    );
    machine.reload()?;
    machine.data["reported_systems"] = json!({});
    machine.persist()?;
    let after = machine.run(&["boot-foreground"], None, true)?;
    assert_eq!(after["started"], json!(["sys-clipboard", "usr-home"]));
    let starts = machine
        .calls()?
        .into_iter()
        .filter(|call| call[0] == "airlock-start-qube-ready")
        .map(|call| call[1].clone())
        .collect::<Vec<_>>();
    assert_eq!(
        starts,
        [
            json!("sys-net"),
            json!("sys-clipboard"),
            json!("sys-clipboard"),
            json!("sys-clipboard"),
            json!("usr-home")
        ]
    );
    machine.reload()?;
    machine.data["reported_systems"] =
        json!({"sys-gui":"/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-other-gui"});
    machine.persist()?;
    error(
        &machine.run(&["boot-foreground"], Some(after), false)?,
        "GUI running generation differs",
    );
    Ok(())
}

/// Boot start follows declared autostart and verifies the selected pool without requiring an older transaction.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_boot_start_verifies_declared_autostart() -> Result<()> {
    let mut machine = Machine::new()?;
    let path = machine.physical(&machine.baseline).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["sys-net"] = declaration("sys-net", 1);
    topology["domains"]["sys-net"]["prefs"]["provides_network"] = json!(true);
    let mut assistant = declaration("usr-assistant", 1);
    assistant["netvm"] = json!("sys-net");
    assistant["features"]["airlock-role"] = json!("usr-assistant");
    topology["domains"]["usr-assistant"] = assistant;
    save(path, &topology)?;
    machine.configure_boot(false)?;

    machine.data["running"]
        .as_array_mut()
        .unwrap()
        .push(json!("sys-net"));
    machine.data["network_failures"] = json!(1);
    machine.data["health_failures"] = json!(1);
    machine.persist()?;
    let result = machine.run(&["boot-start"], None, true)?;
    assert_eq!(result["started"], json!(["usr-assistant"]));

    // The first forwarding check fails even though the provider is running.
    // The successful retry admits the batch. Dispatch must then get a fresh probe.
    let calls = machine.calls()?;
    let before_start = calls.iter().take_while(|call| call[0] != "qvm-start");
    assert_eq!(
        before_start
            .filter(|call| call[0] == "qrexec-client"
                && call[2] == "sys-net"
                && call[3]
                    .as_str()
                    .is_some_and(|command| command.contains("qubes-network")))
            .count(),
        3
    );
    assert!(
        read(machine.path("data.json"))?["health_probes"]
            .as_u64()
            .unwrap()
            >= 3
    );
    assert_eq!(
        result["observed"]["usr-assistant"]["running"],
        store("usr-assistant-system", 1)
    );
    Ok(())
}
