//! Ordering, provider admission and device ownership during startup.

use super::*;

/// Scope selection keeps providers and GUI setup before deferred personal VMs.
#[test]
fn startup_scope_preserves_network_device_and_gui_order() -> Result<()> {
    let mut desired = topology();
    for (name, label, netvm) in [
        ("sys-net", "red", Value::Null),
        ("sys-firewall", "green", json!("sys-net")),
        ("sys-gui", "black", Value::Null),
        ("sys-config-staging", "gray", Value::Null),
        ("dev", "green", json!("sys-firewall")),
    ] {
        desired["domains"][name] = domain(label, netvm);
    }
    for name in ["sys-net", "sys-firewall", "sys-gui"] {
        desired["domains"][name]["prefs"]["autostart"] = json!(true);
        desired["domains"][name]["features"]["airlock-role"] = json!(name);
        desired["domains"][name]["prefs"]["guivm"] = if name == "sys-gui" {
            json!("dom0")
        } else {
            Value::Null
        };
    }
    desired["domains"]["sys-net"]["prefs"]["provides_network"] = json!(true);
    desired["domains"]["sys-firewall"]["prefs"]["provides_network"] = json!(true);
    desired["prefs"] = json!({"default_guivm":"sys-gui","default_netvm":"sys-firewall"});
    let mut setup = Setup::new(desired, json!({}), json!({}))?;
    // Publish each created VM to subsequent upstream inventory reads.
    let mut names = String::from("dom0\n");
    let mut states = String::from("dom0|Running\n");
    let mut classes = String::from("dom0|AdminVM\n");
    let mut creates = Vec::new();
    for (name, label) in [
        ("sys-net", "red"),
        ("sys-firewall", "green"),
        ("sys-gui", "black"),
        ("sys-config-staging", "gray"),
        ("dev", "green"),
    ] {
        names.push_str(&format!("{name}\n"));
        states.push_str(&format!("{name}|Halted\n"));
        classes.push_str(&format!("{name}|StandaloneVM\n"));
        creates.push(
            json!({"args": ["--class", "StandaloneVM", "--label", label, name],
            "write": {"names": names, "states": states, "classes": classes}}),
        );
    }
    for (file, initial) in [
        ("names", "dom0\n"),
        ("states", "dom0|Running\n"),
        ("classes", "dom0|AdminVM\n"),
    ] {
        fs::write(setup.peers.path(file), initial)?;
    }
    setup.peers.rules("qvm-create", json!(creates))?;
    setup.peers.rules("qvm-ls", json!([
        {"args": ["--raw-data", "--fields", "NAME", "--no-spinner"], "stdout_file": "names"},
        {"args": ["--raw-data", "--fields", "NAME,STATE", "--no-spinner"], "stdout_file": "states"},
        {"args": ["--raw-data", "--fields", "NAME,CLASS", "--no-spinner"], "stdout_file": "classes"}
    ]))?;

    let mut command = setup.command("--apply")?;
    command
        .arg("--boot-critical")
        .env("AIRLOCK_DOM0_NETWORK_PCI_DEVICES", "00_1f.6")
        .env(
            "AIRLOCK_SETUP_CONFIG_STATUS_DEVICE",
            setup.peers.path("status"),
        );
    fs::write(setup.peers.path("status"), "")?;
    let output = common::run(&mut command, None)?;
    anyhow::ensure!(
        output.status.success(),
        "startup setup: {log}",
        log = fs::read_to_string(setup.peers.path("logs/setup-config.commands.log"))?
    );
    let output = fs::read_to_string(setup.peers.path("status"))?;
    let result = setup.result()?;
    assert_eq!(result["scope"], "boot-critical");
    assert_eq!(result["domains_changed"], 3);
    let calls = setup.peers.calls()?;
    let before = |first: &str, first_args: Value, second: &str, second_args: Value| {
        let position = |command: &str, arguments: &Value| {
            calls
                .iter()
                .position(|call| call["command"] == command && call["args"] == *arguments)
        };
        assert!(
            position(first, &first_args)
                .is_some_and(|a| position(second, &second_args).is_some_and(|b| a < b)),
            "{first} {first_args} must precede {second} {second_args}: {calls:?}"
        );
    };
    before(
        "qvm-create",
        json!(["--class", "StandaloneVM", "--label", "red", "sys-net"]),
        "qvm-create",
        json!([
            "--class",
            "StandaloneVM",
            "--label",
            "green",
            "sys-firewall"
        ]),
    );
    before(
        "qvm-prefs",
        json!(["sys-net", "netvm", "none"]),
        "qvm-device",
        json!([
            "pci",
            "assign",
            "--required",
            "--port",
            "sys-net",
            "dom0:00_1f.6"
        ]),
    );
    before(
        "qvm-device",
        json!([
            "pci",
            "assign",
            "--required",
            "--port",
            "sys-net",
            "dom0:00_1f.6"
        ]),
        "qvm-prefs",
        json!(["sys-firewall", "netvm", "sys-net"]),
    );
    before(
        "qvm-prefs",
        json!(["sys-gui", "netvm", "none"]),
        "qubes-prefs",
        json!(["default_guivm", "sys-gui"]),
    );
    assert!(!calls.iter().any(|call| call["command"] == "qvm-create"
        && matches!(call["args"].as_array().and_then(|args| args.last()).and_then(Value::as_str),
            Some("dev" | "sys-config-staging"))));
    assert!(output.contains("Topology configured; verifying required VMs next"));

    let output = common::run(setup.command("--apply")?.arg("--deferred"), None)?;
    anyhow::ensure!(
        output.status.success(),
        "deferred setup: {log}",
        log = fs::read_to_string(setup.peers.path("logs/setup-config.commands.log"))?
    );
    let result = setup.result()?;
    assert_eq!(result["scope"], "deferred");
    assert_eq!(result["domains_changed"], 2);
    assert_eq!(result["devices_changed"], 0);
    Ok(())
}

/// Automatic NIC assignment excludes recovery routes for sys-net while allowing its replacement VM.
#[test]
fn automatic_pci_assignment_preserves_recovery_exclusions() -> Result<()> {
    for (name, route, exclusions, expected) in [
        ("sys-net", "00_1f.6", "", vec!["00_1c.0-00_00.0"]),
        ("sys-net", "", "00_1c.0-00_00.0", vec!["00_1f.6"]),
        (
            "usr-assistant",
            "00_1f.6",
            "",
            vec!["00_1f.6", "00_1c.0-00_00.0"],
        ),
    ] {
        let mut desired = topology();
        desired["domains"][name] = domain("red", Value::Null);
        desired["domains"][name]["prefs"]["provides_network"] = json!(true);
        desired["domains"][name]["features"] =
            json!({"airlock-role":name,"airlock-auto-network-pci":"1"});
        let setup = Setup::new(desired, json!({}), json!({}))?;
        let mut command = setup.command("--plan")?;
        command
            .env(
                "AIRLOCK_DOM0_NETWORK_PCI_DEVICES",
                "00_1f.6\n00_1c.0-00_00.0\n00_1c.0-00_00.0\n",
            )
            .env("AIRLOCK_DOM0_DEFAULT_ROUTE_PCI_DEVICES", route)
            .env("AIRLOCK_SYS_NET_PCI_EXCLUDE", exclusions);
        setup.peers.run(&mut command)?;
        let result = setup.result()?;
        let actual: Vec<_> = result["live_actions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|action| action["type"] == "domain-device" && action["action"] == "assign")
            .map(|action| action["value"].as_str().unwrap())
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|port| format!("dom0:{port} mode=required match=port"))
            .collect();
        assert_eq!(actual, expected);
    }
    Ok(())
}

/// Provider startup follows dependency order and excludes disabled and ordinary application VMs.
#[test]
fn provider_startup_selects_autostart_network_providers() -> Result<()> {
    let mut peers = Peers::new()?;
    peers.rules("airlock-start-qube-ready", json!([{}]))?;
    let mut desired = topology();
    for (name, netvm, autostart, provider) in [
        ("sys-net", Value::Null, true, true),
        ("sys-firewall", json!("sys-net"), true, true),
        ("sys-vpn", Value::Null, false, true),
        ("dev", json!("sys-net"), true, false),
        ("sys-none", json!("none"), true, true),
    ] {
        desired["domains"][name] = json!({"backend":{"system":{"source":format!("/nix/store/{name}")}},
            "netvm":netvm,"prefs":{"autostart":autostart,"provides_network":provider}});
    }
    fs::write(peers.path("topology.json"), serde_json::to_vec(&desired)?)?;
    let mut command = peers.command(common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service"))?;
    command
        .arg("start-network-providers")
        .env(
            "AIRLOCK_DOM0_SERVICE",
            common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service"),
        )
        .env("AIRLOCK_QUBES_TOPOLOGY", peers.path("topology.json"))
        .env(
            "AIRLOCK_START_QUBE_READY",
            peers.path("bin/airlock-start-qube-ready"),
        )
        .env("AIRLOCK_LOG_DIR", peers.path("logs"));
    peers.run(&mut command)?;
    let result = peers.read("logs/start-network-providers.json")?;
    assert_eq!(
        result["providers"],
        json!(["sys-net", "sys-none", "sys-firewall"])
    );
    assert_eq!(result["started_or_running"], result["providers"]);
    assert_eq!(result["failed"], json!([]));
    let actual: Vec<_> = peers
        .calls()?
        .into_iter()
        .map(|call| call["args"][0].clone())
        .collect();
    assert_eq!(
        actual,
        vec![json!("sys-net"), json!("sys-none"), json!("sys-firewall")]
    );
    // A failed parent blocks the entire chain but not independent providers.
    desired["domains"]["sys-vpn"]["prefs"]["autostart"] = json!(true);
    desired["domains"]["sys-vpn"]["netvm"] = json!("sys-firewall");
    fs::write(peers.path("topology.json"), serde_json::to_vec(&desired)?)?;
    peers.rules(
        "airlock-start-qube-ready",
        json!([{"prefix":["sys-net"],"exit":1},{}]),
    )?;
    peers.environment(&mut command)?;
    let before = peers.calls()?.len();
    assert!(!common::run(&mut command, None)?.status.success());
    let report = peers.read("logs/start-network-providers.json")?;
    assert_eq!(
        report["failed"],
        json!(["sys-net", "sys-firewall", "sys-vpn"])
    );
    assert_eq!(report["started_or_running"], json!(["sys-none"]));
    assert_eq!(
        peers.calls()?[before..]
            .iter()
            .map(|c| c["args"][0].clone())
            .collect::<Vec<_>>(),
        vec![json!("sys-net"), json!("sys-none")]
    );
    Ok(())
}

/// Planning imports and kernel setup must describe effects without executing mutating commands.
#[test]
fn template_and_kernel_planning_has_no_upstream_side_effects() -> Result<()> {
    let mut setup = Setup::new(topology(), json!({}), json!({}))?;
    for name in ["kernel", "template"] {
        fs::create_dir(setup.peers.path(name))?;
    }
    fs::write(setup.peers.path("template/root.img"), "root fixture")?;
    fs::write(
        setup.peers.path("template/template.conf"),
        "qrexec=1\nvirt-mode=pvh\n",
    )?;
    for name in ["vmlinuz", "initramfs", "modules.img"] {
        fs::write(setup.peers.path("kernel").join(name), name)?;
    }
    setup.topology["templates"] = json!({"fedora-44-xfce":{"import":true,"skip_start":true,"source":setup.peers.path("template")}});
    setup.topology["kernels"] = json!({"6.12.64-1.fc41":{"source":setup.peers.path("kernel")}});
    let mut vm = domain("green", Value::Null);
    vm["class"] = json!("AppVM");
    vm["template"] = json!("fedora-44-xfce");
    setup.topology["domains"]["usr-home"] = vm;
    let result = setup.run("--plan")?;
    for key in ["templates_changed", "kernels_changed", "domains_changed"] {
        assert_eq!(result[key], 1, "{key}");
    }
    assert!(!setup.peers.calls()?.iter().any(|call| matches!(
        call["command"].as_str(),
        Some("qvm-create" | "qvm-template-postprocess" | "qvm-volume")
    )));
    assert_eq!(fs::read_dir(setup.peers.path("vm-kernels"))?.count(), 0);
    Ok(())
}
