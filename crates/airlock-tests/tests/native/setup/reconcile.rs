//! Setup evidence, property convergence and restart behavior.

use super::*;

/// Split setup refuses missing task evidence even when the helper invocation log is empty.
#[test]
fn setup_completion_requires_every_configured_vm_task() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["app"] = domain("green", Value::Null);
    let mut setup = Setup::new(desired, json!({}), json!({}))?;
    setup.peers.rules(
        "qvm-create",
        json!([{"write":{
            "names":"dom0\napp\n", "states":"dom0|Running\napp|Halted\n"
        }}]),
    )?;
    let mut prepare = setup.command("--apply")?;
    prepare
        .arg("--prepare-only")
        .env("AIRLOCK_SETUP_RUN_ID", "123");
    setup.peers.run(&mut prepare)?;
    let mut configure = setup.domain_command("app")?;
    configure.env("AIRLOCK_SETUP_RUN_ID", "123");
    setup.peers.run(&mut configure)?;
    // Independent task snapshots retain all three per-VM outcomes without the helper list.
    fs::write(setup.peers.path("logs/rust-setup-helpers.jsonl"), "")?;
    let finish = || -> Result<Command> {
        let mut command = setup.command("--apply")?;
        command
            .arg("--finish-only")
            .env("AIRLOCK_SETUP_RUN_ID", "123");
        Ok(command)
    };
    setup.peers.run(&mut finish()?)?;
    assert_eq!(setup.result()?["task_results"].as_array().unwrap().len(), 4);

    // Even an otherwise successful VM receipt cannot claim a whole setup scope.
    let current = setup.peers.path("state/current-setup.json");
    let accepted = fs::read(&current)?;
    let devices = setup.peers.path("logs/task-app-devices.json");
    let mut outcome: Value = setup.peers.read("logs/task-app-devices.json")?;
    outcome["scope"] = json!("all");
    fs::write(&devices, serde_json::to_vec(&outcome)?)?;
    let rejected = finish()?.output()?;
    assert!(!rejected.status.success());
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        error.contains("standalone setup requires applied outcomes"),
        "{error}"
    );
    assert_eq!(fs::read(&current)?, accepted);

    fs::remove_file(devices)?;
    let result = finish()?.output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("setup task"));
    // The failed finish cannot reuse the earlier finalized success.
    assert!(setup.result()?["rust_reconciled"].is_null());
    Ok(())
}

/// Query failures must never be treated as a missing preference that needs writing.
#[test]
fn setup_does_not_write_after_a_failed_setting_read() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["app"] = domain("green", Value::Null);
    let mut setup = Setup::new(desired, json!({"app":{}}), json!({}))?;
    setup.peers.rules(
        "qvm-prefs",
        json!([{"argc":2,"exit":1,"stderr":"transport failed"},{"argc":3}]),
    )?;
    let result = setup.command("--apply")?.output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("transport failed"));
    assert!(
        !setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["command"] == "qvm-prefs"
                && call["args"].as_array().unwrap().len() == 3)
    );
    assert!(
        !setup
            .peers
            .path("logs/task-app-configuration.json")
            .exists()
    );
    Ok(())
}

/// A successful create reply alone cannot establish the new VM's power state.
#[test]
fn setup_does_not_complete_a_guest_missing_from_the_live_inventory() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["app"] = domain("green", Value::Null);
    let setup = Setup::new(desired, json!({}), json!({}))?;
    let result = setup.command("--apply")?.output()?;
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("VM power state is missing"));
    assert!(
        !setup
            .peers
            .path("logs/task-app-configuration.json")
            .exists()
    );
    assert!(!setup.peers.path("state/current-setup.json").exists());
    Ok(())
}

/// Empty global settings must be made explicit even if the observed default is already empty.
#[test]
fn empty_global_defaults_become_explicit() -> Result<()> {
    let mut desired = topology();
    desired["prefs"] = json!({"default_kernel":""});
    let setup = Setup::new(desired, json!({}), json!({"default_kernel":""}))?;
    assert_eq!(setup.run("--apply")?["prefs_changed"], 1);
    assert!(
        setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["command"] == "qubes-prefs"
                && call["args"] == json!(["default_kernel", ""]))
    );

    fs::write(
        setup.peers.path("qubes.xml"),
        r#"<qubes><properties><property name="default_kernel"/></properties></qubes>"#,
    )?;
    let result = setup.run("--apply")?;
    assert_eq!(result["prefs_changed"], 0);
    assert_eq!(result["restart_required"], false);
    Ok(())
}

/// A missing external NetVM is deferred while other safe settings are still reconciled.
#[test]
fn missing_external_network_provider_is_not_assigned() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["dev"] = domain("green", json!("sys-firewall"));
    let setup = Setup::new(
        desired,
        json!({"dev":{"prefs":{"label":"green","autostart":false}}}),
        json!({}),
    )?;
    let result = setup.run("--apply")?;
    assert_eq!(result["domains_changed"], 0);
    assert!(
        result["live_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| action["action"] == "defer"
                && action["domain"] == "dev"
                && action["field"] == "netvm")
    );
    assert!(
        !setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["args"] == json!(["dev", "netvm", "sys-firewall"]))
    );
    Ok(())
}

/// A paused VM still needs a restart. Its receipt must preserve the actual observation.
#[test]
fn paused_guest_changes_are_pending_until_restart() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["app"] = domain("green", Value::Null);
    let setup = Setup::new(desired, json!({"app":{"state":"Paused"}}), json!({}))?;
    let result = setup.run("--apply")?;
    assert_eq!(result["restart_required"], true);
    assert!(
        result["restart_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| action["domain"] == "app" && action["state"] == "Paused")
    );
    Ok(())
}

/// Memory precedes maxmem, and running VMs report the changes requiring a restart.
#[test]
fn preference_order_and_restart_receipts_are_preserved() -> Result<()> {
    let mut desired = topology();
    let mut vm = domain("gray", Value::Null);
    vm["prefs"] = json!({"autostart":false,"maxmem":4096,"memory":2048,"vcpus":2});
    vm["services"] = json!({"network-manager":false});
    desired["domains"]["usr-home"] = vm;
    let setup = Setup::new(
        desired,
        json!({"usr-home":{"state":"Running","prefs":{
        "label":"gray","autostart":false,"netvm":null,"memory":4096,"maxmem":8192,"vcpus":4},
        "services":{"network-manager":true}}}),
        json!({}),
    )?;
    let saved_setup = setup.peers.path("state/current-setup.json");
    fs::create_dir_all(saved_setup.parent().unwrap())?;
    let previous_setup = json!({"status": "passed", "restart_required": false});
    fs::write(&saved_setup, serde_json::to_vec(&previous_setup)?)?;
    let previous_file = fs::File::open(&saved_setup)?;
    let saved_topology = setup.peers.path("state/current-topology.json");
    let previous_topology = json!({"domains": {}});
    fs::write(&saved_topology, serde_json::to_vec(&previous_topology)?)?;
    let previous_topology_file = fs::File::open(&saved_topology)?;
    let result = setup.run("--apply")?;
    assert_eq!(result["restart_required"], true);
    let calls = setup.peers.calls()?;
    let position = |args: Value| calls.iter().position(|call| call["args"] == args).unwrap();
    assert!(
        position(json!(["usr-home", "memory", "2048"]))
            < position(json!(["usr-home", "maxmem", "4096"]))
    );
    for (field, value) in [("memory", "2048"), ("network-manager", "off")] {
        assert!(result["restart_actions"].as_array().unwrap().iter().any(
            |action| action["domain"] == "usr-home"
                && action["field"] == field
                && action["value"] == value
                && action["state"] == "Running"
        ));
    }
    assert_eq!(
        serde_json::from_reader::<_, Value>(previous_file)?,
        previous_setup
    );
    assert_eq!(
        setup.peers.read("state/current-setup.json")?["restart_required"],
        true
    );
    assert_eq!(
        serde_json::from_reader::<_, Value>(previous_topology_file)?,
        previous_topology
    );
    assert_eq!(
        fs::read(&saved_topology)?,
        fs::read(setup.peers.path("topology.json"))?
    );
    Ok(())
}

/// Generation-linked configuration is readable and identical observed state produces no mutations on repeat setup.
#[test]
fn reconciled_topology_is_idempotent() -> Result<()> {
    let mut desired = topology();
    let mut vm = domain("green", Value::Null);
    vm["prefs"]["memory"] = json!(1024);
    vm["features"] = json!({"airlock-role":"usr-home"});
    vm["services"] = json!({"network-manager":false});
    desired["domains"]["usr-home"] = vm;
    let setup = Setup::new(
        desired,
        json!({"usr-home":{"prefs":{"label":"green","netvm":null,"autostart":false,"memory":1024},
        "features":{"airlock-role":"usr-home"},"services":{"network-manager":false}}}),
        json!({}),
    )?;
    fs::create_dir(setup.peers.path("generation"))?;
    fs::create_dir(setup.peers.path("etc"))?;
    symlink("../generation", setup.peers.path("etc/static"))?;
    symlink(
        "etc/static/topology.json",
        setup.peers.path("topology.json"),
    )?;
    fs::write(
        setup.peers.path("qubes.xml"),
        r#"<qubes><domains><domain><properties>
      <property name="name">usr-home</property><property name="netvm"/>
    </properties></domain></domains></qubes>"#,
    )?;
    setup.run("--apply")?;
    fs::write(setup.peers.path("calls.jsonl"), "")?;
    let result = setup.run("--apply")?;
    for key in [
        "domains_changed",
        "prefs_changed",
        "features_changed",
        "services_changed",
        "qrexec_policy_changed",
    ] {
        assert_eq!(result[key], 0, "{key}");
    }
    assert_eq!(result["restart_required"], false);
    assert_eq!(result["restart_actions"], json!([]));
    assert!(!setup.peers.calls()?.iter().any(|call| matches!(
        call["command"].as_str(),
        Some("qvm-prefs" | "qvm-features" | "qvm-service")
    ) && call["args"].as_array().unwrap().len()
        == 3));
    Ok(())
}
