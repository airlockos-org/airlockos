//! Completion evidence across scoped and partitioned setup.

use super::*;

/// Dom0 completion remains private, durable and idempotent, and damaged records are never overwritten.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_setup_completion_preserves_damaged_state() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let native = common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service");
    let run = |action: &str| -> Result<airlock_vm_service::support::Output> {
        let mut command = Command::new(&native);
        command
            .args(["setup", action])
            .env("AIRLOCK_SETUP_STATE", "/var/lib/airlock/setup/state.json");
        common::run(&mut common::namespace(&command, temporary.path())?, None)
    };
    assert_eq!(run("status")?.checked()?, b"incomplete\n");
    let path = temporary.path().join("setup/state.json");
    assert!(!path.exists());
    assert_eq!(run("complete")?.checked()?, b"complete\n");
    let before = fs::read(&path)?;
    assert_eq!(
        serde_json::from_slice::<Value>(&before)?,
        json!({"schema":1,"completed":true})
    );
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(run("complete")?.checked()?, b"complete\n");
    assert_eq!(fs::read(&path)?, before);

    for damaged in [
        "corrupt",
        r#"{"schema":2,"completed":true}"#,
        r#"{"schema":1,"completed":false}"#,
        r#"{"schema":1,"completed":true,"completed":false}"#,
    ] {
        fs::write(&path, damaged)?;
        assert!(!run("complete")?.status.success());
        assert_eq!(fs::read_to_string(&path)?, damaged);
    }
    Ok(())
}

/// Physical GPU validation must stop setup before template imports or VM mutations can begin.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_gpu_guard_precedes_topology_mutation() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["usr-home"] = domain("green", Value::Null);
    let mut setup = Setup::new(desired, json!({}), json!({}))?;
    fs::create_dir(setup.peers.path("etc"))?;
    fs::write(setup.peers.path("etc/gui-gpu.json"), r#"{"enable":true}"#)?;
    setup.peers.rules(
        "airlock-dom0-service",
        json!([{"prefix":["gpu","check"],"stdout":r#"{"error":"GPU identity refused"}"#,"exit":1}]),
    )?;
    let isolated = common::namespace(&setup.command("--apply")?, &setup.peers.path(""))?;
    let args: Vec<_> = isolated.get_args().collect();
    let index = args
        .iter()
        .position(|arg| *arg == "--")
        .context("setup command in namespace")?;
    let mut command = Command::new(isolated.get_program());
    command
        .args(&args[..index])
        .args(["--tmpfs", "/etc", "--ro-bind"])
        .arg(setup.peers.path("etc"))
        .arg("/etc/airlock")
        .args(&args[index..]);
    for (key, value) in isolated.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    assert!(!common::run(&mut command, None)?.status.success());
    assert!(!setup.peers.calls()?.iter().any(|call| matches!(
        call["command"].as_str(),
        Some("qvm-create" | "qvm-template-postprocess")
    ) || (call["command"] == "qvm-prefs"
        && call["args"].as_array().unwrap().len() == 3)));
    Ok(())
}

/// A declared provider is an internal obligation even when only its client is reconciled.
#[test]
fn single_domain_setup_refuses_missing_declared_provider() -> Result<()> {
    let mut desired = topology();
    desired["domains"]["dev"] = domain("green", json!("provider"));
    desired["domains"]["provider"] = domain("red", Value::Null);
    let setup = Setup::new(
        desired,
        json!({"dev":{"prefs":{"label":"green","autostart":false}}}),
        json!({}),
    )?;
    let output = common::run(&mut setup.domain_command("dev")?, None)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("declared NetVM is missing"));
    assert!(
        !setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["command"] == "qvm-prefs"
                && call["args"] == json!(["dev", "netvm", "provider"]))
    );
    Ok(())
}

/// Split setup phases preserve preparation and VM changes without duplicate receipt aggregation.
#[test]
fn split_setup_preserves_global_and_vm_results() -> Result<()> {
    let mut desired = topology();
    let source = tempfile::tempdir()?;
    for name in ["vmlinuz", "initramfs", "modules.img"] {
        fs::write(source.path().join(name), name)?;
    }
    desired["kernels"] = json!({"test-kernel":{"source":source.path()}});
    desired["prefs"] = json!({"default_kernel":"test-kernel"});
    desired["domains"]["dev"] = domain("green", Value::Null);
    desired["domains"]["dev"]["prefs"]["memory"] = json!(1024);
    let setup = Setup::new(
        desired,
        json!({"dev":{"prefs":{"label":"green","netvm":null,"autostart":false,"memory":512}}}),
        json!({}),
    )?;
    fs::write(
        setup.peers.path("qubes.xml"),
        r#"<qubes><domains><domain><properties>
        <property name="name">dev</property><property name="netvm"/>
    </properties></domain></domains></qubes>"#,
    )?;
    setup.peers.run(
        setup
            .command("--apply")?
            .arg("--prepare-only")
            .env("AIRLOCK_SETUP_RUN_ID", "123"),
    )?;
    assert!(
        !setup
            .peers
            .calls()?
            .iter()
            .any(|call| call["command"] == "qvm-create")
    );
    setup.peers.run(
        setup
            .domain_command("dev")?
            .env("AIRLOCK_SETUP_RUN_ID", "123"),
    )?;
    setup.peers.run(
        setup
            .command("--apply")?
            .arg("--finish-only")
            .env("AIRLOCK_SETUP_RUN_ID", "123"),
    )?;
    let result = setup.result()?;
    assert_eq!(result["prefs_changed"], 2);
    assert_eq!(result["restart_required"], false);
    for (kind, field) in [("global-pref", "default_kernel"), ("domain-pref", "memory")] {
        assert_eq!(
            result["live_actions"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|action| action["type"] == kind && action["field"] == field)
                .count(),
            1
        );
    }
    Ok(())
}
