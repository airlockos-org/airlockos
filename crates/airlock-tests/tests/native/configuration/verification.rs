use super::*;

/// Boot verification compares the active system with the expected generation, rather than trusting a staged profile link.
#[test]
fn configuration_boot_verification_requires_the_running_generation() -> Result<()> {
    for running in ["/nix/store/new-system", "/nix/store/old-system"] {
        let config = Config::new()?;
        let pending = running.ends_with("old-system");
        let selected = config.path("new-system");
        let observed = config.path(if pending { "old-system" } else { "new-system" });
        fs::create_dir_all(&selected)?;
        fs::create_dir_all(&observed)?;
        for (link, target) in [
            (config.path("profiles/host-system"), &selected),
            (config.path("current-system"), &observed),
        ] {
            fs::create_dir_all(link.parent().unwrap())?;
            let _ = fs::remove_file(&link);
            std::os::unix::fs::symlink(target, &link)?;
        }
        config.write(
            "state/last-apply.json",
            &json!({"schema":"airlock.system-apply.v1","status":"passed","host_system_source":selected}),
        )?;
        config.write("state/current-plan.json",&json!({"reboot_required":true,"reboot_actions":[{"type":"dom0-nixos-system","switch_action":"boot","reason":"test host generation"}]}))?;
        let output = common::run(
            config
                .command("boot-verify", &[])?
                .env("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE", &selected),
            None,
        )?;
        assert_eq!(output.status.success(), !pending);
        let result = config.read("logs/config-boot-verify.json")?;
        assert_eq!(result["schema"], "airlock.config-boot-verify.v1");
        assert_eq!(result["pending_reboot"]["required"], pending);
        if pending {
            assert_eq!(
                result["reason"],
                "running system does not point at expected generation"
            );
        } else {
            for field in [
                "expected_host_system_source",
                "last_apply_host_system_source",
                "host_system_profile_resolved_target",
                "run_current_system_resolved_target",
            ] {
                assert_eq!(result[field], json!(observed));
            }
        }
    }
    Ok(())
}

/// Matching links alone cannot turn failed activation or incomplete reboot evidence into success.
#[test]
fn configuration_boot_verification_requires_supported_expectations() -> Result<()> {
    let config = Config::new()?;
    let host = config.path("expected-host");
    fs::create_dir(&host)?;
    for link in ["profiles/host-system", "current-system"] {
        let path = config.path(link);
        fs::create_dir_all(path.parent().unwrap())?;
        symlink(&host, path)?;
    }
    let verify = || -> Result<Value> {
        let output = common::run(
            config
                .command("boot-verify", &[])?
                .env_remove("AIRLOCK_EXPECTED_HOST_SYSTEM_SOURCE"),
            None,
        )?;
        let result = config.read("logs/config-boot-verify.json")?;
        assert_eq!(output.status.success(), result["status"] == "passed");
        Ok(result)
    };
    for (overall, step) in [("failed", "passed"), ("passed", "failed")] {
        config.write(
            "state/last-apply.json",
            &json!({
                "schema":"airlock.system-apply.v1", "status":overall,
                "host_system_status":step, "host_system_source":host
            }),
        )?;
        assert_eq!(
            verify()?["reason"],
            "expected host requires a successful activation receipt"
        );
    }
    config.write(
        "state/last-apply.json",
        &json!({
            "schema":"airlock.system-apply.v1", "status":"passed",
            "host_system_status":"passed", "host_system_source":host,
            "reboot_actions":[{"type":"dom0-nixos-system","switch_action":"boot"}]
        }),
    )?;
    config.write("state/current-plan.json", &json!({"reboot_required":true}))?;
    assert_eq!(
        verify()?["reason"],
        "config status still reports a pending reboot"
    );
    config.write("state/current-plan.json", &json!({"reboot_required":false}))?;
    assert_eq!(verify()?["status"], "passed");
    for (source, expected) in [(config.path("different-host"), "failed"), (host, "passed")] {
        config.write("state/current-plan.json", &json!({"reboot_required":true,
            "reboot_actions":[{"type":"dom0-nixos-system","switch_action":"boot","source":source}]
        }))?;
        assert_eq!(verify()?["status"], expected);
    }
    Ok(())
}

/// An invalid installed report is distinct from absence. An old log cannot
/// replace the outcome of a newer published setup generation.
#[test]
fn configuration_status_distinguishes_missing_and_invalid_records() -> Result<()> {
    let config = Config::new()?;
    let status = || -> Result<Value> { common::json(&mut config.command("status", &[])?, None) };
    config.write(
        "logs/setup-config.json",
        &json!({"schema":"airlock.setup-config.v1","status":"passed"}),
    )?;
    assert_eq!(status()?["setup_source"], "log");
    config.write("state/setup-config.json.generation", &json!("changed"))?;
    let missing = status()?;
    assert_eq!(missing["setup_source"], "current");
    assert!(missing["setup"].is_null());
    config.write("state/current-setup.json", &json!(["invalid"]))?;
    let damaged = status()?;
    assert!(damaged["setup"].is_null());
    assert_eq!(damaged["setup_log"]["status"], "passed");
    assert!(
        damaged["invalid_sources"]
            .as_array()
            .unwrap()
            .contains(&json!(config.path("state/current-setup.json")))
    );
    config.write("state/current-plan.json", &Value::Null)?;
    assert!(
        !common::run(&mut config.command("status", &[])?, None)?
            .status
            .success()
    );
    Ok(())
}

/// Status distinguishes boot declarations, applied topology, pending VM restarts and staged versus running host generations.
#[test]
fn configuration_status_reports_applied_state_and_consumes_boot_intent() -> Result<()> {
    let mut config = Config::new()?;
    config.data["qvm_rows"] = json!([
        "sys-config-vault|StandaloneVM|Running||black",
        "work|AppVM|Halted|template|green",
        "other|AppVM|Halted|template|red"
    ]);
    config.topology["domains"] = json!({"sys-config-vault": {"class": "StandaloneVM", "template": null, "backend": {"type": "nix-closure"}}, "work": {"class": "AppVM", "template": "template"}});
    config.topology["qrexec_policy"]["rules"] = json!([{"service": "airlock.PolicyProbe", "argument": "*", "source": "dom0", "target": "sys-config-vault", "action": "allow"}]);
    config.write("generation/qubes-topology.json", &config.topology)?;
    symlink("../generation", config.path("etc/static"))?;
    symlink(
        "static/qubes-topology.json",
        config.path("etc/qubes-topology.json"),
    )?;
    let mut applied = config.topology.clone();
    applied["domains"]["from-current"] = json!({"class": "AppVM", "template": "template"});
    config.write("state/current-topology.json", &applied)?;
    config.write("logs/config-apply.json", &json!({"schema": "airlock.config-apply.v1", "status": "passed", "candidate_commit": "abc123"}))?;
    let restart = json!({"type": "domain-pref", "action": "restart", "domain": "sys-config-vault", "field": "memory", "reason": "running VM requires restart"});
    config.write("logs/setup-config.json", &json!({"schema": "airlock.setup-config.v1", "status": "passed", "restart_required": true, "restart_actions": [restart], "live_actions": []}))?;
    config.write(
        "state/current-system.json",
        &json!({"schema": "airlock.system.v1", "dom0": {"profile": {"message": "from-test"}}}),
    )?;
    config.write("state/current-plan.json", &json!({"live_actions": [], "reboot_actions": [], "reboot_required": false, "reboot_reasons": []}))?;
    let host = config.path("host-system");
    let old = config.path("old-host-system");
    let profile = config.path("airlock-profile");
    for path in [&host, &old, &profile] {
        fs::create_dir(path)?;
    }
    symlink(&host, config.path("profiles/host-system"))?;
    symlink(&host, config.path("current-system"))?;
    symlink(&profile, config.path("profiles/airlock-system"))?;
    config.write("state/last-apply.json", &json!({"schema": "airlock.system-apply.v1", "status": "passed", "host_system_status": "passed", "host_system_source": host, "host_system_switch_action": "switch", "reboot_required": false}))?;
    for (name, status) in [
        ("current-deployment.json", "passed"),
        ("last-deployment.json", "failed"),
        ("current-config-apply.json", "passed"),
        ("last-config-apply.json", "failed"),
    ] {
        config.write(
            &format!("state/{name}"),
            &json!({"status": status, "deployment_id": name.replace("config-apply","deployment")}),
        )?;
    }
    fs::create_dir(config.path("policy.d"))?;
    fs::write(
        config.path("policy.d/90-airlock.policy"),
        r"# Managed policy
    airlock.PolicyProbe * dom0 sys-config-vault allow
    airlock.PolicyProbe * @anyvm @anyvm deny
",
    )?;
    let status = || -> Result<Value> { common::json(&mut config.command("status", &[])?, None) };
    let saved = config.read("state/current-config-apply.json")?;
    config.write(
        "state/current-config-apply.json",
        &json!({"deployment_id":"older"}),
    )?;
    assert!(status().is_err());
    config.write("state/current-config-apply.json", &saved)?;
    for group in ["setup", "current", "last"] {
        let marker = config.path(&format!("state/{group}.pending"));
        fs::write(&marker, b"pending")?;
        assert!(status().is_err());
        fs::remove_file(marker)?;
    }
    let result = status()?;
    assert_eq!(result["schema"], "airlock.config-status.v1");
    assert_eq!(result["status"], "applied");
    assert_eq!(result["topology"]["source"], "current");
    assert_eq!(result["topology"]["boot_present"], true);
    assert_eq!(result["topology"]["current_present"], true);
    assert!(
        result["topology"]["domain_names"]
            .as_array()
            .unwrap()
            .contains(&json!("from-current"))
    );
    assert_eq!(result["qvm"]["domains"].as_array().unwrap().len(), 3);
    assert_eq!(
        result["qvm"]["managed_domains"].as_array().unwrap().len(),
        2
    );
    assert_eq!(result["qrexec_policy"]["rule_count"], 2);
    assert_eq!(result["pending_vm_restarts"]["required"], true);
    assert_eq!(
        result["pending_vm_restarts"]["domains"],
        json!(["sys-config-vault"])
    );
    assert_eq!(result["setup_source"], "log");
    assert_eq!(result["pending_reboot"]["required"], false);
    assert_eq!(result["host_generation"]["active"], true);
    assert_eq!(result["host_generation"]["staged_source"], "");
    assert_eq!(result["host_generation"]["current_source"], json!(host));
    assert_eq!(
        result["host_generation"]["last_apply"]["switch_action"],
        "switch"
    );
    assert_eq!(
        result["host_generation"],
        result["system"]["host_generation"]
    );
    assert_eq!(
        result["deployment"]["last_attempt"]["deployment_id"],
        "last-deployment.json"
    );

    config.write("state/current-plan.json", &json!({"live_actions": [], "reboot_actions": [{"type": "dom0-nixos-system", "action": "boot", "reason": "next host boot"}], "reboot_required": true, "reboot_reasons": ["next host boot"]}))?;
    fs::remove_file(config.path("current-system"))?;
    symlink(&old, config.path("current-system"))?;
    let reboot = status()?;
    assert_eq!(reboot["pending_reboot"]["required"], true);
    assert_eq!(
        reboot["pending_reboot"]["reasons"],
        json!(["next host boot"])
    );
    assert_eq!(reboot["host_generation"]["active"], false);
    assert_eq!(reboot["host_generation"]["current_source"], json!(old));
    assert_eq!(reboot["host_generation"]["staged_source"], json!(host));
    assert_eq!(reboot["system"]["pending_reboot"]["required"], true);
    fs::remove_file(config.path("current-system"))?;
    symlink(&host, config.path("current-system"))?;
    let consumed = status()?;
    assert_eq!(consumed["pending_reboot"]["required"], false);
    assert_eq!(consumed["pending_reboot"]["actions"], json!([]));
    assert_eq!(consumed["pending_reboot"]["reasons"], json!([]));
    assert_eq!(consumed["host_generation"]["active"], true);
    assert_eq!(consumed["host_generation"]["staged_source"], "");
    assert_eq!(consumed["system"]["current_plan"]["reboot_required"], true);

    fs::remove_file(config.path("logs/setup-config.json"))?;
    config.write("state/current-setup.json", &json!({"schema": "airlock.setup-config.v1", "status": "passed", "restart_required": false, "restart_actions": []}))?;
    let current = status()?;
    assert_eq!(current["setup_source"], "current");
    assert!(current["setup_log"].is_null());
    assert_eq!(current["current_setup"]["status"], "passed");
    assert_eq!(current["pending_vm_restarts"]["required"], false);
    for field in ["actions", "domains", "reasons"] {
        assert_eq!(current["pending_vm_restarts"][field], json!([]));
    }
    for record in ["current-plan.json", "last-apply.json"] {
        let path = config.path(&format!("state/{record}"));
        fs::remove_file(&path)?;
        let absent = status()?;
        assert!(
            absent["system"][if record == "current-plan.json" {
                "current_plan"
            } else {
                "last_apply"
            }]
            .is_null()
        );
        config.write(&format!("state/{record}"), &json!(["damaged record"]))?;
        let damaged = common::run(&mut config.command("status", &[])?, None)?;
        assert!(!damaged.status.success(), "{record} must fail status");
        fs::remove_file(&path)?;
    }
    Ok(())
}
