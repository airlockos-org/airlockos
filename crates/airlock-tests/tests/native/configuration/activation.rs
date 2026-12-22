use super::*;

/// Both source resolution and direct activation reject executable paths that replace or leave the admitted profile.
#[test]
fn configuration_profile_activation_cannot_escape_its_source() -> Result<()> {
    for direct in [false, true] {
        for absolute in [false, true] {
            let mut config = Config::new()?;
            let profile = config.path("declared-profile");
            fs::create_dir(&profile)?;
            let outside = if absolute {
                config
                    .path("candidate/profile/bin/airlock-dom0-profile-activate")
                    .to_string_lossy()
                    .into_owned()
            } else {
                "../candidate/profile/bin/airlock-dom0-profile-activate".into()
            };
            config.system["dom0"]["profile"]["source"] = json!(profile);
            config.system["dom0"]["profile"]["activation_command"] = json!(outside);
            let output = if direct {
                config.write("host.json", &config.system)?;
                common::run(
                    config
                        .native(&["config", "host"])?
                        .arg("--system")
                        .arg(config.path("host.json")),
                    None,
                )?
            } else {
                config.pack()?;
                common::run(&mut config.command("apply", &["--apply"])?, None)?
            };
            assert!(
                !output.status.success(),
                "escaped profile activation was accepted"
            );
            assert!(!config.path("state/profile-activated").exists());
            assert!(
                config
                    .path("profiles/airlock-system")
                    .symlink_metadata()
                    .is_err()
            );
            assert!(
                config
                    .calls()?
                    .iter()
                    .all(|call| call["command"] != "nix-env")
            );
        }
    }
    Ok(())
}

/// Bad switch inputs must stop both profile selections before any activation.
#[test]
fn configuration_checks_the_host_switch_before_changing_either_profile() -> Result<()> {
    let mut config = Config::new()?;
    config.system["dom0"]["profile"]["source"] = json!(config.path("candidate/profile"));
    config.system["dom0"]["nixos"]["system"] =
        json!({"enable": true, "source": config.path("missing-host")});
    config.write("host.json", &config.system)?;
    let output = common::run(
        config
            .native(&["config", "host"])?
            .arg("--system")
            .arg(config.path("host.json")),
        None,
    )?;
    assert!(!output.status.success());
    let receipt = config.read("logs/config-system-apply.json")?;
    assert!(
        receipt["reason"]
            .as_str()
            .unwrap()
            .contains("switch-to-configuration is missing"),
        "{receipt}"
    );
    assert_eq!(receipt["profile_status"], "skipped");
    assert!(!config.path("state/profile-activated").exists());
    assert!(
        config
            .path("profiles/airlock-system")
            .symlink_metadata()
            .is_err()
    );
    Ok(())
}

/// Exercise legacy partial copies, a failed Git commit, and a lost success reply.
fn retry_deployment_archive(config: &Config, id: &str) -> Result<()> {
    let repo = config.path("vault-archive");
    let target = repo.join("deployments").join(id);
    fs::create_dir_all(target.join("logs"))?;
    let record = target.join("deployment.json");
    fs::write(&record, b"conflicting evidence")?;
    assert!(config.vault().is_err());
    assert_eq!(fs::read(&record)?, b"conflicting evidence");
    assert!(!target.join("apply.json").exists());

    fs::remove_file(&record)?;
    let lock = repo.join(".git/refs/heads/main.lock");
    fs::write(&lock, [])?;
    assert!(config.vault().is_err());
    assert!(target.join("apply.json").is_file());
    assert!(!repo.join(".git/refs/heads/main").exists());
    fs::remove_file(lock)?;
    let latest = repo.join("latest-deployment-attempt");
    fs::write(&latest, "newer")?;
    assert!(config.vault().is_err());
    assert_eq!(fs::read_to_string(&latest)?, "newer");
    fs::write(latest, id)?;

    let receipt = config.vault()?;
    let pointer = repo.join("latest-deployment");
    fs::write(&pointer, "newer\n")?;
    assert_eq!(config.vault()?, receipt);
    assert_eq!(fs::read_to_string(pointer)?, "newer\n");
    Ok(())
}

/// Interrupt link publication and recover even when an older snapshot is still valid.
fn recover_current_snapshot(config: &Config) -> Result<()> {
    let repo = config.path("vault-archive");
    let link = repo.join("current");
    let pointer = repo.join("latest-current");
    let revision = config.data["commit"].as_str().unwrap();
    let target = PathBuf::from("candidates").join(revision).join("snapshot");

    fs::create_dir_all(&link)?;
    let error = config.vault().unwrap_err();
    assert!(
        format!("{error:#}").contains("after saving latest-current"),
        "{error:#}"
    );
    assert_eq!(fs::read_to_string(&pointer)?, format!("{revision}\n"));
    assert!(link.is_dir());
    fs::remove_dir(&link)?;

    // A previous writer could also stop before advancing latest-current.
    let old = "a".repeat(40);
    fs::create_dir_all(repo.join("candidates").join(&old).join("snapshot"))?;
    fs::write(&pointer, format!("{old}\n"))?;
    common::run(
        Command::new(common::binary("AIRLOCK_VM_BIN", "airlock-vm-service"))
            .args(["configuration", "--config"])
            .arg(config.path("vault-runtime.json"))
            .arg("vault-init"),
        None,
    )?
    .checked()?;
    assert_eq!(fs::read_link(link)?, target);
    assert_eq!(fs::read_to_string(pointer)?, format!("{revision}\n"));
    Ok(())
}

/// Live and boot activation persist different host state, and failed switching retains its full deployment audit.
#[test]
fn configuration_activation_persists_live_boot_and_failed_outcomes() -> Result<()> {
    for (action, fail) in [("switch", false), ("boot", false), ("switch", true)] {
        let mut config = Config::new()?;
        config.system["dom0"]["profile"]["source"] = json!("profile");
        config.system["dom0"]["nixos"]["system"] = json!({"enable": true, "source": "dom0-system", "source_ref": null, "switch_action": action});
        config.system["dom0"]["systemd"]["services"] = json!({"airlock-test-restart": {"action": "restart"}, "airlock-test-reload": {"action": "reload"}});
        if action == "boot" {
            let reason = "install next dom0 boot generation";
            config.system["plan"] = json!({"live_actions": [], "reboot_actions": [{"type": "dom0-nixos-system", "switch_action": "boot", "reason": reason}], "reboot_required": true, "reboot_reasons": [reason]});
        }
        if fail {
            config.data["fail"] = json!("switch-to-configuration");
        }
        config.pack()?;
        let saved_topology = "state/current-topology.json";
        let previous_topology = json!({"previous": true});
        config.write(saved_topology, &previous_topology)?;
        let previous_file = fs::File::open(config.path(saved_topology))?;
        let saved_setup = "state/current-setup.json";
        let previous_setup = json!({"status": "passed", "restart_required": true});
        config.write(saved_setup, &previous_setup)?;
        let previous_setup_file = fs::File::open(config.path(saved_setup))?;
        let previous_report = json!({"status": "passed", "deployment_id": "previous"});
        let mut previous_reports = Vec::new();
        for prefix in ["last", "current"] {
            if fail && prefix == "current" {
                continue;
            }
            for report in ["deployment", "config-apply"] {
                let path = format!("state/{prefix}-{report}.json");
                config.write(&path, &previous_report)?;
                previous_reports.push((fs::File::open(config.path(&path))?, path));
            }
        }
        let result = config.apply(!fail)?;
        let status = if fail { "failed" } else { "passed" };
        assert_eq!(result["schema"], "airlock.config-apply.v1");
        assert_eq!(result["status"], status);
        assert_eq!(result["candidate_commit"], config.data["commit"]);
        let applied = &result["system_apply_result"];
        assert_eq!(applied["status"], status);
        assert_eq!(applied["profile_status"], "passed");
        assert_eq!(
            applied["host_system_status"],
            if fail { "failed" } else { "passed" }
        );
        let source = config.path(&format!(
            "state/sources/{commit}/dom0.nixos.system",
            commit = config.data["commit"].as_str().unwrap()
        ));
        assert_eq!(fs::read_link(config.path("profiles/host-system"))?, source);
        assert_eq!(
            fs::read_to_string(config.path("state/profile-activated"))?,
            "activated\n"
        );
        assert_eq!(result["deployment"]["status"], status);
        assert_eq!(result["deployment_archive"]["status"], "passed");
        for (previous_file, path) in previous_reports {
            assert_eq!(
                serde_json::from_reader::<_, Value>(previous_file)?,
                previous_report
            );
            let saved = config.read(&path)?;
            assert_eq!(saved["status"], status);
            assert_eq!(saved["deployment_id"], result["deployment_id"]);
        }
        assert_eq!(
            serde_json::from_reader::<_, Value>(previous_file)?,
            previous_topology
        );
        assert!(config.read(saved_topology)?["domains"].is_object());
        assert_eq!(
            serde_json::from_reader::<_, Value>(previous_setup_file)?,
            previous_setup
        );
        assert_eq!(
            fs::read(config.path(saved_setup))?,
            fs::read(config.path("logs/setup-config.json"))?
        );
        let mut archived = Vec::new();
        for member in tar::Archive::new(fs::File::open(config.path("deployment.tar"))?).entries()? {
            archived.push(member?.path()?.into_owned());
        }
        for member in [
            "deployment.json",
            "system-apply.json",
            "systemd-actions.json",
            "topology.json",
            "system.json",
        ] {
            assert!(
                archived.iter().any(|path| path.ends_with(member)),
                "missing {member}"
            );
        }
        if action == "boot" {
            retry_deployment_archive(&config, result["deployment_id"].as_str().unwrap())?;
        } else if !fail {
            recover_current_snapshot(&config)?;
        }
        let vault = config.vault()?;
        assert_eq!(vault["deployment_status"], status);
        assert_eq!(config.vault()?, vault);
        assert_eq!(
            config.path("vault-archive/latest-deployment").exists(),
            !fail
        );
        assert_eq!(config.path("vault-archive/current").exists(), !fail);
        if fail {
            assert_eq!(result["reason"], "system apply failed");
            assert_eq!(
                applied["reason"],
                "dom0 NixOS switch-to-configuration switch failed"
            );
            assert!(!config.path("state/current-deployment.json").exists());
            assert!(!config.path("state/current-config-apply.json").exists());
            assert!(!config.path("current-system").exists());
        } else {
            assert_eq!(applied["host_system_switch_action"], action);
            assert_eq!(applied["reboot_required"], action == "boot");
            assert_eq!(
                fs::read_to_string(config.path("state/host-switch-action"))?,
                action
            );
            if action == "switch" {
                assert_eq!(fs::read_link(config.path("current-system"))?, source);
            } else {
                assert!(!config.path("current-system").exists());
            }
            let calls = config.calls()?;
            for operation in ["restart", "reload"] {
                assert!(
                    calls
                        .iter()
                        .any(|call| call["command"] == "systemctl" && call["args"][0] == operation)
                );
            }
        }
    }
    Ok(())
}

/// A zero exit and passed summary cannot substitute for this invocation's complete task set.
#[test]
fn configuration_requires_bound_setup_before_publication_and_activation() -> Result<()> {
    for defect in [
        json!({"run_id":"wrong", "rust_reconciled":"wrong"}),
        json!({"task_results":[]}),
        json!({"restart_required":true}),
        json!(null),
    ] {
        let mut config = Config::new()?;
        config.pack()?;
        config.data["setup_report_override"] = defect.clone();
        config.data["change_setup_input"] = json!(defect.is_null());
        let failed = config.apply(false)?;
        assert_eq!(config.read("logs/setup-config.json")?["status"], "passed");
        assert_eq!(failed["deployment"]["status"], "failed");
        assert_eq!(failed["system_apply_result"]["status"], "skipped");
        assert!(!config.path("state/current-setup.json").exists());
        assert!(!config.path("state/profile-activated").exists());
    }
    Ok(())
}

/// Setup failure before a receipt is published archives fresh unknown/skipped outcomes, never earlier success.
#[test]
fn configuration_failed_setup_archives_fresh_outcomes() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    let previous = config.apply(true)?;
    config.data["fail"] = json!("airlock-setup-config");
    let failed = config.apply(false)?;
    assert_ne!(failed["deployment_id"], previous["deployment_id"]);
    assert_eq!(failed["setup"]["status"], "unknown");
    assert_eq!(failed["system_apply_result"]["status"], "skipped");
    assert_eq!(failed["deployment"]["status"], "failed");
    assert_eq!(failed["deployment_archive"]["status"], "passed");
    assert_eq!(
        config.read("state/current-deployment.json")?["status"],
        "passed"
    );
    let payload = fs::read(config.path("deployment.tar"))?;
    for change_apply in [false, true] {
        let mut output = tar::Builder::new(Vec::new());
        for entry in tar::Archive::new(payload.as_slice()).entries()? {
            let mut entry = entry?;
            let path = entry.path()?.into_owned();
            let mut content = Vec::new();
            entry.read_to_end(&mut content)?;
            if path == std::path::Path::new("deployment.json")
                || (change_apply && path == std::path::Path::new("apply.json"))
            {
                let mut document: Value = serde_json::from_slice(&content)?;
                document["status"] = json!("passed");
                content = serde_json::to_vec(&document)?;
            }
            let mut header = entry.header().clone();
            header.set_size(content.len() as u64);
            header.set_cksum();
            output.append_data(&mut header, path, content.as_slice())?;
        }
        fs::write(config.path("deployment.tar"), output.into_inner()?)?;
        assert!(
            config.vault().is_err(),
            "failed setup accepted as a current deployment"
        );
        assert!(!config.path("vault-archive/latest-deployment").exists());
        assert!(!config.path("vault-archive/current").exists());
    }

    fs::write(config.path("deployment.tar"), payload)?;
    let vault = config.vault()?;
    assert_eq!(vault["deployment_status"], "failed");
    assert!(!config.path("vault-archive/latest-deployment").exists());
    assert!(!config.path("vault-archive/current").exists());
    Ok(())
}
