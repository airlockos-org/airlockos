//! Retained configuration transport keeps validation, source materialization, activation and audit boundaries.

mod fixture;

use crate::common;
use anyhow::Result;
use fixture::Config;
use serde_json::{Value, json};
use std::{fs, io::Read, os::unix::fs::symlink, path::PathBuf, process::Command};

/// Substitute one real archive member while retaining every other member and its original bytes.
fn damage_candidate(config: &Config, member: &str, damage: impl FnOnce(&mut Value)) -> Result<()> {
    let payload = fs::read(config.path("candidate.tar"))?;
    let mut output = tar::Builder::new(Vec::new());
    let mut damage = Some(damage);
    for entry in tar::Archive::new(payload.as_slice()).entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if path == std::path::Path::new(member) {
            let mut value: Value = serde_json::from_slice(&bytes)?;
            damage.take().unwrap()(&mut value);
            bytes = serde_json::to_vec(&value)?;
        }
        let mut header = entry.header().clone();
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        output.append_data(&mut header, path, bytes.as_slice())?;
    }
    assert!(damage.is_none(), "candidate member absent: {member}");
    fs::write(config.path("candidate.tar"), output.into_inner()?)?;
    Ok(())
}

/// Contradictory validator success and substituted documents must fail before setup or host activation.
#[test]
fn configuration_validation_content_and_required_checks_gate_apply() -> Result<()> {
    for defect in [
        "topology",
        "system",
        "missing-check",
        "failed-check",
        "manifest",
        "legacy",
    ] {
        let mut config = Config::new()?;
        config.pack()?;
        match defect {
            "topology" => damage_candidate(&config, "topology.json", |v| {
                v["prefs"]["unexpected"] = json!(true)
            })?,
            "system" => damage_candidate(&config, "system.json", |v| {
                v["dom0"]["packages"] = json!(["unexpected"])
            })?,
            "missing-check" => damage_candidate(&config, "validation.json", |v| {
                v["checks"].as_array_mut().unwrap().pop();
            })?,
            "failed-check" => damage_candidate(&config, "validation.json", |v| {
                v["checks"][0]["status"] = json!("failed")
            })?,
            "manifest" => damage_candidate(&config, "manifest.json", |v| {
                v["commit"] = json!("b".repeat(40))
            })?,
            "legacy" => damage_candidate(&config, "validation.json", |v| {
                v["schema"] = json!("airlock.config-validation.v1")
            })?,
            _ => unreachable!(),
        }
        config.apply(false)?;
        assert!(
            !config.path("setup-topology.json").exists(),
            "reached setup for {defect}"
        );
        assert!(!config.path("state/profile-activated").exists());
    }
    Ok(())
}

/// Successful partial stages cannot certify deployment, even with older passing receipts.
#[test]
fn configuration_deploy_requires_current_stage_evidence() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    for stage in ["archive", "resolve", "setup", "system", "deploy", "resolve"] {
        let report = common::json(
            config
                .command("apply", &["--apply"])?
                .env("AIRLOCK_CONFIG_APPLY_STAGE", stage),
            None,
        )?;
        if matches!(stage, "setup" | "system") {
            // Another writer with a separate log root supersedes this attempt.
            let (receipt, next) = if stage == "setup" {
                ("setup-config.json", "system")
            } else {
                ("config-system-apply.json", "deploy")
            };
            let generation = config.path(&format!("state/{receipt}.generation"));
            let saved = fs::read(&generation)?;
            fs::write(&generation, b"newer")?;
            let output = common::run(
                config
                    .command("apply", &["--apply"])?
                    .env("AIRLOCK_CONFIG_APPLY_STAGE", next),
                None,
            )?;
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("stale stage evidence"));
            if stage == "setup" {
                assert!(
                    !config
                        .path("state/config-system-apply.json.generation")
                        .try_exists()?
                );
            }
            fs::write(generation, saved)?;
        }
        if stage != "deploy" {
            assert_ne!(report["reason"], "validated config candidate applied");
            let status = common::json(&mut config.command("status", &[])?, None)?;
            assert_ne!(status["status"], "applied");
        }
    }
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "deploy"),
        None,
    )?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("stale stage evidence"));
    Ok(())
}

/// Explicit stage retries require the original candidate and exact resolved output bytes on every attempt.
#[test]
fn configuration_staged_apply_rechecks_candidate_and_resolved_outputs() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    let records = [
        "config-apply-topology.json",
        "config-apply-system.json",
        "config-apply-resolution.json",
    ];
    for name in records {
        let path = config.path(&format!("logs/{name}"));
        fs::write(&path, "previous")?;
        fs::hard_link(path, config.path(name))?;
    }
    for stage in ["archive", "resolve", "setup", "setup", "system"] {
        common::json(
            config
                .command("apply", &["--apply"])?
                .env("AIRLOCK_CONFIG_APPLY_STAGE", stage),
            None,
        )?;
    }
    for name in records {
        assert_eq!(fs::read(config.path(name))?, b"previous");
    }
    let resolution = config.read("logs/config-apply-resolution.json")?;
    fs::remove_file(config.path("logs/config-apply-resolution.json"))?;
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "system"),
        None,
    )?;
    assert!(!output.status.success());
    config.write("logs/config-apply-resolution.json", &resolution)?;
    let archived = config.read("logs/config-archive.json")?;
    let mut conflicting = archived.clone();
    conflicting["validation"]["checks"][0]["status"] = json!("failed");
    config.write("logs/config-archive.json", &conflicting)?;
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "setup"),
        None,
    )?;
    assert!(!output.status.success());
    config.write("logs/config-archive.json", &archived)?;
    let original = fs::read(config.path("logs/config-apply-topology.json"))?;
    let calls = config.calls()?.len();
    fs::write(
        config.path("logs/config-apply-topology.json"),
        [original.clone(), vec![b' ']].concat(),
    )?;
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "setup"),
        None,
    )?;
    assert!(!output.status.success());
    assert!(
        !config.calls()?[calls..]
            .iter()
            .any(|c| c["command"] == "airlock-setup-config")
    );
    fs::write(config.path("logs/config-apply-topology.json"), original)?;

    let mut rebound = resolution;
    rebound["input"]["source"]["commit"] = json!("b".repeat(40));
    config.write("logs/config-apply-resolution.json", &rebound)?;
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "system"),
        None,
    )?;
    assert!(!output.status.success());
    damage_candidate(&config, "topology.json", |v| {
        v["prefs"]["changed-after-archive"] = json!(true)
    })?;
    fs::copy(
        config.path("candidate.tar"),
        config.path("logs/config-candidate-validated.tar"),
    )?;
    let output = common::run(
        config
            .command("apply", &["--apply"])?
            .env("AIRLOCK_CONFIG_APPLY_STAGE", "resolve"),
        None,
    )?;
    assert!(!output.status.success());
    assert!(
        config.read("logs/config-apply.json")?["reason"]
            .as_str()
            .unwrap()
            .contains("archive changed")
    );
    Ok(())
}

/// Exercise the real validator producer, dom0 archive consumer and staged apply with only Nix replaced by inert results.
#[test]
fn configuration_validator_produces_content_bound_evidence_used_by_dom0() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    let settings = config.path("validator-runtime.json");
    config.write("validator-runtime.json", &json!({"user":"user","repo":config.path("candidate"),"archive":config.path("vault"),"validation":config.path("validation"),"inputs":config.path("inputs"),"store":config.path("store"),"public_inputs":config.path("public-inputs"),"seed":config.path("candidate"),"nix":config.path("bin/nix"),"role":"sys-config-validator","staging_path":std::env::var("PATH")?}))?;
    let validator = config.command("apply", &[])?;
    let mut command = Command::new(common::binary("AIRLOCK_VM_BIN", "airlock-vm-service"));
    for (key, value) in validator.get_envs() {
        if let Some(value) = value {
            command.env(key, value);
        } else {
            command.env_remove(key);
        }
    }
    command
        .args(["configuration", "--config"])
        .arg(&settings)
        .arg("validate");
    let produced =
        common::run(&mut command, Some(fs::read(config.path("staged.tar"))?))?.checked()?;
    fs::write(config.path("candidate.tar"), &produced)?;
    let vault = config.path("vault");
    common::run(
        Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .arg(&vault),
        None,
    )?
    .checked()?;
    let mut archive = Command::new(common::binary("AIRLOCK_VM_BIN", "airlock-vm-service"));
    archive
        .args(["configuration", "--config"])
        .arg(&settings)
        .arg("vault-candidate");
    let saved = common::json(&mut archive, Some(produced.clone()))?;
    assert_eq!(saved["candidate_commit"], config.data["commit"]);
    let candidate_dir = vault
        .join("candidates")
        .join(saved["candidate_commit"].as_str().unwrap());
    let metadata_path = candidate_dir.join("metadata.json");
    let metadata: Value = serde_json::from_slice(&fs::read(&metadata_path)?)?;
    assert_eq!(metadata["candidate_commit"], saved["candidate_commit"]);
    assert_eq!(metadata["snapshot"], json!(candidate_dir.join("snapshot")));
    assert_eq!(
        metadata["validation_schema"],
        "airlock.config-validation.v2"
    );

    // Keep a reader on a differently formatted copy of the same revision's manifest.
    let manifest = candidate_dir.join("manifest.json");
    let expected = fs::read_to_string(&manifest)?;
    let older = format!("{expected}\n");
    fs::write(&manifest, &older)?;
    let reader = fs::File::open(&manifest)?;

    // Block a later artifact and check that neither metadata nor the pointer is published.
    let blocked = candidate_dir.join("bundle-verify.log");
    fs::remove_file(&blocked)?;
    fs::create_dir(&blocked)?;
    let pointer = vault.join("latest-candidate");
    fs::remove_file(&metadata_path)?;
    fs::remove_file(&pointer)?;
    let failed = common::run(&mut archive, Some(produced.clone()))?;
    assert!(!failed.status.success());
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("bundle-verify.log"), "{error}");
    assert!(!metadata_path.exists());
    assert!(!pointer.exists());
    assert_eq!(fs::read_to_string(&manifest)?, expected);
    assert_eq!(std::io::read_to_string(reader)?, older);

    fs::remove_dir(&blocked)?;
    let retry = common::json(&mut archive, Some(produced))?;
    assert_eq!(retry["candidate_commit"], saved["candidate_commit"]);
    assert!(blocked.is_file());
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&metadata_path)?)?,
        metadata
    );
    assert_eq!(
        fs::read_to_string(&pointer)?.trim(),
        saved["candidate_commit"]
    );

    let archived = common::json(
        &mut config.command(
            "archive",
            &[
                "--candidate-tar",
                config.path("staged.tar").to_str().unwrap(),
                "--validate-only",
            ],
        )?,
        None,
    )?;
    assert_eq!(
        archived["validation"]["schema"],
        "airlock.config-validation.v2"
    );
    assert_eq!(
        archived["validation"]["checks"].as_array().unwrap().len(),
        12
    );
    assert_eq!(archived["submitted"]["commit"], config.data["commit"]);
    for stage in ["resolve", "setup"] {
        common::json(
            config
                .command("apply", &["--apply"])?
                .env("AIRLOCK_CONFIG_APPLY_STAGE", stage),
            None,
        )?;
    }
    assert!(config.path("setup-topology.json").exists());
    Ok(())
}

/// Empty compatibility overrides use the installed defaults just as the former shell launchers did.
#[test]
fn configuration_empty_settings_retain_the_installed_defaults() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    let mut command = config.command("apply", &["--apply"])?;
    command
        .env("AIRLOCK_CONFIG_APPLY_STAGE", "")
        .env("AIRLOCK_CONFIG_DEPLOYMENT_ARCHIVE_SERVICE", "");
    let report = common::json(&mut command, None)?;
    assert_eq!(report["stage"], "full");
    assert_eq!(
        report["deployment_archive_service"],
        "airlock.Config.ArchiveDeployment"
    );
    assert_eq!(report["deployment"]["status"], "passed");
    Ok(())
}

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

/// Domain references are validated before setup, including the existing stock firewall's upstream dependency.
#[test]
fn configuration_domain_references_gate_archive_and_apply() -> Result<()> {
    for archive in [false, true] {
        for (domains, reason) in [
            (vec!["dom0", "dev"], "topology references missing domains"),
            (
                vec!["dom0", "dev", "sys-firewall"],
                "topology references unusable network domains",
            ),
            (vec!["dom0", "dev", "sys-firewall", "sys-net"], ""),
        ] {
            let mut config = Config::new()?;
            config.topology["domains"]["dev"] = json!({"class": "StandaloneVM", "template": null, "label": "green", "netvm": "sys-firewall", "prefs": {}, "backend": {"type": "qubes-standalone", "template": null}});
            config.data["domains"] = json!(domains);
            config.pack()?;
            let result = if archive {
                let retained = config.path("logs/config-candidate-validated.tar");
                fs::write(&retained, "previous")?;
                let output = common::run(
                    &mut config.command(
                        "archive",
                        &[
                            "--candidate-tar",
                            config.path("staged.tar").to_str().unwrap(),
                            "--validate-only",
                        ],
                    )?,
                    None,
                )?;
                assert_eq!(output.status.success(), reason.is_empty());
                if reason.is_empty() {
                    assert_eq!(
                        fs::read(&retained)?,
                        fs::read(config.path("candidate.tar"))?
                    );
                } else {
                    assert_eq!(fs::read(&retained)?, b"previous");
                }
                config.read("logs/config-archive.json")?
            } else {
                config.apply(reason.is_empty())?
            };
            assert_eq!(
                result["status"],
                if reason.is_empty() {
                    "passed"
                } else {
                    "failed"
                }
            );
            let references = &result["domain_references_result"];
            assert_eq!(references["status"], result["status"], "{result}");
            if reason.is_empty() {
                assert!(
                    references["references"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|reference| reference["kind"] == "netvm"
                            && reference["domain"] == "dev"
                            && reference["target"] == "sys-firewall")
                );
                if !archive {
                    assert!(config.path("setup-topology.json").is_file());
                }
            } else {
                assert_eq!(result["reason"], reason);
                assert!(!config.path("setup-topology.json").exists());
                let missing = references["missing"].as_array().unwrap();
                assert!(missing.iter().any(|reference| reference["target"]
                    == if reason.contains("missing domains") {
                        "sys-firewall"
                    } else {
                        "sys-net"
                    }));
            }
        }
    }
    Ok(())
}

/// Source references build only their selected outputs, and direct sources survive temporary checkout cleanup.
#[test]
fn configuration_materialization_preserves_template_and_closure_boot_sources() -> Result<()> {
    for references in [false, true] {
        let mut config = Config::new()?;
        let source_root = if references {
            config.path("built")
        } else {
            config.path("candidate/sources")
        };
        for name in ["system", "kernel", "root", "store", "template"] {
            fs::create_dir_all(source_root.join(name))?;
        }
        fs::write(source_root.join("system/init"), "init")?;
        fs::write(source_root.join("root/root.img"), "root image")?;
        fs::write(source_root.join("kernel/vmlinuz"), "kernel")?;
        fs::write(
            source_root.join("store/store-paths"),
            "/nix/store/test-system\n",
        )?;
        fs::write(source_root.join("store/manifest.json"), "{}")?;
        fs::write(source_root.join("template/root.img"), "template disk")?;
        fs::write(
            source_root.join("template/template.conf"),
            "name=test-template\n",
        )?;
        let artifact = |name: &str| {
            if references {
                json!({"source": null, "source_ref": {"type": "flake-output", "attr": format!("packages.x86_64-linux.{name}"), "subpath": ""}})
            } else {
                json!({"source": format!("sources/{name}"), "source_ref": null})
            }
        };
        let mut backend = json!({"type": "nix-closure", "kernel": {"name": "fixture-kernel"}, "state": {"persistent": "work-private"}});
        for name in ["system", "root", "store", "kernel"] {
            backend[name] = artifact(name);
        }
        if !references {
            // The retained file must survive removal of the checkout containing this link.
            symlink("root/root.img", source_root.join("selected-root"))?;
            backend["root"]["source"] = json!("sources/selected-root");
        }
        backend["kernel"]["name"] = json!("fixture-kernel");
        backend["store"]["mode"] = json!("shared-closure");
        backend["store"]["device"] = json!("/dev/xvde");
        backend["store"]["read_only"] = json!(true);
        config.topology["domains"]["work"] = json!({"class": "StandaloneVM", "template": null, "label": "blue", "netvm": null, "backend": backend});
        let mut template = artifact("template");
        template["import"] = json!(true);
        template["skip_start"] = json!(true);
        config.topology["templates"]["test-template"] = template;
        let mut kernel = artifact("kernel");
        kernel["install"] = json!(true);
        config.topology["kernels"]["fixture-kernel"] = kernel;
        if references {
            for name in ["system", "root", "store", "template", "kernel"] {
                config.data["outputs"][format!("packages.x86_64-linux.{name}")] =
                    json!(source_root.join(name));
            }
        } else {
            // Direct fixture sources are part of the committed bundle selected by the validation receipt.
            common::run(
                Command::new("git")
                    .arg("-C")
                    .arg(config.path("candidate"))
                    .args(["add", "."]),
                None,
            )?
            .checked()?;
            common::run(
                Command::new("git")
                    .arg("-C")
                    .arg(config.path("candidate"))
                    .args([
                        "-c",
                        "user.name=Configuration test",
                        "-c",
                        "user.email=test@example.invalid",
                        "-c",
                        "commit.gpgsign=false",
                        "commit",
                        "-qm",
                        "Committed artifact sources",
                    ]),
                None,
            )?
            .checked()?;
        }
        config.pack()?;
        config.apply(true)?;
        let topology = config.read("setup-topology.json")?;
        for name in ["system", "root", "store"] {
            let source = topology["domains"]["work"]["backend"][name]["source"]
                .as_str()
                .unwrap();
            assert!(std::path::Path::new(source).exists());
            assert!(topology["domains"]["work"]["backend"][name]["source_ref"].is_null());
            if !references {
                assert!(source.starts_with(config.path("state/sources").to_str().unwrap()));
                if name == "root" {
                    assert_eq!(fs::read(source)?, b"root image");
                    fs::write(source, "previous")?;
                    let old = config.path("previous-root");
                    fs::hard_link(source, &old)?;
                    common::json(
                        config
                            .command("apply", &["--apply"])?
                            .env("AIRLOCK_CONFIG_APPLY_STAGE", "resolve"),
                        None,
                    )?;
                    assert_eq!(fs::read(source)?, b"root image");
                    assert_eq!(fs::read(old)?, b"previous");
                }
            }
        }
        assert!(topology["templates"]["test-template"]["source"].is_string());
        assert!(topology["templates"]["test-template"]["source_ref"].is_null());
        let builds = config.read("logs/config-apply-nix-domain-builds.json")?;
        assert_eq!(
            builds["builds"].as_array().unwrap().len(),
            if references { 4 } else { 0 }
        );
        let system_builds = config.read("logs/config-apply-system-builds.json")?;
        assert_eq!(system_builds["builds"], json!([]));
        assert_eq!(
            config.read("logs/config-system-apply.json")?["profile_status"],
            "skipped"
        );
        if references {
            // Never silently select the last output even when it is otherwise valid.
            let template = source_root.join("template");
            config.data["outputs"]["packages.x86_64-linux.template"] =
                json!(format!("/other\n{template}", template = template.display()));
            let rejected = config
                .command("apply", &["--apply"])?
                .env("AIRLOCK_CONFIG_APPLY_STAGE", "resolve")
                .output()?;
            assert!(!rejected.status.success());
            let failed = config.read("logs/config-apply-template-builds.json")?;
            assert_eq!(failed["builds"][0]["status"], "failed");
            assert_eq!(failed["builds"][0]["output_path"], "");
        }
    }
    Ok(())
}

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

/// Control treats incoming archives as inert data and dispatches validation and activation through separate fixed helpers.
#[test]
fn configuration_control_cannot_execute_submitted_archive_content() -> Result<()> {
    let mut config = Config::new()?;
    config.pack()?;
    config.data["control"] = json!(true);
    let mut archive = tar::Builder::new(Vec::new());
    let malicious = format!(
        "touch {marker}\n",
        marker = config.path("must-not-execute").display()
    );
    let manifest = serde_json::to_vec(&json!({"payload": malicious}))?;
    for (name, content) in [
        ("config.bundle", fs::read(config.path("config.bundle"))?),
        ("manifest.json", manifest),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive.append_data(&mut header, name, content.as_slice())?;
    }
    let payload = archive.into_inner()?;
    for action in ["check", "apply"] {
        let result = common::json(
            &mut config.command("control", &[action])?,
            Some(payload.clone()),
        )?;
        assert_eq!(result["status"], "passed");
        assert_eq!(config.path("control-activated").exists(), action == "apply");
        assert_eq!(fs::read(config.path("control-candidate.tar"))?, payload);
        assert!(!config.path("must-not-execute").exists());
    }
    assert!(config.calls()?.iter().any(|call| {
        call["command"] == "airlock-config-archive-candidate"
            && call["args"]
                .as_array()
                .unwrap()
                .contains(&json!("--validate-only"))
    }));
    fs::remove_file(config.path("control-activated"))?;
    config.data["control_failure"] = json!(true);
    let output = common::run(&mut config.command("control", &["apply"])?, Some(payload))?;
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?["status"],
        "failed"
    );
    assert!(!config.path("control-activated").exists());
    assert!(!config.path("must-not-execute").exists());
    let mut invalid = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(0);
    header.set_mode(0o644);
    header.set_cksum();
    invalid.append_data(&mut header, "unexpected.tar", std::io::empty())?;
    let output = common::run(
        &mut config.command("control", &["check"])?,
        Some(invalid.into_inner()?),
    )?;
    assert!(!output.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?["schema"],
        "airlock.config-control.v1"
    );
    Ok(())
}

/// Loss of the relative rollback result must block another profile step.
#[test]
fn configuration_rollback_blocks_uncertain_relative_retry() -> Result<()> {
    let config = Config::new()?;
    symlink(
        config.path("candidate/dom0-system"),
        config.path("profiles/host-system"),
    )?;
    for _ in 0..2 {
        let result = common::run(&mut config.command("control", &["rollback"])?, None)?;
        assert!(!result.status.success());
    }
    assert_eq!(
        config
            .calls()?
            .iter()
            .filter(|call| call["command"] == "nix-env")
            .count(),
        1
    );
    Ok(())
}

/// A failed rollback record blocks activation. A successful update preserves old readers and
/// supplies the exact generation that rollback must restore, even after interrupted activation.
#[test]
fn configuration_control_rollback_uses_the_recorded_host_generation() -> Result<()> {
    let mut config = Config::new()?;
    let previous = config.path("candidate/dom0-system");
    let profile = config.path("profiles/host-system");
    let record = config.path("state/previous-host-system");
    symlink(&previous, &profile)?;
    symlink(&previous, config.path("current-system"))?;
    config.system["dom0"]["nixos"]["system"] = json!({
        "enable": true, "source": "dom0-system", "source_ref": null, "switch_action": "switch"
    });
    config.pack()?;

    // A dangling profile must never be classified as a clean first installation.
    fs::remove_file(&profile)?;
    symlink(config.path("missing"), &profile)?;
    fs::write(&record, "/older")?;
    let failed = common::run(&mut config.command("apply", &["--apply"])?, None)?;
    assert!(!failed.status.success());
    assert_eq!(fs::read_link(&profile)?, config.path("missing"));
    fs::remove_file(&profile)?;
    fs::remove_file(&record)?;
    symlink(&previous, &profile)?;

    // A directory at the destination forces publication to fail at rename.
    fs::create_dir(&record)?;
    let failed = common::run(&mut config.command("apply", &["--apply"])?, None)?;
    assert!(!failed.status.success());
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("previous-host-system"), "{error}");
    assert!(
        config.read("state/last-apply.json")?["reason"]
            .as_str()
            .unwrap()
            .contains("previous-host-system")
    );
    assert_eq!(fs::read_link(&profile)?, previous);
    assert!(!config.path("state/host-switch-action").exists());

    fs::remove_dir(&record)?;
    let older = "/nix/store/older-generation\n";
    fs::write(&record, older)?;
    let reader = fs::File::open(&record)?;
    config.apply(true)?;
    assert_eq!(std::io::read_to_string(reader)?, older);
    assert_eq!(
        fs::read_to_string(&record)?,
        format!("{path}\n", path = previous.display())
    );
    let running = fs::read_link(config.path("current-system"))?;
    assert_ne!(running, previous);
    assert_eq!(fs::read_link(&profile)?, running);

    // Stop after the profile changes, before the running generation catches up.
    config.data["fail"] = json!("switch-to-configuration");
    let interrupted = common::run(&mut config.command("control", &["rollback"])?, None)?;
    assert!(!interrupted.status.success());
    assert_eq!(fs::read_link(&profile)?, previous);
    assert_eq!(fs::read_link(config.path("current-system"))?, running);

    config.data["fail"] = Value::Null;
    let result = common::json(&mut config.command("control", &["rollback"])?, None)?;
    assert_eq!(result["schema"], "airlock.config-rollback.v1");
    assert_eq!(result["status"], "passed");
    assert_eq!(result["method"], "state");
    assert_eq!(result["target_system"], json!(previous));
    assert_eq!(fs::read_link(&profile)?, previous);
    assert_eq!(fs::read_link(config.path("current-system"))?, previous);
    assert_eq!(
        fs::read_to_string(config.path("state/host-switch-action"))?,
        "switch"
    );

    let repeated = common::run(&mut config.command("control", &["rollback"])?, None)?;
    assert!(!repeated.status.success());
    let receipt: Value = serde_json::from_slice(&repeated.stdout)?;
    assert_eq!(
        receipt["reason"],
        "no previous host system generation is available"
    );
    assert!(
        !config
            .calls()?
            .iter()
            .any(|call| call["command"] == "nix-env")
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

/// Real staging export/import preserves the selected commit and refuses to overwrite editable work.
#[test]
fn configuration_staging_import_preserves_dirty_and_divergent_work() -> Result<()> {
    let mut fixture = Config::new()?;
    fixture.pack()?;
    let settings = fixture.path("configuration-runtime.json");
    let repo = fixture.path("candidate");
    let mut contract = json!({"user":"user","repo":repo,"archive":fixture.path("archive"),"validation":fixture.path("validation"),"inputs":fixture.path("inputs"),"store":fixture.path("store"),"public_inputs":fixture.path("public-inputs"),"seed":repo,"nix":"nix","role":"sys-config-staging","staging_path":std::env::var("PATH")?});
    fs::write(&settings, serde_json::to_vec(&contract)?)?;
    let native = common::binary("AIRLOCK_VM_BIN", "airlock-vm-service");
    let command = |action: &str| {
        let mut command = Command::new(&native);
        command
            .args(["configuration", "--config"])
            .arg(&settings)
            .arg(action);
        command
    };
    let exported = common::run(
        command("staging-export").env("AIRLOCK_CONFIG_REPO_PATH", ""),
        None,
    )?
    .checked()?;
    let work = fixture.path("editable");
    contract["repo"] = json!(work);
    fs::write(&settings, serde_json::to_vec(&contract)?)?;
    fs::create_dir(&work)?;
    let imported = common::json(&mut command("staging-import"), Some(exported.clone()))?;
    assert_eq!(imported["import_status"], "imported");
    assert_eq!(imported["current_commit"], fixture.data["commit"]);
    fs::write(work.join("user-work"), "keep this edit\n")?;
    let dirty = common::json(&mut command("staging-import"), Some(exported.clone()))?;
    assert_eq!(dirty["import_status"], "skipped");
    assert_eq!(
        fs::read_to_string(work.join("user-work"))?,
        "keep this edit\n"
    );
    let validation = common::run(&mut command("staging-validate"), None)?;
    assert!(!validation.status.success());
    let validation = serde_json::from_slice::<Value>(&validation.stdout)?;
    assert_eq!(validation["schema"], "airlock.config-validation.v1");
    assert_eq!(validation["commit"], fixture.data["commit"]);
    assert_eq!(validation["checks"][0]["status"], "failed");
    assert_eq!(validation["checks"][1]["attr"], "airlock.topology");
    common::run(
        Command::new("git")
            .arg("-C")
            .arg(&work)
            .args(["add", "user-work"]),
        None,
    )?
    .checked()?;
    common::run(
        Command::new("git").arg("-C").arg(&work).args([
            "-c",
            "user.name=Staging test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "Retain user work",
        ]),
        None,
    )?
    .checked()?;
    let divergent = common::json(&mut command("staging-import"), Some(exported))?;
    assert_eq!(divergent["import_status"], "skipped");
    assert!(
        divergent["reason"]
            .as_str()
            .unwrap()
            .contains("different committed worktree")
    );
    assert_eq!(
        fs::read_to_string(work.join("user-work"))?,
        "keep this edit\n"
    );
    Ok(())
}
