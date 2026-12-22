use super::*;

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
