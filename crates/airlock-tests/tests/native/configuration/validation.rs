use super::*;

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

    // A replay must replace this damaged generation as a whole. Never write
    // through a substituted candidate directory, even to the original tree.
    let blocked = candidate_dir.join("bundle-verify.log");
    fs::remove_file(&blocked)?;
    fs::create_dir(&blocked)?;
    let pointer = vault.join("latest-candidate");
    fs::remove_file(&metadata_path)?;
    fs::remove_file(&pointer)?;
    let displaced = vault.join("displaced");
    fs::rename(&candidate_dir, &displaced)?;
    std::os::unix::fs::symlink(&displaced, &candidate_dir)?;
    let failed = common::run(&mut archive, Some(produced.clone()))?;
    assert!(!failed.status.success());
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("invalid archive destination"), "{error}");
    assert!(!metadata_path.try_exists()?);
    assert!(!pointer.try_exists()?);
    assert!(blocked.is_dir());
    assert_eq!(fs::read_to_string(&manifest)?, older);

    fs::remove_file(&candidate_dir)?;
    fs::rename(&displaced, &candidate_dir)?;
    let retry = common::json(&mut archive, Some(produced))?;
    assert_eq!(retry["candidate_commit"], saved["candidate_commit"]);
    assert!(blocked.is_file());
    assert_eq!(fs::read_to_string(&manifest)?, expected);
    assert_eq!(std::io::read_to_string(reader)?, older);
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
