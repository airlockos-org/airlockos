use super::*;

/// Pruning requires exact confirmation and rechecks selected and manually retained recovery references.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_release_pruning_protects_recovery_references() -> Result<()> {
    let machine = Machine::new()?;
    machine.approve(None)?;
    machine.apply_candidate(true)?;
    error(
        &machine.run(
            &["release-prune", &machine.candidate, "--confirm", "wrong"],
            None,
            false,
        )?,
        "confirmation",
    );
    assert!(
        machine.run(&["release-prune-plan", &machine.candidate], None, true)?["blockers"]
            .as_array()
            .unwrap()
            .contains(&json!("selected release"))
    );
    error(
        &machine.run(
            &["trash-purge", "123-usr-home", "--confirm", "other"],
            None,
            false,
        )?,
        "confirmation",
    );
    assert!(!machine.path("machine/pruned-releases").exists());

    let old = machine.release("candidates/obsolete", 1)?;
    let path = machine.physical(&old).join("release.json");
    let mut manifest = read(&path)?;
    manifest["host"] = json!(store("obsolete-host", 2));
    save(path, &manifest)?;
    let mut transaction = read(machine.path("machine/latest.json"))?;
    transaction["id"] = json!("123");
    transaction["release"] = json!(old);
    transaction["previous"] = json!(machine.baseline);
    save(
        machine.path("machine/transactions/123/status.json"),
        &transaction,
    )?;
    machine.run(&["release-retain", &old, "--retain", "true"], None, true)?;
    assert!(
        machine.run(&["release-prune-plan", &old], None, true)?["blockers"]
            .as_array()
            .unwrap()
            .contains(&json!("explicitly retained rollback choice"))
    );
    machine.run(&["release-retain", &old, "--retain", "false"], None, true)?;

    // The inert nix-env peer exits successfully but retains the profile.
    // A retry must validate the original targets and resume only unfinished work.
    let host = store("obsolete-host", 2);
    fs::create_dir(
        machine
            .path("view")
            .join(Path::new(&host).file_name().unwrap()),
    )?;
    let profile = machine.path("profiles/system-42-link");
    symlink(&host, &profile)?;
    let prune = ["release-prune", &old, "--confirm", &old];
    error(
        &machine.run(&prune, None, false)?,
        "did not remove all generations",
    );
    let key = format!("{hash:x}", hash = Sha256::digest(old.as_bytes()));
    let journal = machine.path(&format!("machine/pruned-releases/{key}.json"));
    let pending = read(&journal)?;
    assert_eq!(pending["step"], "profiles");
    assert_eq!(pending["profile_generations"], json!([42]));
    let mut invalid = pending.clone();
    invalid["step"] = json!("roots");
    save(&journal, &invalid)?;
    error(&machine.run(&prune, None, false)?, "profile reappeared");
    save(&journal, &pending)?;
    fs::remove_file(&profile)?;
    symlink(HOST, &profile)?;
    error(
        &machine.run(&prune, None, false)?,
        "generation changed during pruning",
    );
    assert_eq!(read(&journal)?, pending);
    fs::remove_file(&profile)?;
    for _ in 0..2 {
        assert_eq!(
            machine.run(&["release-prune", &old, "--confirm", &old], None, true)?["status"],
            "pruned"
        );
    }
    Ok(())
}

/// Automatic collection runs only after selected generations pass verification and clears its durable pending marker.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_maintenance_follows_verification_and_detects_wrong_runtime() -> Result<()> {
    let mut machine = Machine::new()?;
    let manifest_path = machine.physical(&machine.candidate).join("release.json");
    let mut manifest = read(&manifest_path)?;
    manifest["staged_generations"] = json!({});
    save(&manifest_path, &manifest)?;
    machine.approve(None)?;
    machine.apply_candidate(true)?;
    save(
        machine.path("etc/generation-retention.json"),
        &json!({"enabled": true}),
    )?;
    fs::rename(
        machine.path("etc/generation-retention.json"),
        machine.path("host/etc/airlock/generation-retention.json"),
    )?;
    symlink(
        "/run/current-system/etc/airlock/generation-retention.json",
        machine.path("etc/generation-retention.json"),
    )?;
    machine.run(&["verify"], None, true)?;
    machine.run(&["release-list"], None, true)?;
    assert!(machine.path("machine/maintenance/pending.json").is_file());
    let result = machine.run(&["generation-maintenance"], None, true)?;
    assert_eq!(result["status"], "passed");
    assert_eq!(result["gc"]["status"], "passed");
    assert!(machine.calls()?.iter().any(|call| call[0] == "storage-pool"
        && call.as_array().unwrap().windows(2).any(|pair| pair
            == [
                json!("--protect-generation"),
                json!("usr-home-runtime-store:2")
            ])));
    assert!(!machine.path("machine/maintenance/pending.json").exists());
    assert_eq!(
        machine.run(&["generation-maintenance"], None, true)?["status"],
        "idle"
    );

    // Snapshot omissions cannot silently turn into an empty protection set on a later cleanup.
    machine.run(&["verify"], None, true)?;
    let last_cleaned = machine.path("machine/maintenance/last-cleaned-generation.json");
    fs::remove_file(&last_cleaned)?;
    machine.run(&["verify"], None, true)?;
    let journal_path = machine.path("machine/latest.json");
    let original = read(&journal_path)?;
    let history = machine.path(&format!(
        "machine/transactions/{id}/status.json",
        id = original["id"].as_str().unwrap()
    ));
    let mut omitted = original.clone();
    omitted["guest_generations"][0]["entries"] = json!([]);
    save(machine.path("machine/deployment-intent.json"), &omitted)?;
    save(&journal_path, &omitted)?;
    save(&history, &omitted)?;
    let before = machine.calls()?.len();
    error(
        &machine.run(&["generation-maintenance"], None, false)?,
        "protected journal coordinates",
    );
    assert!(
        !machine.calls()?[before..]
            .iter()
            .any(|call| call[0] == "storage-pool" && call[1] == "gc")
    );
    assert!(machine.path("machine/maintenance/pending.json").exists());
    save(machine.path("machine/deployment-intent.json"), &original)?;
    save(&journal_path, &original)?;
    save(&history, &original)?;
    assert_eq!(
        machine.run(&["generation-maintenance"], None, true)?["status"],
        "passed"
    );

    // A malformed saved candidate set is an error, rather than an absent list on restart.
    fs::remove_file(&last_cleaned)?;
    machine.run(&["verify"], None, true)?;
    let maintenance_path = machine.path("machine/maintenance/latest.json");
    let saved_maintenance = read(&maintenance_path)?;
    let mut malformed = saved_maintenance.clone();
    malformed["plan"]["prune"] = json!("not-a-list");
    save(&maintenance_path, &malformed)?;
    let before = machine.calls()?.len();
    error(
        &machine.run(&["generation-maintenance"], None, false)?,
        "invalid type",
    );
    assert!(
        !machine.calls()?[before..]
            .iter()
            .any(|call| call[0] == "storage-pool" && call[1] == "gc")
    );
    save(&maintenance_path, &saved_maintenance)?;
    assert_eq!(
        machine.run(&["generation-maintenance"], None, true)?["status"],
        "passed"
    );

    machine.reload()?;
    machine.data["generations"]["usr-home:2"]["system"] = json!(store("unexpected-system", 1));
    machine.persist()?;
    error(
        &machine.run(&["verify"], None, false)?,
        "differs from release",
    );
    Ok(())
}

/// A completed private-volume copy is never repeated after failed start; existing destinations need a receipt.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_private_volume_copy_resumes_without_overwriting_new_work() -> Result<()> {
    let mut machine = Machine::new()?;
    let _volumes = qubesd::serve(&machine)?;
    machine.replacement()?;
    machine.approve(Some(
        json!({"allowed_vms": ["usr-home", "usr-new"], "allow_reboot": true}),
    ))?;
    machine.data["fail"] = json!("qvm-start");
    machine.persist()?;
    let failure = machine.apply_candidate(false)?;
    assert_eq!(
        read(machine.path("data.json"))?["clone_count"],
        1,
        "{failure}"
    );
    fs::write(machine.path("private-data"), "new work after original copy")?;
    machine.reload()?;
    machine.data.as_object_mut().unwrap().remove("fail");
    machine.persist()?;
    assert_eq!(machine.run(&["resume"], None, true)?["phase"], "complete");
    assert_eq!(
        fs::read_to_string(machine.path("private-data"))?,
        "new work after original copy"
    );
    assert_eq!(read(machine.path("data.json"))?["clone_count"], 1);
    assert_eq!(
        machine.run(&["trash-list"], None, true)?["records"][0]["status"],
        "trashed"
    );

    // Before a per-copy receipt exists, the prior authorised journal still fixes the source UUID.
    {
        let mut interrupted = Machine::new()?;
        let _volumes = qubesd::serve(&interrupted)?;
        interrupted.replacement()?;
        interrupted.approve(Some(
            json!({"allowed_vms": ["usr-home", "usr-new"], "allow_reboot": true}),
        ))?;
        interrupted.data["crash_after"] = json!("qvm-shutdown");
        interrupted.persist()?;
        let crash = common::run(
            &mut interrupted.command(&["apply", &interrupted.candidate])?,
            None,
        )?;
        assert!(!crash.status.success());
        interrupted.reload()?;
        interrupted
            .data
            .as_object_mut()
            .unwrap()
            .remove("crash_after");
        interrupted.data["uuids"] = json!({"usr-home":"123e4567-e89b-12d3-a456-426614174009"});
        interrupted.persist()?;
        for _ in 0..2 {
            error(
                &interrupted.run(&["resume"], None, false)?,
                "original authorised resources",
            );
            let data = read(interrupted.path("data.json"))?;
            assert_eq!(data["clone_from_count"].as_u64().unwrap_or(0), 0);
            assert_eq!(data["clone_count"].as_u64().unwrap_or(0), 0);
        }
    }

    // Successful external overwrite with a lost reply stays uncertain across repeated restarts.
    {
        let mut interrupted = Machine::new()?;
        let _volumes = qubesd::serve(&interrupted)?;
        interrupted.replacement()?;
        interrupted.approve(Some(
            json!({"allowed_vms": ["usr-home", "usr-new"], "allow_reboot": true}),
        ))?;
        interrupted.data["clone_reply_lost"] = json!(true);
        interrupted.persist()?;
        interrupted.run(&["apply", &interrupted.candidate], None, false)?;
        assert_eq!(read(interrupted.path("data.json"))?["clone_count"], 1);
        fs::write(
            interrupted.path("private-data"),
            "preserve uncertain outcome",
        )?;
        for _ in 0..2 {
            let failed = interrupted.run(&["resume"], None, false)?;
            error(&failed, "Uncertain");
            assert_eq!(read(interrupted.path("data.json"))?["clone_count"], 1);
            assert_eq!(
                fs::read_to_string(interrupted.path("private-data"))?,
                "preserve uncertain outcome"
            );
        }
    }

    let mut machine = Machine::new()?;
    let _volumes = qubesd::serve(&machine)?;
    machine.replacement()?;
    machine.data["selected"]["usr-new"] = json!(2);
    machine.persist()?;
    let context = machine.context("machine", None)?;
    machine.decide(
        &context,
        Some(json!({"allowed_vms": ["usr-home", "usr-new"], "allow_reboot": true})),
    )?;
    error(
        &machine.run(
            &[
                "review-bind",
                context["request_id"].as_str().unwrap(),
                &machine.candidate,
            ],
            None,
            false,
        )?,
        "existing VM",
    );
    assert!(!machine.path("private-data").exists());
    Ok(())
}

/// Trash purge respects retained topology and foreign disk references, then removes only the recorded VM once.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_trash_purge_rechecks_references_and_is_idempotent() -> Result<()> {
    let mut machine = Machine::new()?;
    let _volumes = qubesd::serve(&machine)?;
    let topology = machine.replacement()?;
    // Exercise retirement recovery independently of private-copy receipts.
    let candidate = machine.physical(&machine.candidate);
    let mut manifest = read(candidate.join("release.json"))?;
    manifest["privateVolumeCopies"] = json!({});
    save(candidate.join("release.json"), &manifest)?;
    machine.approve(Some(
        json!({"allowed_vms": ["usr-home", "usr-new"], "allow_reboot": true}),
    ))?;
    machine.data["crash_after"] = json!("qvm-shutdown");
    machine.persist()?;
    let crash = common::run(&mut machine.command(&["apply", &machine.candidate])?, None)?;
    assert!(!crash.status.success());
    machine.reload()?;
    machine.data.as_object_mut().unwrap().remove("crash_after");
    machine.data["uuids"] = json!({"usr-home":"123e4567-e89b-12d3-a456-426614174009"});
    machine.persist()?;
    error(
        &machine.run(&["resume"], None, false)?,
        "retirement proposal differs",
    );
    machine.reload()?;
    machine.data.as_object_mut().unwrap().remove("uuids");
    machine.persist()?;
    machine.run(&["resume"], None, true)?;
    machine.reload()?;
    machine.data["uuids"] = json!({"usr-home":"123e4567-e89b-12d3-a456-426614174009"});
    machine.persist()?;
    error(
        &machine.run(&["verify"], None, false)?,
        "trash registration or storage changed",
    );
    machine.reload()?;
    machine.data.as_object_mut().unwrap().remove("uuids");
    machine.persist()?;
    let mut record = machine.run(&["trash-list"], None, true)?["records"][0].clone();
    let identity = record["id"].as_str().unwrap().to_owned();
    error(
        &machine.run(
            &[
                "trash-purge",
                &identity,
                "--confirm",
                &identity,
                "--before-expiry",
            ],
            None,
            false,
        )?,
        "references VM",
    );
    let mut selected = read(machine.path("machine/selection.json"))?;
    selected["previous"] = selected["release"].clone();
    save(machine.path("machine/selection.json"), &selected)?;
    let key = format!(
        "{hash:x}",
        hash = Sha256::digest(machine.baseline.as_bytes())
    );
    save(
        machine.path(&format!("machine/pruned-releases/{key}.json")),
        &json!({"schema": "airlock.machine-release-prune.v1", "status": "pruned", "release": machine.baseline}),
    )?;
    save(
        machine.path("host/etc/airlock/qubes-topology.json"),
        &topology,
    )?;
    record["purge_after"] = json!(1);
    save(
        machine.path(&format!("machine/trash/{identity}.json")),
        &record,
    )?;
    machine.reload()?;
    machine.data["alias"] = json!(["usr-new", "store"]);
    machine.persist()?;
    error(
        &machine.run(
            &["trash-purge", &identity, "--confirm", &identity],
            None,
            false,
        )?,
        "referenced by usr-new",
    );
    machine.data.as_object_mut().unwrap().remove("alias");
    machine.persist()?;
    machine.data["power_states"] = json!({"usr-home":"Paused"});
    machine.persist()?;
    error(
        &machine.run(
            &["trash-purge", &identity, "--confirm", &identity],
            None,
            false,
        )?,
        "halted",
    );
    machine.reload()?;
    assert!(machine.data["selected"].get("usr-home").is_some());
    machine.data.as_object_mut().unwrap().remove("power_states");
    machine.data["registration_at_remove"] =
        json!({"usr-home":"123e4567-e89b-12d3-a456-426614174009"});
    machine.persist()?;
    let purge = ["trash-purge", &identity, "--confirm", &identity];
    error(&machine.run(&purge, None, false)?, "QubesVMNotFoundError");
    machine.reload()?;
    assert!(machine.data["selected"].get("usr-home").is_some());
    assert_eq!(
        read(machine.path(&format!("machine/trash/{identity}.json")))?["status"],
        "purging"
    );
    error(
        &machine.run(&purge, None, false)?,
        "registered VM identity differs",
    );
    machine
        .data
        .as_object_mut()
        .unwrap()
        .remove("registration_at_remove");
    machine.data.as_object_mut().unwrap().remove("uuids");
    machine.data["remove_reply_lost"] = json!(true);
    machine.persist()?;
    let interrupted = common::run(
        &mut machine.command(&["trash-purge", &identity, "--confirm", &identity])?,
        None,
    )?;
    assert!(!interrupted.status.success());
    machine.reload()?;
    assert!(machine.data["selected"].get("usr-home").is_none());
    assert_eq!(
        read(machine.path(&format!("machine/trash/{identity}.json")))?["status"],
        "purging"
    );
    machine
        .data
        .as_object_mut()
        .unwrap()
        .remove("remove_reply_lost");
    machine.data["selected"]["renamed"] = json!("1");
    machine.data["uuids"] = json!({"renamed": record["uuid"]});
    machine.persist()?;
    error(&machine.run(&purge, None, false)?, "still registered");
    machine.data["selected"]
        .as_object_mut()
        .unwrap()
        .remove("renamed");
    machine.persist()?;
    for _ in 0..2 {
        assert_eq!(
            machine.run(
                &["trash-purge", &identity, "--confirm", &identity],
                None,
                true
            )?["status"],
            "purged"
        );
        assert!(
            read(machine.path("data.json"))?["selected"]
                .get("usr-home")
                .is_none()
        );
    }
    Ok(())
}
