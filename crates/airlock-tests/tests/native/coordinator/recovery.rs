use super::*;

/// Failed setup remains audited; resume and rollback use the original approval without hiding the failure.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_failed_setup_has_durable_resume_and_rollback() -> Result<()> {
    for recovery in ["resume", "rollback"] {
        let mut machine = Machine::new()?;
        machine.approve(None)?;
        machine.data["fail"] = json!("airlock-setup-config");
        machine.persist()?;
        machine.apply_candidate(false)?;
        let failed = read(machine.path("machine/latest.json"))?;
        assert_eq!(failed["phase"], "failed");
        assert_eq!(failed["failed_phase"], "configuring");
        error(
            &machine.run(&["boot-setup", SETUP, "--apply"], None, false)?,
            "interrupted",
        );
        save(
            machine.path("etc/generation-retention.json"),
            &json!({"enabled": true}),
        )?;
        save(
            machine.path("machine/maintenance/pending.json"),
            &json!({"key": "f".repeat(64)}),
        )?;
        error(
            &machine.run(&["generation-maintenance"], None, false)?,
            "verification",
        );
        let refused = machine.run(
            &["review-control"],
            Some(json!({"op": "context", "revision": "1".repeat(40),
            "lock_hash": lock_hash(), "family": "machine", "target": null})),
            false,
        )?;
        error(&refused, "older deployment");

        // Stage one restores the image's empty selection and boot projection.
        // The update must still be available to both recovery commands.
        fs::remove_file(machine.path("machine/selection.json"))?;
        fs::remove_file(machine.path("machine/latest.json"))?;
        let status = machine.run(&["status"], None, true)?;
        assert_eq!(status["id"], failed["id"]);
        assert!(status["selection"].is_null());
        machine.reload()?;
        machine.data.as_object_mut().unwrap().remove("fail");
        machine.persist()?;
        let result = machine.run(&[recovery], None, true)?;
        assert_eq!(result["phase"], "complete");
        assert_eq!(result["recovery_of"], failed["id"]);
        assert_eq!(result["operation"]["id"], failed["id"]);
        let record = read(machine.path(&format!(
            "machine/transactions/{id}/status.json",
            id = failed["id"].as_str().unwrap()
        )))?;
        assert_eq!(record["recovered_by"], result["id"]);
        let (target, baseline) = if recovery == "resume" {
            ("release", "previous")
        } else {
            ("previous", "release")
        };
        assert_eq!(result["release"], failed[target]);
        assert_eq!(result["previous"], failed[baseline]);
        assert_eq!(
            result["release_fingerprint"],
            failed[format!("{target}_fingerprint")]
        );
        assert_eq!(
            result["previous_fingerprint"],
            failed[format!("{baseline}_fingerprint")]
        );
        assert_eq!(result["operation"], failed["operation"]);
        if recovery == "rollback" {
            assert_eq!(result["release"], machine.baseline);
            assert_eq!(
                result["observed"]["usr-home"]["running"],
                store("usr-home-system", 1)
            );
        }
    }
    Ok(())
}

/// Starting the last completed deployment must not complete a different update.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_verify_previous_dom0_preserves_interrupted_update() -> Result<()> {
    let mut machine = Machine::new()?;
    machine.approve(None)?;
    let previous = machine.apply_candidate(true)?;
    let selection = read(machine.path("machine/selection.json"))?;
    machine.reload()?;
    let previous_runtime = machine.data.clone();
    machine.candidate = machine.release("candidates/next", 2)?;
    let topology = machine.physical(&machine.candidate).join("topology.json");
    let mut next = read(&topology)?;
    next["domains"]["usr-home"]["prefs"]["memory"] = json!(4096);
    save(topology, &next)?;
    machine.approve(None)?;
    machine.reload()?;
    machine.data["fail"] = json!("airlock-setup-config");
    machine.persist()?;
    machine.apply_candidate(false)?;
    let intent = read(machine.path("machine/deployment-intent.json"))?;
    assert_eq!(intent["phase"], "failed");
    save(machine.path("machine/selection.json"), &selection)?;
    save(machine.path("machine/latest.json"), &previous)?;
    machine.data = previous_runtime;
    machine.persist()?;
    let checked = machine.run(&["verify"], None, true)?;
    assert_eq!(checked["id"], previous["id"]);
    assert_eq!(checked["phase"], "complete");
    let status = machine.run(&["status"], None, true)?;
    assert_eq!(status["id"], intent["id"]);
    assert_eq!(status["selection"]["transaction"], previous["id"]);
    assert_eq!(
        read(machine.path("machine/deployment-intent.json"))?,
        intent
    );
    let resumed = machine.run(&["resume"], None, true)?;
    assert_eq!(resumed["release"], intent["release"]);
    assert_eq!(resumed["operation"], intent["operation"]);
    Ok(())
}

/// A successful preflight cannot authorise boot work after the publication response changes.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_host_generation_handoff_rejects_changed_publication() -> Result<()> {
    for field in ["system", "generation", "metadata_image_sha256", "schema"] {
        let mut machine = Machine::new()?;
        machine.approve(None)?;
        let mut changed = machine.data["host_pool"].clone();
        changed[field] = match field {
            "system" => json!("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-other-host"),
            "generation" => json!(2),
            "metadata_image_sha256" => json!("e".repeat(64)),
            "schema" => json!("unexpected.receipt"),
            _ => unreachable!(),
        };
        machine.data["host_response_after_preflight"] = changed;
        machine.data["host_validations"] = json!(0);
        machine.persist()?;

        let rejected = machine.apply_candidate(false)?;
        error(
            &rejected,
            if field == "schema" {
                "unknown variant"
            } else {
                "host generation differs"
            },
        );

        let calls = machine.calls()?;
        assert!(
            !calls.iter().any(|call| call[0] == "nix-env"
                || call[0] == "qvm-shutdown"
                || (call[0] == "storage-host" && call[1] == "install-boot")),
            "accepted {field}"
        );
    }

    let mut machine = Machine::new()?;
    machine.approve(None)?;
    machine.data["saved_guest_override"] = json!({"usr-home": 1});
    machine.persist()?;
    let rejected = machine.apply_candidate(false)?;
    error(&rejected, "saved host or guest generations differ");
    let calls = machine.calls()?;
    assert!(
        calls
            .iter()
            .any(|call| call[0] == "storage-host" && call[1] == "bind-machine")
    );
    assert!(
        !calls
            .iter()
            .any(|call| call[0] == "storage-host" && call[1] == "select")
    );

    let mut machine = Machine::new()?;
    machine.approve(None)?;
    machine.data["fail_after"] = json!(["storage-host", "select"]);
    machine.persist()?;
    let failure = machine.apply_candidate(false)?;
    error(&failure, "simulated uncertain helper outcome");
    let intent = read(machine.path("machine/latest.json"))?;
    assert_eq!(intent["phase"], "host-boot-selection");
    assert!(intent["boot_binding"].is_string());
    assert!(intent["host_selected"].is_null());
    Ok(())
}

/// Real coordinator crashes leave uncertain effects; recovery reobserves them under the original operation.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_crashes_reconcile_selected_and_observed_generations() -> Result<()> {
    let points = [
        (
            json!(["storage-host", "checkpoint-machine"]),
            "host-boot-preparation",
            "rollback",
        ),
        (json!("qvm-shutdown"), "stopping", "resume"),
        (json!("airlock-setup-config"), "configuring", "rollback"),
        (json!("qvm-start"), "starting", "resume"),
        (
            json!(["storage-host", "select", HOST]),
            "host-boot-selection",
            "resume",
        ),
    ];
    for (point, phase, recovery) in points {
        let mut machine = Machine::new()?;
        machine.approve(None)?;
        machine.data["crash_after"] = point;
        machine.persist()?;
        let output = common::run(&mut machine.command(&["apply", &machine.candidate])?, None)?;
        assert!(!output.status.success());
        let interrupted = read(machine.path("machine/latest.json"))?;
        assert_eq!(interrupted["phase"], phase);
        error(
            &machine.run(&["boot-setup", SETUP, "--apply"], None, false)?,
            "interrupted",
        );
        machine.reload()?;
        machine.data.as_object_mut().unwrap().remove("crash_after");
        machine.persist()?;
        let restored = machine.run(&[recovery], None, true)?;
        assert_eq!(restored["phase"], "complete");
        assert_eq!(restored["operation"], interrupted["operation"]);
        assert_eq!(restored["recovery_of"], interrupted["id"]);
        assert_eq!(
            restored["previous"],
            if recovery == "rollback" {
                machine.candidate.as_str()
            } else {
                machine.baseline.as_str()
            }
        );
        assert_eq!(
            restored["observed"]["usr-home"]["running"],
            store(
                "usr-home-system",
                if recovery == "rollback" { 1 } else { 2 }
            )
        );
    }
    Ok(())
}

/// Interrupted rollback keeps both endpoints even after the selection and Qubes generations change.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_repeated_recovery_preserves_rollback_pair() -> Result<()> {
    let mut machine = Machine::new()?;
    machine.approve(None)?;
    let mut original = None;
    for (command, point) in [
        ("apply", "qvm-start"),
        ("rollback", "airlock-setup-config"),
        ("resume", "qvm-start"),
    ] {
        machine.data["crash_after"] = json!(point);
        machine.persist()?;
        let arguments = if command == "apply" {
            vec![command, &machine.candidate]
        } else {
            vec![command]
        };
        let output = common::run(&mut machine.command(&arguments)?, None)?;
        assert!(!output.status.success());
        let record = read(machine.path("machine/latest.json"))?;
        if let Some(operation) = &original {
            assert_eq!(&record["operation"], operation);
        } else {
            original = Some(record["operation"].clone());
        }
        if command != "apply" {
            assert_eq!(record["release"], machine.baseline);
            assert_eq!(record["previous"], machine.candidate);
        }
        machine.reload()?;
    }
    machine.data.as_object_mut().unwrap().remove("crash_after");
    machine.persist()?;
    let record = machine.run(&["resume"], None, true)?;
    assert_eq!(record["phase"], "complete");
    assert_eq!(record["operation"], original.unwrap());
    assert_eq!(
        record["observed"]["usr-home"]["running"],
        store("usr-home-system", 1)
    );
    Ok(())
}

/// A target restarted after shutdown cannot slip through into VM configuration.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_runtime_races_and_uncertain_outcomes_require_reconciliation() -> Result<()> {
    let mut machine = Machine::new()?;
    machine.approve(None)?;
    machine.data["restart_after_shutdown"] = json!(true);
    machine.persist()?;
    error(&machine.apply_candidate(false)?, "shutdown is incomplete");
    assert!(
        !machine
            .calls()?
            .iter()
            .any(|call| call[0] == "airlock-setup-config")
    );
    machine.reload()?;
    machine
        .data
        .as_object_mut()
        .unwrap()
        .remove("restart_after_shutdown");
    // Lose the final acknowledgement after reconciliation has selected the
    // new storage generation. Preparation alone cannot establish that state.
    machine.data["fail_after"] = json!([
        "airlock-setup-config",
        "--apply",
        "--topology",
        format!("{}/topology.json", machine.candidate),
        "--finish-only"
    ]);
    machine.persist()?;
    machine.run(&["resume"], None, false)?;
    machine.reload()?;
    assert_eq!(machine.data["selected"]["usr-home"], 2);
    let failed = read(machine.path("machine/latest.json"))?;
    assert_eq!(failed["failed_phase"], "configuring");
    machine.data.as_object_mut().unwrap().remove("fail_after");
    machine.data["power_states"] = json!({"usr-home": "Paused"});
    machine.persist()?;
    let calls = machine.calls()?.len();
    machine.run(&["resume"], None, false)?;
    assert!(!machine.calls()?[calls..].iter().any(|call| {
        [
            "qvm-shutdown",
            "qvm-start",
            "airlock-setup-config",
            "nix-env",
        ]
        .iter()
        .any(|name| call[0] == *name)
    }));
    machine.data.as_object_mut().unwrap().remove("power_states");
    machine.persist()?;
    assert_eq!(machine.run(&["resume"], None, true)?["phase"], "complete");
    Ok(())
}

/// Corrupt selection cannot redirect recovery or grant permission for any external deployment request.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_conflicting_recovery_records_fail_before_effects() -> Result<()> {
    let mut machine = Machine::new()?;
    machine.approve(None)?;
    machine.data["fail"] = json!("airlock-setup-config");
    machine.persist()?;
    machine.apply_candidate(false)?;
    let path = machine.path("machine/selection.json");
    let original = read(&path)?;
    let third = machine.release("candidates/third", 1)?;
    for (field, value) in [
        ("release", third),
        ("previous", machine.candidate.clone()),
        ("transaction", "999999".into()),
    ] {
        let mut invalid = original.clone();
        invalid[field] = json!(value);
        save(&path, &invalid)?;
        let before = machine.calls()?.len();
        machine.run(&["resume"], None, false)?;
        machine.run(&["rollback"], None, false)?;
        assert_eq!(machine.calls()?.len(), before);
    }
    fs::write(&path, b"{broken")?;
    let before = machine.calls()?.len();
    machine.run(&["resume"], None, false)?;
    assert_eq!(machine.calls()?.len(), before);
    save(&path, &original)?;
    // Missing initial selection is ambiguous about completion, but not about the two possible releases.
    fs::remove_file(&path)?;
    let before = machine.calls()?.len();
    error(
        &machine.run(&["verify"], None, false)?,
        "deployment history exists without a selection",
    );
    assert_eq!(machine.calls()?.len(), before);
    machine.reload()?;
    machine.data.as_object_mut().unwrap().remove("fail");
    machine.persist()?;
    let restored = machine.run(&["rollback"], None, true)?;
    assert_eq!(restored["previous"], machine.candidate);
    assert_eq!(restored["phase"], "complete");
    Ok(())
}
