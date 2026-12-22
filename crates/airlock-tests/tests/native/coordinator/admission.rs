use super::*;

/// Admission binds the controller and exact candidate; its helper emits exactly one final protocol reply.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_pool_admission_checks_caller_binding_and_final_reply() -> Result<()> {
    let machine = Machine::new()?;
    error(
        &machine.run(
            &[
                "admission-prepare",
                &machine.candidate,
                "--caller",
                "usr-assistant",
            ],
            None,
            false,
        )?,
        "requires sys-ctrl",
    );
    let prepared = machine.run(
        &[
            "admission-prepare",
            &machine.candidate,
            "--caller",
            "sys-ctrl",
        ],
        None,
        true,
    )?;
    let admission = format!(
        "{identity}.usr-home",
        identity = prepared["admission"].as_str().unwrap()
    );
    let selection = machine.path("machine/selection.json");
    assert!(!selection.exists());
    save(
        &selection,
        &json!({"release":machine.candidate, "previous":machine.baseline,
            "transaction":"100", "profile":"usb-lab"}),
    )?;
    error(
        &machine.run(
            &["admission-receive", &admission, "--caller", "sys-ctrl"],
            None,
            false,
        )?,
        "candidate admission is stale",
    );
    fs::remove_file(selection)?;

    let path = machine.physical(&machine.candidate).join("release.json");
    let mut value = read(&path)?;
    value["revision"] = json!("1".repeat(40));
    save(path, &value)?;
    let result = machine.run(
        &["admission-receive", &admission, "--caller", "sys-ctrl"],
        None,
        false,
    )?;
    assert_eq!(result["schema"], "airlock.pool-artifact-error.v1");
    error(&result, "changed");

    for failed in [false, true] {
        let mut machine = Machine::new()?;
        let prepared = machine.run(
            &[
                "admission-prepare",
                &machine.candidate,
                "--caller",
                "sys-ctrl",
            ],
            None,
            true,
        )?;
        machine.data["artifact_error"] = json!(failed);
        machine.persist()?;
        let admission = format!(
            "{identity}.usr-home",
            identity = prepared["admission"].as_str().unwrap()
        );
        let result = machine.run(
            &["admission-receive", &admission, "--caller", "sys-ctrl"],
            None,
            !failed,
        )?;
        assert_eq!(
            result["schema"],
            if failed {
                "airlock.pool-artifact-error.v1"
            } else {
                "airlock.closure-store.admission.v1"
            }
        );
    }
    Ok(())
}

/// Candidate materialization checks exact pool receipts and keeps the unchanged host while clearing copy intent.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_candidate_binding_checks_pool_identity_and_baseline() -> Result<()> {
    let machine = Machine::new()?;
    let mut receipt = machine.receipt();
    save(machine.path("receipts.json"), &json!({"usr-home": receipt}))?;
    use std::os::unix::fs::PermissionsExt;
    let host = machine.path("host");
    for name in [
        "release.json",
        "topology.json",
        "staged.json",
        "root-artifacts.json",
    ] {
        fs::copy(
            machine.physical(&machine.candidate).join(name),
            host.join(name),
        )?;
        fs::set_permissions(host.join(name), fs::Permissions::from_mode(0o444))?;
    }
    fs::set_permissions(&host, fs::Permissions::from_mode(0o555))?;
    let result = machine.run(
        &["machine-bind", HOST, "/var/lib/airlock/receipts.json"],
        None,
        true,
    )?;
    let candidate = machine.physical(result["candidate"].as_str().unwrap());
    let original = airlock_nix_core::configuration::record_digest(&json!({
        "schema": "airlock.candidate.v2",
        "release": read(candidate.join("release.json"))?,
        "topology": read(candidate.join("topology.json"))?,
    }))?;
    assert_eq!(
        candidate.file_name().and_then(|name| name.to_str()),
        Some(original.as_str())
    );
    assert_eq!(read(candidate.join("staged.json"))?, json!({"usr-home": 2}));
    assert_eq!(
        read(candidate.join("release.json"))?["guestProvenance"]["usr-home"]["revision"],
        "e".repeat(40)
    );
    // The second transport returns a reuse receipt. Its delivery statistics
    // describe this attempt, while the admitted storage and candidate stay identical.
    receipt["generation_reused"] = json!(true);
    receipt["objects_transferred"] = json!(0);
    receipt["timings"] = json!({"admission_seconds": 0.1});
    save(machine.path("receipts.json"), &json!({"usr-home": receipt}))?;
    assert_eq!(
        machine.run(
            &["machine-bind", HOST, "/var/lib/airlock/receipts.json"],
            None,
            true
        )?["candidate"],
        result["candidate"]
    );
    receipt["manifest"] = json!(format!(
        "{path}-substituted",
        path = receipt["manifest"].as_str().unwrap()
    ));
    save(machine.path("receipts.json"), &json!({"usr-home": receipt}))?;
    error(
        &machine.run(
            &["machine-bind", HOST, "/var/lib/airlock/receipts.json"],
            None,
            false,
        )?,
        "identity mismatch",
    );

    fs::set_permissions(&host, fs::Permissions::from_mode(0o755))?;
    let mut machine = Machine::new()?;
    let topology_path = machine.physical(&machine.baseline).join("topology.json");
    let mut topology = read(&topology_path)?;
    topology["domains"]["usr-home"]["prefs"]["default_user"] = json!("alice");
    save(topology_path, &topology)?;
    let baseline_path = machine.physical(&machine.baseline).join("release.json");
    let mut baseline = read(&baseline_path)?;
    baseline["retireDomains"] = json!(["usr-old"]);
    baseline["privateVolumeCopies"] = json!({"usr-home": "usr-old"});
    save(baseline_path, &baseline)?;
    save(machine.path("receipt.json"), &machine.receipt())?;
    machine.data["generations"]["usr-home:2"]["primary_account"] = json!("user");
    machine.persist()?;
    for action in ["guest-plan", "guest-apply"] {
        let result = machine.run(&[action, "/var/lib/airlock/receipt.json"], None, false)?;
        error(&result, "use a machine deployment");
        error(&result, "Qubes default_user alice");
    }
    assert!(
        !machine
            .calls()?
            .iter()
            .any(|call| call[0] == "qvm-shutdown")
    );
    machine.data["generations"]["usr-home:2"]["primary_account"] = json!("alice");
    machine.persist()?;
    let result = machine.run(&["guest-plan", "/var/lib/airlock/receipt.json"], None, true)?;
    let manifest = read(
        machine
            .physical(result["candidate"].as_str().unwrap())
            .join("release.json"),
    )?;
    assert_eq!(manifest["host"], HOST);
    assert_eq!(manifest["retireDomains"], json!([]));
    assert_eq!(manifest["privateVolumeCopies"], json!({}));
    assert_eq!(result["plan"]["changed"], json!(["usr-home"]));
    let path = result["candidate"].as_str().unwrap();
    let manifest_path = machine.physical(path).join("release.json");
    let mut legacy = read(&manifest_path)?;
    assert_eq!(legacy["guestAdmission"]["primary_account"], "alice");
    legacy["guestAdmission"]
        .as_object_mut()
        .unwrap()
        .remove("primary_account");
    save(manifest_path, &legacy)?;
    machine.data["generations"]["usr-home:2"]["primary_account"] = json!("user");
    machine.persist()?;
    error(
        &machine.run(&["prepared-check", path], None, false)?,
        "use a machine deployment",
    );
    Ok(())
}
