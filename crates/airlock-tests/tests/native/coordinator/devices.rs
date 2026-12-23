use super::*;

/// The actual native planner/coordinator dispatches typed PCI requests and reconciles uncertain success.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_native_pci_assignment_rejects_foreign_ownership_and_reconciles_lost_reply()
-> Result<()> {
    let mut machine = Machine::new()?;
    let path = machine.physical(&machine.candidate).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["usr-home"]["devices"]["pci"] = json!([{
        "backend":"dom0", "id":"00_1c.0-00_00.0", "mode":"required", "match":"port", "options":{"no-strict-reset":"True"}
    }]);
    save(path, &topology)?;
    // Existing VM device declarations are immutable in an ordinary deployment.
    // This scenario reconciles a declared device whose observed assignment drifted.
    let baseline_path = machine.physical(&machine.baseline).join("topology.json");
    let mut baseline = read(&baseline_path)?;
    baseline["domains"]["usr-home"]["devices"] = topology["domains"]["usr-home"]["devices"].clone();
    save(baseline_path, &baseline)?;
    fs::create_dir_all(machine.path("sys-pci/0000:01:00.0"))?;
    fs::write(machine.path("sys-pci/0000:01:00.0/class"), "0x020000\n")?;
    machine.data["pci_available"] = json!(
        "00_1c.0-00_00.0:8086:1234::p020000 device_id='8086:1234::p020000' port_id='00_1c.0-00_00.0' backend_domain='dom0' devclass='pci' _sbdf='0000:01:00.0'"
    );
    machine.data["pci_assigned"] = json!({"unmanaged-vm":"dom0+00_1c.0-00_00.0:* device_id='*' port_id='00_1c.0-00_00.0' backend_domain='dom0' devclass='pci' mode='required'"});
    machine.persist()?;
    machine.approve(None)?;
    let _api = qubesd::serve(&machine)?;
    error(&machine.apply_candidate(false)?, "ownership");
    machine.reload()?;
    assert!(machine.data["pci_assign_count"].is_null());
    let journal = read(machine.path("machine/latest.json"))?;
    machine.data["pci_assigned"] = json!({});
    machine.data["pci_reply_lost"] = json!(true);
    machine.persist()?;
    error(
        &machine.run(&["resume"], None, false)?,
        "admin.vm.device.pci.Assign",
    );
    machine.reload()?;
    assert_eq!(machine.data["pci_assign_count"], 1);
    machine.data["pci_reply_lost"] = json!(false);
    machine.persist()?;
    assert_eq!(machine.run(&["resume"], None, true)?["phase"], "complete");
    machine.reload()?;
    assert_eq!(machine.data["pci_assign_count"], 1);
    assert!(machine.data["pci_unassign_count"].is_null());
    let complete = read(machine.path("machine/latest.json"))?;
    assert!(journal["operation"].is_object());
    assert_eq!(journal["operation"], complete["operation"]);
    Ok(())
}

/// A lost import reply leaves old Qubes metadata on a replaced disk. Both recovery choices
/// must reinstall their own image before Qubes can start the VM.
#[test]
#[ignore = "requires explicitly prepared native integration tools"]
fn namespace_interrupted_root_replacement_recovers_selected_disk() -> Result<()> {
    use airlock_deployment_core::storage::root_import::{FEATURE, PENDING};
    for (recovery, generation) in [("rollback", 1), ("resume", 2)] {
        let mut machine = Machine::new()?;
        let old = machine.data["generations"]["usr-home:1"].clone();
        machine.data["features"]["usr-home"] = json!({
            "airlock-root-source": old["root_source"], "airlock-root-artifact": old["root_artifact"]["sha256"]
        });
        machine.data["lose_root_reply"] = json!(true);
        machine.persist()?;
        machine.approve(None)?;
        error(&machine.apply_candidate(false)?, "root-import");
        machine.reload()?;
        assert_eq!(
            machine.data["installed_root"]["usr-home"],
            "/var/lib/airlock/pool/2/root.img"
        );
        assert_eq!(
            machine.data["features"]["usr-home"]["airlock-root-source"],
            old["root_source"]
        );
        assert_eq!(machine.data["features"]["usr-home"][FEATURE], PENDING);
        let mut start =
            machine.program(Path::new("/var/lib/airlock/bin/qvm-start"), &["usr-home"])?;
        assert!(!common::run(&mut start, None)?.status.success());

        machine.data["lose_root_reply"] = json!(false);
        machine.persist()?;
        assert_eq!(machine.run(&[recovery], None, true)?["phase"], "complete");
        machine.reload()?;
        assert_eq!(machine.data["root_import_count"], 2);
        assert_eq!(
            machine.data["installed_root"]["usr-home"],
            format!("/var/lib/airlock/pool/{generation}/root.img")
        );
        assert!(machine.data["features"]["usr-home"].get(FEATURE).is_none());
    }
    Ok(())
}

/// Immutable root replay and capacity observation reconcile success before a lost external reply.
#[test]
#[ignore = "requires explicitly prepared native integration tools"]
fn namespace_native_backend_reconciles_lost_root_and_store_replies() -> Result<()> {
    let mut machine = Machine::new()?;
    for release in [&machine.baseline, &machine.candidate] {
        let path = machine.physical(release).join("topology.json");
        let mut topology = read(&path)?;
        topology["domains"]["usr-home"]["backend"]["state"]["persistent_size"] = json!(512);
        save(path, &topology)?;
    }
    // Exercise genuine unpinned retained lookup, rather than a manifest's fixed number.
    let manifest_path = machine.physical(&machine.candidate).join("release.json");
    let mut manifest = read(&manifest_path)?;
    manifest.as_object_mut().unwrap().remove("guestTransport");
    manifest["stagedGenerations"] = json!({});
    save(&manifest_path, &manifest)?;
    save(
        machine.physical(&machine.candidate).join("staged.json"),
        &json!({}),
    )?;
    machine.data["generations"]["usr-home:2"]["approval"]["approved_by"] = json!("usr-assistant");
    machine.data["lose_root_reply"] = json!(true);
    machine.persist()?;
    machine.approve(None)?;
    error(&machine.apply_candidate(false)?, "root-import");
    machine.reload()?;
    assert_eq!(machine.data["root_import_count"], 1);
    assert!(machine.data["resize_count"].is_null());
    let interrupted = read(machine.path("machine/latest.json"))?;
    assert_eq!(interrupted["native_coordinator"], "airlock-dom0-service-v3");
    let original = interrupted["guest_generations"].clone();
    assert_eq!(original[0]["entries"][0]["identity"]["generation"], 2);
    // A newer, otherwise identical committed generation would win a fresh lookup.
    let generation = machine.data["generations"]["usr-home:2"].clone();
    let mut newer = generation.clone();
    newer["generation"] = json!(3);
    newer["manifest"] = json!("/var/lib/airlock/pool/usr-home/3/manifest.json");
    machine.data["generations"]["usr-home:3"] = newer;
    machine.data["generations"]
        .as_object_mut()
        .unwrap()
        .remove("usr-home:2");
    machine.persist()?;
    assert!(machine.run(&["resume"], None, false)?["error"].is_string());
    assert_eq!(
        read(machine.path("machine/latest.json"))?["id"],
        interrupted["id"]
    );
    machine.reload()?;
    assert_eq!(machine.data["root_import_count"], 1);
    machine.data["generations"]["usr-home:2"] = generation;
    // History may lag in progress, but its immutable selection set must agree.
    let history = machine
        .path("machine/transactions")
        .join(interrupted["id"].as_str().unwrap())
        .join("status.json");
    let mut conflicting = read(&history)?;
    conflicting["guest_generations"][0]["entries"][0]["identity"]["generation"] = json!(3);
    save(&history, &conflicting)?;
    error(
        &machine.run(&["resume"], None, false)?,
        "journal identities disagree",
    );
    save(&history, &interrupted)?;
    // A prior journal schema cannot supply recovery authority.
    let mut historical = interrupted.clone();
    historical["native_coordinator"] = json!("airlock-dom0-service-v2");
    historical
        .as_object_mut()
        .unwrap()
        .remove("guest_generations");
    fs::remove_file(machine.path("machine/deployment-intent.json"))?;
    save(machine.path("machine/latest.json"), &historical)?;
    save(&history, &historical)?;
    error(
        &machine.run(&["resume"], None, false)?,
        "airlock-dom0-service-v2",
    );
    save(machine.path("machine/deployment-intent.json"), &interrupted)?;
    save(machine.path("machine/latest.json"), &interrupted)?;
    save(&history, &interrupted)?;

    machine.data["lose_root_reply"] = json!(false);
    machine.data["lose_store_reply"] = json!(true);
    machine.persist()?;
    error(&machine.run(&["resume"], None, false)?, "store-install");
    machine.reload()?;
    assert_eq!(machine.data["root_import_count"], 2);
    assert_eq!(machine.data["resize_count"], 1);
    assert_eq!(machine.data["private_sizes"]["usr-home"], 512);
    machine.data["lose_store_reply"] = json!(false);
    machine.data["wrong_store_receipt"] = json!(true);
    machine.persist()?;
    error(
        &machine.run(&["resume"], None, false)?,
        "store receipt differs",
    );
    machine.reload()?;
    assert!(machine.data["features"]["usr-home"]["airlock-system-source"].is_null());
    machine.data["wrong_store_receipt"] = json!(false);
    machine.data["store_restart_required"] = json!(true);
    for overrides in [
        json!({"run_id":"999"}),
        json!({"unsupported_domains_count":1}),
        json!({"restart_required":null}),
    ] {
        machine.data["setup_report_override"] = overrides;
        machine.persist()?;
        assert!(machine.run(&["resume"], None, false)?["error"].is_string());
        assert!(!machine.calls()?.iter().any(|call| call[0] == "qvm-start"));
        machine.reload()?;
    }
    // A replaced compatibility map cannot override the in-memory native selection on recovery.
    machine.data["staged_after_prepare"] = json!({"usr-home":999,"unexpected-vm":42});
    machine.data["setup_report_override"] = json!({});
    machine.persist()?;
    // Same software sources do not permit reporting completion with another original generation.
    machine.data["selected_after_setup"] = json!({"usr-home":3});
    machine.persist()?;
    error(
        &machine.run(&["resume"], None, false)?,
        "guest observations differ from journal selections",
    );
    let rejected = read(machine.path("machine/latest.json"))?;
    assert_eq!(rejected["phase"], "failed");
    assert_eq!(rejected["failed_phase"], "verifying");
    assert!(rejected["verified_at"].is_null());
    assert!(rejected["generation_verified_at"].is_null());
    machine.reload()?;
    machine
        .data
        .as_object_mut()
        .unwrap()
        .remove("selected_after_setup");
    machine.persist()?;
    assert_eq!(machine.run(&["resume"], None, true)?["phase"], "complete");
    machine.reload()?;
    assert_eq!(machine.data["resize_count"], 1);
    assert_eq!(machine.data["selected"]["usr-home"], 2);
    let completed = read(machine.path("machine/latest.json"))?;
    assert!(interrupted["operation"].is_object());
    assert_eq!(interrupted["operation"], completed["operation"]);
    assert_eq!(completed["guest_generations"], original);
    assert_eq!(
        machine
            .calls()?
            .iter()
            .filter(|call| call[0] == "storage-pool" && call[1] == "find-generation")
            .count(),
        1
    );

    assert_eq!(
        read(
            machine
                .path("machine/transactions")
                .join(completed["id"].as_str().unwrap())
                .join("staged.json")
        )?["usr-home"],
        999
    );

    // Post-reboot verification follows the same exact-generation decision.
    let mut previous_boot = completed.clone();
    previous_boot["boot_id"] = json!("00000000-0000-0000-0000-000000000001");
    let history = machine
        .path("machine/transactions")
        .join(completed["id"].as_str().unwrap())
        .join("status.json");
    save(
        machine.path("machine/deployment-intent.json"),
        &previous_boot,
    )?;
    save(machine.path("machine/latest.json"), &previous_boot)?;
    save(&history, &previous_boot)?;
    machine.data["selected"]["usr-home"] = json!(3);
    machine.data["features"]["usr-home"]["airlock-store-generation"] = json!("3");
    machine.persist()?;
    error(
        &machine.run(&["verify"], None, false)?,
        "guest observations differ from journal selections",
    );
    assert_eq!(read(machine.path("machine/latest.json"))?, previous_boot);
    machine.reload()?;
    machine.data["selected"]["usr-home"] = json!(2);
    machine.data["features"]["usr-home"]["airlock-store-generation"] = json!("2");
    machine.persist()?;
    assert_eq!(machine.run(&["verify"], None, true)?["phase"], "complete");
    Ok(())
}
