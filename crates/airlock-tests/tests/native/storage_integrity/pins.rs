use super::*;

/// A runtime-only physical pin survives failed kernel queries even after its generation is collected.
#[test]
fn runtime_pins_survive_uncertain_observations_and_release_only_after_confirmed_absence()
-> Result<()> {
    check_runtime_pin(false)
}

/// An unselected guest view needs its manifest to derive the exact mapper during detach.
#[test]
fn guest_mapper_keeps_its_detach_inputs_until_reconciliation() -> Result<()> {
    check_runtime_pin(true)
}

/// Exercise physical-only pins and named guest mappings against the same failure matrix.
fn check_runtime_pin(guest: bool) -> Result<()> {
    let store = Store::new()?;
    // Seal every fragment so the runtime pin is the only remaining deletion barrier.
    let admitted = common::json(
        store
            .admission()
            .args(["--segment-target-bytes", "512", "--activate", "false"]),
        None,
    )?;
    let map = read(admitted["canonical_blob_map"].as_str().unwrap())?;
    let pins: Vec<_> = map["extents"].as_array().unwrap().iter().map(|extent| json!({
        "segment_id": extent["segment_id"], "offset": extent["segment_offset"], "length": extent["length"],
    })).collect();
    let manifest = Path::new(admitted["manifest"].as_str().unwrap());
    let record = read(manifest)?;
    let name = if guest {
        let hash = record["store"]["closure_hash"]
            .as_str()
            .context("missing closure")?;
        format!("airlock-usr-home-runtime-store-1-{}", &hash[..16])
    } else {
        "airlock-runtime-test".to_owned()
    };
    let reference = store.pool.join("runtime").join(format!("{name}.json"));
    fs::write(
        &reference,
        serde_json::to_vec(&json!({
            "schema":"airlock.closure-store.runtime-view-ref.v1", "status":"active",
            "dm_name":name, "physical_references":pins,
        }))?,
    )?;
    let original_record = fs::read(&reference)?;
    let physical = snapshot(&store.pool.join("objects/segments"))?;
    let peer = common::peer_link(store.temporary.path(), "dmsetup")?;
    let report = store.temporary.path().join("mapper-report.json");
    let invoke = |action: &str| -> Result<Value> {
        let mut command = store.command(&["pool", action, "--pool-root", store.pool_text()]);
        if action == "gc" {
            command.args(["--keep-generations", "0"]);
        }
        common::json(
            command
                .env("AIRLOCK_DMSETUP", &peer)
                .env("AIRLOCK_TEST_MAPPER_REPORT", &report),
            None,
        )
    };

    for observation in [
        json!({"exit":1}),
        json!({"exit":1,"stdout":"unrelated|253|0\n"}),
        json!({"signal":true}),
        json!({"stdout":"unrelated|253|0\n","stderr":"query incomplete"}),
        json!({"stdout":"malformed\n"}),
        json!({"stdout":"unrelated|253|0"}),
        json!({"stdout":"unrelated|253|0\nunrelated|253|1\n"}),
        json!({"stdout":format!("{name}|253|0\n")}),
    ] {
        fs::write(&report, serde_json::to_vec(&observation)?)?;
        for _ in 0..2 {
            assert!(
                invoke("recover")?["removed_runtime_refs"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(
                invoke("gc")?["removed_segments"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(manifest.try_exists()?, guest);
            assert_eq!(fs::read(&reference)?, original_record);
            assert_eq!(snapshot(&store.pool.join("objects/segments"))?, physical);
        }
    }
    // Ordinary process creation failure also retains the same physical protection.
    for action in ["recover", "gc"] {
        let mut command = store.command(&["pool", action, "--pool-root", store.pool_text()]);
        if action == "gc" {
            command.args(["--keep-generations", "0"]);
        }
        common::json(
            command.env(
                "AIRLOCK_DMSETUP",
                store.temporary.path().join("missing-dmsetup"),
            ),
            None,
        )?;
        assert_eq!(fs::read(&reference)?, original_record);
        assert_eq!(snapshot(&store.pool.join("objects/segments"))?, physical);
    }

    // A successful inventory containing only another name proves this exact mapping absent.
    fs::write(
        &report,
        br#"{"stdout":"airlock-runtime-test-other|253|0\n"}"#,
    )?;
    let detach = || -> Result<Value> {
        let mut command = store.command(&[
            "pool",
            "detach-blob-view",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            "1",
        ]);
        common::json(
            command
                .env("AIRLOCK_DMSETUP", &peer)
                .env("AIRLOCK_TEST_MAPPER_REPORT", &report),
            None,
        )
    };
    if guest {
        // This physical-only fixture lacks a verified guest owner. Absence
        // alone must not authorize targeted detach to remove its receipt.
        assert!(detach().is_err());
        assert_eq!(fs::read(&reference)?, original_record);

        // Reproduce a kernel that accepts deferred removal while one open
        // handle keeps the mapper alive. Acknowledgement cannot release pins.
        let mut owned = read(&reference)?;
        owned["domain"] = record["domain"].clone();
        owned["generation"] = record["generation"].clone();
        owned["device"] = json!(format!("/dev/mapper/{name}"));
        owned["blob_map"] = admitted["canonical_blob_map"].clone();
        owned["updated_at"] = json!("fixture");
        fs::write(&reference, serde_json::to_vec(&owned)?)?;
        fs::write(
            &report,
            serde_json::to_vec(&json!({
                "stdout": format!("{name}|253|0\n"), "defer":name,
            }))?,
        )?;
        let pending = detach()?;
        assert_eq!(pending["removed"], true);
        assert_eq!(pending["released"], false);
        assert_eq!(pending["runtime_ref_removed"], false);
        assert_eq!(read(&reference)?["status"], "retiring");
        invoke("gc")?;
        assert!(manifest.try_exists()?);
        fs::write(&report, br#"{"stdout":"No devices found\n"}"#)?;
    }
    assert_eq!(
        invoke("recover")?["removed_runtime_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!reference.exists());
    assert_eq!(manifest.try_exists()?, guest);
    if guest {
        let replay = detach()?;
        assert_eq!(replay["released"], true);
        assert_eq!(replay["removed"], false);
        assert_eq!(replay["runtime_ref_removed"], false);
    }
    assert!(
        invoke("recover")?["removed_runtime_refs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !invoke("gc")?["removed_segments"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        invoke("gc")?["removed_segments"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!manifest.try_exists()?);
    Ok(())
}

/// An interrupted prepare is retained by collection, then explicitly reconciled under attach exclusion.
#[test]
fn preparing_and_invalid_runtime_records_do_not_silently_lose_protection() -> Result<()> {
    let store = Store::new()?;
    let admitted = store.admit(false)?;
    let map = read(admitted["canonical_blob_map"].as_str().unwrap())?;
    let extent = &map["extents"][0];
    let record = json!({
        "schema":"airlock.closure-store.runtime-view-ref.v1", "status":"preparing", "dm_name":"airlock-preparing",
        "physical_references":[{"segment_id":extent["segment_id"], "offset":extent["segment_offset"], "length":extent["length"]}],
    });
    let path = store.pool.join("runtime/airlock-preparing.json");
    fs::write(&path, serde_json::to_vec(&record)?)?;
    let peer = common::peer_link(store.temporary.path(), "dmsetup")?;
    let report = store.temporary.path().join("mapper-report.json");
    fs::write(&report, br#"{"stdout":"No devices found\n"}"#)?;
    let invoke = |action: &str| {
        let mut command = store.command(&["pool", action, "--pool-root", store.pool_text()]);
        if action == "gc" {
            command.args(["--keep-generations", "0"]);
        }
        command
            .env("AIRLOCK_DMSETUP", &peer)
            .env("AIRLOCK_TEST_MAPPER_REPORT", &report);
        command
    };
    assert!(
        common::json(&mut invoke("gc"), None)?["removed_segments"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(path.is_file());
    for (field, invalid) in [
        ("schema", "unknown"),
        ("status", "unknown"),
        ("dm_name", "airlock-other"),
        ("dm_name", "airlock-escaped name"),
    ] {
        let mut broken = record.clone();
        broken[field] = json!(invalid);
        fs::write(&path, serde_json::to_vec(&broken)?)?;
        let before = snapshot(&store.pool)?;
        for action in ["recover", "gc"] {
            assert!(!common::run(&mut invoke(action), None)?.status.success());
            assert_eq!(snapshot(&store.pool)?, before);
        }
    }
    fs::write(&path, serde_json::to_vec(&record)?)?;
    assert_eq!(
        common::json(&mut invoke("recover"), None)?["removed_runtime_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!path.exists());
    Ok(())
}
