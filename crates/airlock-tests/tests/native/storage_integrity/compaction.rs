use super::*;

/// Planning is read-only, and running disk maps retain old bytes until their owner explicitly releases them.
#[test]
fn compaction_preserves_running_segments_until_pin_release() -> Result<()> {
    let (store, receipt) = fragmented()?;
    let before = snapshot(&store.pool)?;
    let plan = common::json(compact(&store).args(["--dry-run", "true"]), None)?;
    assert!(!plan["candidate_segments"].as_array().unwrap().is_empty());
    assert_eq!(snapshot(&store.pool)?, before);
    let generation = receipt["generation"].to_string();
    store.run(&[
        "pool",
        "mark-running",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        &generation,
        "--volume",
        "store-data",
    ])?;
    let running = store
        .pool
        .join("running/usr-home-runtime-store")
        .join(&generation)
        .join("store-data.json");
    let original_running = fs::read(&running)?;
    let candidates: BTreeSet<_> = plan["candidate_segments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    let pinned = common::json(compact(&store).args(["--dry-run", "true"]), None)?;
    let references = pinned["segments"]
        .as_array()
        .context("compaction segment reports")?
        .iter()
        .flat_map(|segment| segment["references"].as_array().into_iter().flatten())
        .collect::<Vec<_>>();
    assert!(references.iter().any(|pin| {
        pin["source"]
            .as_str()
            .is_some_and(|source| source.starts_with("running:"))
            && pin["segment_id"].is_string()
            && pin["offset"].is_u64()
            && pin["length"].as_u64().is_some_and(|bytes| bytes > 0)
            && pin.get("entry").is_none()
            && pin.get("logical_offset").is_none()
    }));
    assert!(
        references
            .iter()
            .any(|pin| { pin["source"] == "canonical-current" && pin["entry"].is_string() })
    );

    let result = common::json(&mut compact(&store), None)?;
    assert_eq!(fs::read(&running)?, original_running);
    assert!(!result["objects_moved"].as_array().unwrap().is_empty());
    assert!(candidates.iter().all(|id| {
        result["segments_blocked_from_deletion"]
            .as_array()
            .unwrap()
            .contains(&json!(id))
    }));
    store.run(&[
        "pool",
        "clear-running",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        &generation,
        "--volume",
        "store-data",
    ])?;
    let result = store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(candidates.iter().all(|id| {
        result["removed_segments"]
            .as_array()
            .unwrap()
            .contains(&json!(id))
    }));
    assert_eq!(
        store.run(&[
            "pool",
            "describe-generation",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            &generation
        ])?["selected"],
        true
    );
    Ok(())
}

/// Physical relocation must never change the logical tar stream exposed by a software view.
fn logical_map_identity(map: &Value) -> Vec<Value> {
    map["extents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            json!({
                "object":entry["object"], "logical_offset":entry["logical_offset"],
                "length":entry["length"], "digest":entry["object_sha256"],
            })
        })
        .collect()
}

/// Every durable relocation boundary can recover a usable selected view; damaged backing aborts reclamation.
#[test]
fn interrupted_or_corrupt_compaction_preserves_selected_data() -> Result<()> {
    for failure in [
        "compact-after-tx-create",
        "compact-after-object-copy",
        "compact-before-location-publish",
        "compact-between-location-records",
        "compact-after-location-publish",
        "compact-before-replacement-seal",
        "compact-after-view-refresh",
        "compact-after-tx-commit",
    ] {
        let (store, receipt) = fragmented()?;
        let map = Path::new(receipt["canonical_blob_map"].as_str().unwrap());
        let logical_identity = logical_map_identity(&read(map)?);
        assert!(
            !common::run(
                compact(&store).env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
                None
            )?
            .status
            .success()
        );
        for _ in 0..2 {
            store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
            assert_eq!(logical_map_identity(&read(map)?), logical_identity);
        }
        let result = store.run(&[
            "pool",
            "load-generation",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            &receipt["generation"].to_string(),
        ])?;
        assert_eq!(result["system"], store.system);
        common::json(compact(&store).args(["--dry-run", "true"]), None)?;
    }
    let (store, _) = fragmented()?;
    let metadata = fs::read_dir(store.pool.join("objects/blob-metadata"))?
        .filter_map(std::result::Result::ok)
        .find(|entry| entry.file_name().as_encoded_bytes().starts_with(b"a"))
        .unwrap()
        .path();
    let value = read(metadata)?;
    let current = value["locations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|location| location["status"] == "current")
        .unwrap();
    let path = Path::new(current["segment_blob"].as_str().unwrap());
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(current["segment_offset"].as_u64().unwrap()))?;
    file.write_all(b"damaged")?;
    let before = snapshot(&store.pool)?;
    assert!(!common::run(&mut compact(&store), None)?.status.success());
    assert_eq!(snapshot(&store.pool)?, before);
    Ok(())
}

/// Segment unlinking can be interrupted before, between, or after its two files without losing selected bytes.
#[test]
fn interrupted_segment_retirement_reconciles_partial_files_without_replaying_authority()
-> Result<()> {
    for failure in [
        "gc-before-segment-delete",
        "gc-between-segment-files",
        "gc-after-segment-delete",
    ] {
        let (store, receipt) = fragmented()?;
        let output = common::run(
            compact(&store).env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(
            !output.status.success(),
            "missing retirement failure boundary: {failure}"
        );
        if failure == "gc-between-segment-files" {
            assert!(
                fs::read_dir(store.pool.join("objects/segments"))?
                    .filter_map(std::result::Result::ok)
                    .any(|entry| {
                        entry.path().extension().is_some_and(|e| e == "json")
                            && !entry.path().with_extension("blob").exists()
                    })
            );
        }
        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
        for _ in 0..2 {
            store.run(&[
                "pool",
                "gc",
                "--pool-root",
                store.pool_text(),
                "--keep-generations",
                "0",
            ])?;
            let generation = receipt["generation"].to_string();
            let loaded = store.run(&[
                "pool",
                "load-generation",
                "--pool-root",
                store.pool_text(),
                "--domain",
                "usr-home-runtime-store",
                "--generation",
                &generation,
            ])?;
            assert_eq!(loaded["system"], store.system);
        }
        let again = store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0",
        ])?;
        assert!(again["removed_segments"].as_array().unwrap().is_empty());
        for entry in fs::read_dir(store.pool.join("objects/segments"))? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == "json") {
                assert!(
                    path.with_extension("blob").is_file(),
                    "partial retirement did not reconcile"
                );
            }
        }
    }
    Ok(())
}

/// Corrupt physical identity or lifecycle is rejected before GC removes any logical or physical data.
#[test]
fn segment_retirement_refuses_malformed_observations_before_cleanup() -> Result<()> {
    let (store, _) = fragmented()?;
    let path = fs::read_dir(store.pool.join("objects/segments"))?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|e| e == "json"))
        .unwrap();
    let original = read(&path)?;
    let permissions = fs::metadata(&path)?.permissions();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    for defect in ["schema", "id", "blob", "status", "sealed"] {
        let mut damaged = original.clone();
        match defect {
            "schema" => damaged["schema"] = json!("unsupported"),
            "id" => damaged["id"] = json!("999999"),
            "blob" => damaged["blob"] = json!(store.pool.join("objects/segments/999999.blob")),
            "status" => damaged["status"] = json!("unknown"),
            "sealed" => damaged["sealed"] = json!(!original["sealed"].as_bool().unwrap()),
            _ => unreachable!(),
        }
        fs::write(&path, serde_json::to_vec(&damaged)?)?;
        let before = snapshot(&store.pool)?;
        let output = common::run(
            &mut store.command(&[
                "pool",
                "gc",
                "--pool-root",
                store.pool_text(),
                "--keep-generations",
                "0",
            ]),
            None,
        )?;
        assert!(
            !output.status.success(),
            "accepted invalid segment {defect}"
        );
        assert_eq!(
            snapshot(&store.pool)?,
            before,
            "mutated pool before rejecting {defect}"
        );
    }
    fs::write(&path, serde_json::to_vec(&original)?)?;
    fs::set_permissions(&path, permissions)?;
    store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    Ok(())
}
