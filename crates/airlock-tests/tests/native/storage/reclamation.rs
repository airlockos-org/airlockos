use super::*;

/// A selected namespace with no committed manifest must block all collection before deletion.
#[test]
fn gc_rejects_missing_selected_namespace_before_reclamation() -> Result<()> {
    let store = Store::new()?;
    store.admit(false)?;
    let lost = store.pool.join("domains/lost-runtime-store");
    fs::create_dir_all(lost.join("generations"))?;
    std::os::unix::fs::symlink("generations/99", lost.join("current"))?;
    let before = manifests(&store)?;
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
        "a selected namespace disappeared from the inventory"
    );
    let failure: Value = serde_json::from_slice(&output.stdout)?;
    assert!(
        failure["error"]
            .as_str()
            .unwrap()
            .contains("missing selected pool generation"),
        "{failure}"
    );
    assert_eq!(manifests(&store)?, before);
    fs::remove_file(lost.join("current"))?;
    assert_eq!(
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0"
        ])?["removed_generations"],
        json!([{"domain":"usr-home-runtime-store","generation":1}])
    );
    Ok(())
}

/// A later explicit retention decision wins over a delayed automatic release and its retries.
#[test]
fn automatic_retention_release_rechecks_manual_decisions_under_lock() -> Result<()> {
    let store = Store::new()?;
    store.admit(false)?;
    let path = store
        .pool
        .join("domains/usr-home-runtime-store/generations/1/manifest.json");
    // Represent the original admission pin before any explicit user retention update.
    let mut admitted = read(&path)?;
    admitted["retention"]["retain"] = json!(true);
    fs::write(&path, serde_json::to_vec(&admitted)?)?;
    let args = [
        "pool",
        "release-automatic",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "1",
    ];
    let mut protected = args.to_vec();
    protected.extend(["--protect-generation", "usr-home-runtime-store:1"]);
    assert_eq!(store.run(&protected)?["status"], "unchanged");
    assert_eq!(store.run(&args)?["retain"], false);
    assert_eq!(store.run(&args)?["status"], "unchanged");
    store.run(&[
        "pool",
        "set-retention",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "1",
        "--retain",
        "true",
    ])?;
    let before = fs::read(&path)?;
    for _ in 0..2 {
        assert_eq!(store.run(&args)?["status"], "unchanged");
        assert_eq!(fs::read(&path)?, before);
    }
    Ok(())
}

/// Invalid retained references must stop GC before unrelated generations or objects disappear.
#[test]
fn gc_refuses_incomplete_manifest_references_before_any_deletion() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let store = Store::new()?;
    let extra = format!("{hash}-dependency", hash = "b".repeat(32));
    fs::write(store.physical.join(&extra), b"dependency")?;
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .open(store.closure.join("store-paths"))?,
        "/nix/store/{extra}"
    )?;
    store.admit(true)?;
    store.admit(false)?;
    store.run(&[
        "pool",
        "set-retention",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "2",
        "--retain",
        "false",
    ])?;
    let first = store
        .pool
        .join("domains/usr-home-runtime-store/generations/1/manifest.json");
    let second = store
        .pool
        .join("domains/usr-home-runtime-store/generations/2/manifest.json");
    let original = read(&first)?;
    let original_second = fs::read(&second)?;
    let map = std::path::PathBuf::from(original["store"]["canonical_blob_map"].as_str().unwrap());
    let original_map = fs::read(&map)?;
    let map_permissions = fs::metadata(&map)?.permissions();
    fs::set_permissions(&map, fs::Permissions::from_mode(0o644))?;
    let object = store.system.rsplit('/').next().unwrap();
    let metadata = store.pool.join(format!("objects/metadata/{object}.json"));
    let original_metadata = fs::read(&metadata)?;
    let root = store
        .pool
        .join("root-artifacts")
        .join(original["root"]["artifact"]["sha256"].as_str().unwrap());

    for defect in [
        "missing-paths",
        "wrong-paths-type",
        "empty-paths",
        "shortened-closure",
        "wrong-view",
        "missing-root",
        "missing-artifact",
        "invalid-root",
        "missing-map-extent",
    ] {
        let mut damaged = original.clone();
        match defect {
            "missing-paths" => {
                damaged["store"].as_object_mut().unwrap().remove("paths");
            }
            "wrong-paths-type" => damaged["store"]["paths"] = json!(false),
            "empty-paths" => damaged["store"]["paths"] = json!([]),
            "shortened-closure" => {
                damaged["store"]["paths"] = json!([store.system]);
                damaged["store"]["object_count"] = json!(1);
            }
            "wrong-view" => {
                damaged["store"]["canonical_blob_map"] = json!(
                    store
                        .pool
                        .join("views/by-closure/wrong/store.blob-map.json")
                )
            }
            "missing-root" => {
                damaged.as_object_mut().unwrap().remove("root");
            }
            "missing-artifact" => {
                damaged["root"].as_object_mut().unwrap().remove("artifact");
            }
            "invalid-root" => damaged["root"]["artifact"] = json!({"sha256":"invalid"}),
            "missing-map-extent" => {
                let mut value: Value = serde_json::from_slice(&original_map)?;
                value["extents"].as_array_mut().unwrap().remove(0);
                fs::write(&map, serde_json::to_vec(&value)?)?;
            }
            _ => unreachable!(),
        }
        fs::write(&first, serde_json::to_vec(&damaged)?)?;
        for _ in 0..2 {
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
            assert!(!output.status.success(), "GC accepted {defect}");
            assert_eq!(
                fs::read(&second)?,
                original_second,
                "GC deleted unrelated generation after {defect}"
            );
            assert_eq!(fs::read(&metadata)?, original_metadata);
            assert!(root.join("root.img").is_file());
        }
        fs::write(&map, &original_map)?;
    }
    fs::write(&first, serde_json::to_vec(&original)?)?;
    fs::set_permissions(&map, map_permissions)?;
    store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(!second.exists());
    assert_eq!(fs::read(&metadata)?, original_metadata);
    assert!(root.join("root.img").is_file());
    Ok(())
}

/// Corrupted active physical pins refuse cleanup; their original segment remains intact.
#[test]
fn gc_refuses_invalid_physical_pins_before_any_deletion() -> Result<()> {
    let store = Store::new()?;
    store.admit(true)?;
    let inactive = store.admit(false)?;
    store.run(&[
        "pool",
        "mark-running",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "1",
        "--volume",
        "store-data",
    ])?;
    let path = store
        .pool
        .join("running/usr-home-runtime-store/1/store-data.json");
    let original = read(&path)?;
    let segment = original["physical_references"][0]["segment_id"]
        .as_str()
        .unwrap();
    let blob = store.pool.join(format!("objects/segments/{segment}.blob"));
    let original_bytes = fs::read(&blob)?;
    for defect in [
        "missing-length",
        "zero-length",
        "overflow",
        "truncated-segment",
        "empty-pins",
        "invalid-segment",
    ] {
        let mut damaged = original.clone();
        match defect {
            "missing-length" => {
                damaged["physical_references"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("length");
            }
            "zero-length" => damaged["physical_references"][0]["length"] = json!(0),
            "overflow" => damaged["physical_references"][0]["offset"] = json!(u64::MAX),
            "truncated-segment" => {
                damaged["physical_references"][0]["length"] = json!(original_bytes.len() as u64 + 1)
            }
            "empty-pins" => damaged["physical_references"] = json!([]),
            "invalid-segment" => {
                damaged["physical_references"][0]["segment_id"] = json!("../outside")
            }
            _ => unreachable!(),
        }
        fs::write(&path, serde_json::to_vec(&damaged)?)?;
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
        assert!(!output.status.success(), "GC accepted {defect}");
        assert_eq!(fs::read(&blob)?, original_bytes);
    }
    fs::write(&path, serde_json::to_vec(&original)?)?;
    // A valid range belonging to a different object must not resolve this logical requirement.
    // Conflicting current locations are also rejected rather than selecting the first record.
    let name = store.system.rsplit('/').next().unwrap();
    let location_path = store
        .pool
        .join(format!("objects/blob-metadata/{name}.json"));
    let location = read(&location_path)?;
    for defect in [
        "missing-entry",
        "wrong-entry",
        "schema",
        "two-current",
        "no-current",
    ] {
        let mut damaged = location.clone();
        match defect {
            "missing-entry" => {
                damaged.as_object_mut().unwrap().remove("entry");
            }
            "wrong-entry" => damaged["entry"] = json!("other-object"),
            "schema" => damaged["schema"] = json!("unknown-location"),
            "two-current" => damaged["locations"]
                .as_array_mut()
                .unwrap()
                .push(location["locations"][0].clone()),
            "no-current" => damaged["locations"][0]["status"] = json!("retired"),
            _ => unreachable!(),
        }
        fs::write(&location_path, serde_json::to_vec(&damaged)?)?;
        let before = crate::storage_integrity::snapshot(&store.pool)?;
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
            "GC accepted canonical location defect: {defect}"
        );
        assert_eq!(crate::storage_integrity::snapshot(&store.pool)?, before);
        assert!(Path::new(inactive["manifest"].as_str().unwrap()).is_file());
    }
    fs::write(&location_path, serde_json::to_vec(&location)?)?;
    store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert_eq!(fs::read(&blob)?, original_bytes);
    Ok(())
}

/// Interrupted admissions keep their objects without a generation manifest; malformed owners refuse GC.
#[test]
fn gc_traces_pending_admission_objects_without_silently_omitting_bad_records() -> Result<()> {
    let store = Store::new()?;
    store.admit(true)?;
    let extra = format!("{hash}-pending", hash = "b".repeat(32));
    fs::write(store.physical.join(&extra), b"pending data")?;
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .open(store.closure.join("store-paths"))?,
        "/nix/store/{extra}"
    )?;
    let output = common::run(
        store
            .admission()
            .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", "object-after-metadata"),
        None,
    )?;
    assert!(!output.status.success());
    let metadata = store
        .pool
        .join(format!("objects/blob-metadata/{extra}.json"));
    let original = read(&metadata)?;
    for field in ["entry", "transaction", "schema"] {
        let mut damaged = original.clone();
        damaged.as_object_mut().unwrap().remove(field);
        fs::write(&metadata, serde_json::to_vec(&damaged)?)?;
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
            "GC ignored a pending object without {field}"
        );
        assert!(metadata.is_file());
    }
    fs::write(&metadata, serde_json::to_vec(&original)?)?;
    for _ in 0..2 {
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
            output.status.success(),
            "pending-object GC failed: {reply}",
            reply = String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(read(&metadata)?, original);
    }
    // The first admission can publish the shared terminator before any manifest
    // exists. No selected view is needed to keep that unfinished object's bytes.
    let initial = Store::new()?;
    let output = common::run(
        initial.admission().env(
            "AIRLOCK_CLOSURE_STORE_FAILPOINT",
            "generation-before-manifest",
        ),
        None,
    )?;
    assert!(!output.status.success());
    let terminator = initial.pool.join("objects/blob-metadata/.tar-eof.json");
    let original_terminator = fs::read(&terminator)?;
    let output = common::run(
        &mut initial.command(&[
            "pool",
            "gc",
            "--pool-root",
            initial.pool_text(),
            "--keep-generations",
            "0",
        ]),
        None,
    )?;
    assert!(
        output.status.success(),
        "initial-admission GC failed: {reply}",
        reply = String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(fs::read(&terminator)?, original_terminator);
    Ok(())
}
