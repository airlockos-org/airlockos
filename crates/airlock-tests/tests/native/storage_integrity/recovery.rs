use super::*;

/// In-progress object metadata stays protected until recovery aborts it; committed generations finalize without activation.
#[test]
fn recovery_distinguishes_active_objects_from_committed_unselected_generations() -> Result<()> {
    let store = Store::new()?;
    let failed = common::run(
        store
            .admission()
            .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", "object-after-metadata"),
        None,
    )?;
    assert!(!failed.status.success());
    let name = Path::new(&store.system)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    let gc = store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(!gc["active_transaction_ids"].as_array().unwrap().is_empty());
    assert!(
        !gc["removed_object_blobs"]
            .as_array()
            .unwrap()
            .contains(&json!(name))
    );
    store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
    assert!(
        store.run(&["pool", "status", "--pool-root", store.pool_text()])?["domains"]
            .get("usr-home-runtime-store")
            .is_none()
    );
    let gc = store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(
        gc["removed_object_blobs"]
            .as_array()
            .unwrap()
            .contains(&json!(name))
    );

    let store = Store::new()?;
    let failed = common::run(
        store.admission().args(["--activate", "false"]).env(
            "AIRLOCK_CLOSURE_STORE_FAILPOINT",
            "generation-after-tx-commit",
        ),
        None,
    )?;
    assert!(!failed.status.success());
    assert_eq!(
        read(
            store
                .pool
                .join("domains/usr-home-runtime-store/generations/1/manifest.json")
        )?["status"],
        "prepared"
    );
    let gc = store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(
        gc["in_progress_generations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["domain"] == "usr-home-runtime-store" && entry["generation"] == 1)
    );
    let recovered = store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
    assert_eq!(
        recovered["finalized_generations"].as_array().unwrap().len(),
        1
    );
    let status = store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    assert!(status["domains"]["usr-home-runtime-store"]["current"].is_null());
    assert_eq!(
        status["domains"]["usr-home-runtime-store"]["generations"][0]["generation"],
        1
    );
    Ok(())
}

/// Switching honors its atomic publication boundary; interrupted GC retains the selected generation.
#[test]
fn interrupted_switch_and_gc_preserve_the_last_published_selection() -> Result<()> {
    let store = Store::new()?;
    let first = store.admit(true)?;
    let selected_view = Path::new(first["canonical_metadata_image"].as_str().unwrap())
        .parent()
        .unwrap();
    let selected_root = store
        .pool
        .join("root-artifacts")
        .join(first["root_artifact"]["sha256"].as_str().unwrap());
    // Recovery may refresh physical segment-size diagnostics in the location map.
    // Its original extents, immutable index and object list must remain intact.
    let selected_map = selected_view.join("store.blob-map.json");
    let extents_before = read(&selected_map)?["extents"].clone();
    let mut view_before = snapshot(selected_view)?;
    view_before.remove(Path::new("store.blob-map.json"));
    let root_before = snapshot(&selected_root)?;
    let addition = format!("{hash}-new", hash = "b".repeat(32));
    fs::write(store.physical.join(&addition), "new data")?;
    let mut paths = fs::OpenOptions::new()
        .append(true)
        .open(store.closure.join("store-paths"))?;
    writeln!(paths, "/nix/store/{addition}")?;
    // The second generation has both an extra object and a different immutable boot disk.
    let mut root = fs::OpenOptions::new().write(true).open(&store.root)?;
    root.seek(SeekFrom::Start(2 * 65536))?;
    root.write_all(b"second boot disk")?;
    let second = store.admit(false)?;
    let stale_view = Path::new(second["canonical_metadata_image"].as_str().unwrap())
        .parent()
        .unwrap();
    let stale_root = store
        .pool
        .join("root-artifacts")
        .join(second["root_artifact"]["sha256"].as_str().unwrap());
    for (failure, selected, expected) in [
        ("switch-before-current-replace", "2", 1),
        ("switch-after-current-replace", "2", 2),
        ("switch-before-current-sync", "1", 1),
    ] {
        let output = common::run(
            store
                .command(&[
                    "pool",
                    "switch",
                    "--pool-root",
                    store.pool_text(),
                    "--domain",
                    "usr-home-runtime-store",
                    "--generation",
                    selected,
                ])
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!output.status.success());
        let reply: Value = serde_json::from_slice(&output.stdout)?;
        let error = reply["error"].as_str().context("generation switch error")?;
        assert!(error.contains(failure), "{error}");
        assert_eq!(
            error.contains("durability is unconfirmed"),
            failure == "switch-before-current-sync",
            "{error}"
        );
        assert_eq!(
            fs::read_link(store.pool.join("domains/usr-home-runtime-store/current"))?,
            PathBuf::from(format!("generations/{expected}")),
            "{failure}"
        );

        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
        assert_eq!(
            store.run(&["pool", "status", "--pool-root", store.pool_text()])?["domains"]["usr-home-runtime-store"]
                ["current"],
            expected
        );
    }
    // Retry the visible selection to establish durability before collecting generation 2.
    store.run(&[
        "pool",
        "rollback",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "1",
    ])?;
    for failure in [
        "gc-before-logical-delete",
        "gc-after-object-metadata-remove",
        "gc-after-view-delete",
        "gc-after-root-delete",
    ] {
        let output = common::run(
            store
                .command(&[
                    "pool",
                    "gc",
                    "--pool-root",
                    store.pool_text(),
                    "--keep-generations",
                    "0",
                ])
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(
            !output.status.success(),
            "missing logical deletion boundary: {failure}"
        );
        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
        let mut observed_view = snapshot(selected_view)?;
        observed_view.remove(Path::new("store.blob-map.json"));
        assert_eq!(observed_view, view_before);
        assert_eq!(read(&selected_map)?["extents"], extents_before);
        assert_eq!(snapshot(&selected_root)?, root_before);
        if failure == "gc-before-logical-delete" {
            assert!(stale_view.is_dir());
            assert!(stale_root.is_dir());
            // Model interrupted recursive removal: orphan directories need not remain complete.
            fs::remove_file(stale_view.join("manifest.json"))?;
            fs::remove_file(stale_root.join("root.img"))?;
        }
        if failure == "gc-after-view-delete" {
            assert!(!stale_view.exists());
        }
        if failure == "gc-after-root-delete" {
            assert!(!stale_root.exists());
        }
    }
    let status = store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    assert_eq!(status["domains"]["usr-home-runtime-store"]["current"], 1);
    assert_eq!(
        status["domains"]["usr-home-runtime-store"]["generations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // Repeated recovery also preserves an exact machine-journal pin with no live VM reference.
    assert_eq!(store.admit(false)?["generation"], 3);
    assert_eq!(store.admit(false)?["generation"], 4);
    let args = [
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
        "--protect-generation",
        "usr-home-runtime-store:3",
    ];
    let interrupted = common::run(
        store.command(&args).env(
            "AIRLOCK_CLOSURE_STORE_FAILPOINT",
            "gc-after-generation-remove",
        ),
        None,
    )?;
    assert!(!interrupted.status.success());
    for _ in 0..2 {
        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
        let gc = store.run(&args)?;
        let retained = gc["retained_generations"].as_array().unwrap();
        assert!(retained.contains(&json!({"domain":"usr-home-runtime-store","generation":1})));
        assert!(retained.contains(&json!({"domain":"usr-home-runtime-store","generation":3})));
        assert_eq!(retained.len(), 2);
    }
    Ok(())
}

/// Invalid orphan targets refuse collection before even an unrelated generation is forgotten.
#[test]
fn logical_cleanup_preflights_every_target_before_destructive_effects() -> Result<()> {
    let store = Store::new()?;
    store.admit(true)?;
    let inactive = store.admit(false)?;
    let outside = store.temporary.path().join("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("keep"), b"preserve")?;
    for (kind, target) in [
        ("directory", store.pool.join("objects/metadata/orphan.json")),
        ("file", store.pool.join("views/by-closure/orphan")),
        ("symlink", store.pool.join("root-artifacts/orphan")),
    ] {
        match kind {
            "directory" => fs::create_dir(&target)?,
            "file" => fs::write(&target, b"not a view")?,
            "symlink" => symlink(&outside, &target)?,
            _ => unreachable!(),
        }
        let before = snapshot(&store.pool)?;
        let failed = common::run(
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
            !failed.status.success(),
            "accepted invalid logical target: {target:?}"
        );
        assert_eq!(snapshot(&store.pool)?, before);
        assert!(Path::new(inactive["manifest"].as_str().unwrap()).is_file());
        assert_eq!(fs::read(outside.join("keep"))?, b"preserve");
        if kind == "directory" {
            fs::remove_dir(&target)?;
        } else {
            fs::remove_file(&target)?;
        }
    }
    store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(!Path::new(inactive["manifest"].as_str().unwrap()).exists());
    Ok(())
}
