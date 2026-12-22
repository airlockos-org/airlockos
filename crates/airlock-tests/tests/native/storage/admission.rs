use super::*;

/// Read the generation's account across actual pool objects after discarding the build tree.
#[test]
fn admitted_guest_account_uses_only_its_closure() -> Result<()> {
    use std::os::unix::fs::symlink;
    for legacy in [false, true] {
        let store = Store::new()?;
        let package = store
            .physical
            .join(store.system.rsplit('/').next().unwrap());
        let name = format!("{hash}-account", hash = "b".repeat(32));
        let target = format!("/nix/store/{name}");
        if legacy {
            fs::create_dir_all(package.join("etc/qubes/rpc-config"))?;
            symlink(&target, package.join("etc/qubes/rpc-config/qubes.StartApp"))?;
        } else {
            symlink(&target, package.join("airlock-primary-user"))?;
        }
        fs::write(
            store.physical.join(name),
            if legacy {
                "force-user='alice'\n"
            } else {
                "alice"
            },
        )?;
        let args = |generation| {
            [
                "pool",
                "guest-account",
                "--pool-root",
                store.pool_text(),
                "--domain",
                "usr-home-runtime-store",
                "--generation",
                generation,
                "--system",
                store.system.as_str(),
            ]
        };
        store.admit(false)?;
        let rejected = store.command(&args("1")).output()?;
        assert!(!rejected.status.success());
        let failure: Value = serde_json::from_slice(&rejected.stdout)?;
        assert!(
            failure["error"]
                .as_str()
                .is_some_and(|e| e.contains("outside the guest closure")),
            "{failure}"
        );
        fs::write(
            store.closure.join("store-paths"),
            format!("{system}\n{target}\n", system = store.system),
        )?;
        store.admit(false)?;
        fs::remove_dir_all(&store.physical)?;
        assert_eq!(store.run(&args("2"))?, "alice");
    }
    Ok(())
}

/// Running references retain bytes until explicitly cleared; generation numbers remain monotonic.
#[test]
fn admission_selection_running_pins_and_gc() -> Result<()> {
    let store = Store::new()?;
    let first = store.admit(true)?;
    let second = store.admit(false)?;
    assert_eq!(
        (first["generation"].as_u64(), second["generation"].as_u64()),
        (Some(1), Some(2))
    );
    assert_eq!(first["objects_admitted"], 1);
    assert_eq!(second["objects_reused"], 1);
    assert_eq!(
        store.run(&[
            "pool",
            "describe-generation",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            "1"
        ])?["selected"],
        true
    );

    let running_receipt = store.run(&[
        "pool",
        "mark-running",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "2",
        "--volume",
        "store-data",
    ])?;
    assert_eq!(running_receipt["status"], "running");
    assert!(running_receipt["manifest"].is_string());
    assert!(running_receipt.get("removed").is_none());
    let collected = store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(
        collected["retained_generations"]
            .as_array()
            .unwrap()
            .contains(&json!({"domain":"usr-home-runtime-store","generation":2}))
    );
    // A stale logical running reference keeps its physical pins until explicit release.
    let manifest = store
        .pool
        .join("domains/usr-home-runtime-store/generations/2/manifest.json");
    let saved = fs::read(&manifest)?;
    let running = store
        .pool
        .join("running/usr-home-runtime-store/2/store-data.json");
    let physical_pin = fs::read(&running)?;
    fs::remove_file(&manifest)?;
    assert_eq!(
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0"
        ])?["stale_running_refs"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(fs::read(&running)?, physical_pin);
    fs::write(&manifest, saved)?;
    let clear_receipt = store.run(&[
        "pool",
        "clear-running",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "2",
        "--volume",
        "store-data",
    ])?;
    assert_eq!(clear_receipt["status"], "cleared");
    assert_eq!(clear_receipt["removed"], true);
    assert!(clear_receipt.get("manifest").is_none());
    // Original journal pins protect a generation after it is neither selected nor running.
    for _ in 0..2 {
        let kept = store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0",
            "--protect-generation",
            "usr-home-runtime-store:2",
        ])?;
        assert!(kept["removed_generations"].as_array().unwrap().is_empty());
        assert!(
            kept["retained_generations"]
                .as_array()
                .unwrap()
                .contains(&json!({"domain":"usr-home-runtime-store","generation":2}))
        );
    }
    let source = format!("usr-home-runtime-store:{system}", system = store.system);
    assert!(
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0",
            "--protect-system",
            &source
        ])?["removed_generations"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // A lost or malformed exact pin aborts before deleting even an otherwise reclaimable generation.
    let before = manifests(&store)?;
    for pin in [
        "usr-home-runtime-store:99",
        "other-runtime-store:2",
        "../escape:2",
        "usr-home-runtime-store:0",
    ] {
        let output = common::run(
            &mut store.command(&[
                "pool",
                "gc",
                "--pool-root",
                store.pool_text(),
                "--keep-generations",
                "0",
                "--protect-generation",
                pin,
            ]),
            None,
        )?;
        assert!(!output.status.success(), "{pin}");
        assert_eq!(manifests(&store)?, before);
    }
    assert_eq!(
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0"
        ])?["removed_generations"],
        json!([{"domain":"usr-home-runtime-store","generation":2}])
    );
    store.run(&[
        "pool",
        "retire-generation",
        "--pool-root",
        store.pool_text(),
        "--domain",
        "usr-home-runtime-store",
        "--generation",
        "1",
    ])?;
    assert_eq!(
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0"
        ])?["removed_root_artifacts"],
        json!([first["root_artifact"]["sha256"]])
    );
    assert!(store.admit(true)?["generation"].as_u64().unwrap() > 1);
    Ok(())
}

/// A committed journal alone cannot attest activation. Recovery observes the
/// pointer left by the interruption and never retries an unobserved switch.
#[test]
fn activation_requires_a_confirmed_selection() -> Result<()> {
    for (failure, selected) in [
        ("generation-after-tx-commit", false),
        ("generation-after-manifest-commit", false),
        ("switch-before-current-replace", false),
        ("switch-before-current-sync", true),
        ("switch-after-current-replace", true),
        ("generation-before-activation-confirmation", true),
    ] {
        let store = Store::new()?;
        store.admit(true)?;
        let domain = store.pool.join("domains/usr-home-runtime-store");
        let output = common::run(
            store
                .admission()
                .args(["--activate", "true"])
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!output.status.success(), "{failure}");
        let manifest = read(domain.join("generations/2/manifest.json"))?;
        let id = manifest["transaction"]
            .as_str()
            .context("missing transaction")?;
        let journal = store.pool.join(format!("transactions/{id}.json"));
        let pending = read(&journal)?;
        assert_eq!(pending["status"], "committed");
        assert_eq!(pending["activation_requested"], true);
        assert!(pending.get("activated").is_none());
        let link = domain.join("current");
        let target = fs::read_link(&link)?;
        assert_eq!(target == Path::new("generations/2"), selected, "{failure}");
        let recover = ["pool", "recover", "--pool-root", store.pool_text()];
        if failure == "generation-after-tx-commit" {
            let interrupted = common::run(
                store.command(&recover).env(
                    "AIRLOCK_CLOSURE_STORE_FAILPOINT",
                    "generation-after-recovery-finalize",
                ),
                None,
            )?;
            assert!(!interrupted.status.success());
            assert_eq!(read(&journal)?, pending);
        }
        store.run(&recover)?;
        assert_eq!(fs::read_link(&link)?, target);
        let confirmed = read(&journal)?;
        assert_eq!(confirmed["activated"], selected, "{failure}");
        assert_eq!(
            read(domain.join("generations/2/manifest.json"))?["status"],
            "committed"
        );
        store.admit(true)?;
        store.run(&recover)?;
        assert_eq!(read(&journal)?, confirmed);
        assert_eq!(fs::read_link(&link)?, Path::new("generations/3"));
    }
    Ok(())
}

/// Provenance changes require a new review generation even when bytes can be reused.
#[test]
fn changed_provenance_gets_a_new_generation() -> Result<()> {
    let store = Store::new()?;
    let first = common::json(&mut store.sender()?, None)?;
    let command = store.sender()?;
    let mut args: Vec<_> = command.get_args().map(|arg| arg.to_owned()).collect();
    for (flag, value) in [
        ("--source-revision", "c".repeat(40)),
        ("--lock-hash", "d".repeat(64)),
    ] {
        let index = args.iter().position(|arg| arg == flag).unwrap();
        args[index + 1] = value.into();
    }
    let mut command = Command::new(&store.cli);
    store
        .environment(&mut command)
        .args(args)
        .arg("--reuse-generation")
        .env("AIRLOCK_TEST_RECEIVER", &store.service)
        .env("AIRLOCK_TEST_POOL", &store.pool);
    let second = common::json(&mut command, None)?;
    assert!(second["generation"].as_u64() > first["generation"].as_u64());
    assert_eq!(second["source_revision"], "c".repeat(40));
    assert_eq!(second["lock_hash"], "d".repeat(64));
    assert_eq!(second["objects_transferred"], 0);
    Ok(())
}

/// A sender accepts only a receipt tied to its exact review identity.
#[test]
fn unrelated_receipts_are_rejected() -> Result<()> {
    for (field, value) in [
        ("schema", json!("unrelated")),
        ("generation", json!(0)),
        ("source_revision", json!("c".repeat(40))),
        ("lock_hash", json!("d".repeat(64))),
    ] {
        let store = Store::new()?;
        let mut receipt = json!({
            "schema": "airlock.closure-store.admission.v1",
            "generation": 1,
            "status": "passed",
            "domain": "usr-home",
            "system": store.system,
            "activated": false,
            "retained": true,
            "root_source": store.root,
            "kernel_name": "",
            "source_revision": "a".repeat(40),
            "lock_hash": "b".repeat(64),
            "generation_reused": true
        });
        receipt[field] = value;
        let peer = common::peer_link(store.temporary.path(), "receipt-peer")?;
        let output = common::run(
            store
                .artifact_command("send")
                .arg("--qrexec-client")
                .arg(peer)
                .arg("--reuse-generation")
                .env("AIRLOCK_TEST_RECEIPT", receipt.to_string()),
            None,
        )?;
        assert!(!output.status.success(), "{field}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid pool admission receipt"),
            "{field}"
        );
    }
    Ok(())
}

/// A complete-looking cache entry cannot redefine the closure or become its own new baseline.
#[test]
fn cached_view_reuse_checks_original_metadata_and_order() -> Result<()> {
    for file in ["store.erofs", "object-refs", "store.blob-map.json"] {
        let store = Store::new()?;
        let first = store.admit(true)?;
        let original = manifests(&store)?;
        let image = Path::new(first["canonical_metadata_image"].as_str().unwrap());
        let target = image.with_file_name(file);
        let bytes = if file == "store.blob-map.json" {
            let mut map = read(&target)?;
            map["extents"].as_array_mut().unwrap().reverse();
            serde_json::to_vec(&map)?
        } else {
            b"substituted\n".to_vec()
        };
        fs::remove_file(&target)?;
        fs::write(&target, bytes)?;
        let result = common::run(&mut store.admission(), None)?;
        assert!(!result.status.success(), "{file}");
        let reply: Value = serde_json::from_slice(&result.stdout)?;
        let error = reply["error"]
            .as_str()
            .context("view verification failure")?;
        let expected = match file {
            "store.erofs" => "retained view checksum mismatch",
            "object-refs" => "view object references differ",
            _ => "view extent order or trailer differs",
        };
        assert!(error.contains(expected), "{error}");
        assert_eq!(manifests(&store)?, original);
    }
    Ok(())
}

/// A missing blob map blocks running pins. Repair must sync the image before restoring the map.
#[test]
fn missing_map_cannot_create_an_empty_pin() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let store = Store::new()?;
    let receipt = store.admit(true)?;
    let map = Path::new(receipt["canonical_blob_map"].as_str().unwrap());
    let image = Path::new(receipt["canonical_metadata_image"].as_str().unwrap());
    let original = fs::File::open(image)?;
    fs::remove_file(map)?;
    let output = common::run(
        &mut store.command(&[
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
        ]),
        None,
    )?;
    assert!(!output.status.success());
    assert_eq!(fs::read_dir(store.pool.join("running"))?.count(), 0);

    for (failure, published) in [
        ("view-after-metadata-build", false),
        ("view-before-metadata-directory-sync", true),
    ] {
        let output = common::run(
            store
                .admission()
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!output.status.success());
        let reply: Value = serde_json::from_slice(&output.stdout)?;
        let error = reply["error"].as_str().context("image publication error")?;
        assert!(error.contains(failure), "{error}");
        assert_eq!(
            error.contains("durability is unconfirmed"),
            published,
            "{error}"
        );
        assert_eq!(
            fs::metadata(image)?.ino() != original.metadata()?.ino(),
            published
        );
        assert!(!map.exists());
        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
    }

    let repaired = store.admit(false)?;
    assert_eq!(
        repaired["canonical_metadata_image"],
        receipt["canonical_metadata_image"]
    );
    assert!(map.is_file());
    Ok(())
}

/// Committed transaction IDs and ownership must match their generation manifest.
#[test]
fn transaction_must_belong_to_its_generation() -> Result<()> {
    for (field, value) in [
        ("domain", json!("other")),
        ("generation", json!(99)),
        ("id", json!("other")),
    ] {
        let store = Store::new()?;
        let receipt = store.admit(true)?;
        let manifest = read(receipt["manifest"].as_str().unwrap())?;
        let transaction = manifest["transaction"].as_str().unwrap();
        let path = store.pool.join(format!("transactions/{transaction}.json"));
        let mut tx = read(&path)?;
        tx[field] = value;
        fs::write(path, serde_json::to_vec(&tx)?)?;

        let output = common::run(
            &mut store.command(&[
                "pool",
                "load-generation",
                "--pool-root",
                store.pool_text(),
                "--domain",
                "usr-home-runtime-store",
                "--generation",
                "1",
            ]),
            None,
        )?;
        assert!(!output.status.success(), "{field}");
    }
    Ok(())
}

/// Garbage collection and recovery cannot reuse a discarded generation number.
#[test]
fn discarded_generation_numbers_are_never_reissued() -> Result<()> {
    for cleanup in ["gc", "recover"] {
        let store = Store::new()?;
        store.admit(true)?;
        if cleanup == "gc" {
            assert_eq!(store.admit(false)?["generation"], 2);
        } else {
            assert!(
                !common::run(
                    store
                        .admission()
                        .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", "admit-after-tx-create"),
                    None
                )?
                .status
                .success()
            );
        }
        store.run(
            &[
                "pool",
                cleanup,
                "--pool-root",
                store.pool_text(),
                "--keep-generations",
                "0",
            ]
            .into_iter()
            .take(if cleanup == "gc" { 6 } else { 4 })
            .collect::<Vec<_>>(),
        )?;
        assert!(
            !store
                .pool
                .join("domains/usr-home-runtime-store/generations/2")
                .exists()
        );
        assert!(store.admit(true)?["generation"].as_u64().unwrap() > 2);
    }
    Ok(())
}
