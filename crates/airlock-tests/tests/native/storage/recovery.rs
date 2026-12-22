use super::*;

/// Every publication failpoint recovers without selecting a partially committed generation.
#[test]
fn interrupted_admissions_preserve_the_selected_committed_view() -> Result<()> {
    for failure in [
        "generation-after-reservation",
        "admit-after-tx-create",
        "segment-after-accounting",
        "object-after-append",
        "generation-before-manifest",
        "generation-after-manifest",
        "generation-after-tx-commit",
        "generation-after-manifest-commit",
        "switch-before-current-replace",
    ] {
        let store = Store::new()?;
        store.admit(true)?;
        let addition = format!("{hash}-addition", hash = "b".repeat(32));
        fs::write(store.physical.join(&addition), b"new object")?;
        writeln!(
            fs::OpenOptions::new()
                .append(true)
                .open(store.closure.join("store-paths"))?,
            "/nix/store/{addition}"
        )?;
        let output = common::run(
            store
                .admission()
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!output.status.success(), "{failure}");

        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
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
            true,
            "{failure}"
        );
        for manifest in manifests(&store)? {
            let manifest = read(manifest)?;
            assert_eq!(manifest["status"], "committed", "{failure}");
            let transaction = manifest["transaction"].as_str().unwrap();
            assert_eq!(
                read(store.pool.join(format!("transactions/{transaction}.json")))?["status"],
                "committed"
            );
        }
    }
    Ok(())
}

/// Unowned directories and missing or mismatched committed records cannot
/// authorize deletion or partial cancellation elsewhere in the pool.
#[test]
fn ambiguous_publication_evidence_stops_recovery_before_mutation() -> Result<()> {
    let store = Store::new()?;
    store.admit(false)?;
    let domain = store.pool.join("domains/usr-home-runtime-store");
    let path = domain.join("generations/1/manifest.json");
    let first = fs::read(&path)?;
    let output = common::run(
        store.admission().env(
            "AIRLOCK_CLOSURE_STORE_FAILPOINT",
            "generation-after-manifest",
        ),
        None,
    )?;
    assert!(!output.status.success());
    let prepared = domain.join("generations/2/manifest.json");
    let value = read(&prepared)?;
    let id = value["transaction"]
        .as_str()
        .context("missing transaction")?;
    let journal = store.pool.join(format!("transactions/{id}.json"));
    let pending = fs::read(&journal)?;
    let recover = ["pool", "recover", "--pool-root", store.pool_text()];
    let reject = || -> Result<()> {
        assert!(
            !common::run(&mut store.command(&recover), None)?
                .status
                .success()
        );
        assert_eq!(fs::read(&journal)?, pending);
        assert_eq!(read(&prepared)?, value);
        Ok(())
    };
    fs::remove_file(&path)?;
    reject()?;
    assert!(domain.join("generations/1").is_dir());
    fs::copy(&prepared, &path)?;
    reject()?;
    fs::write(&path, first)?;
    let orphan = domain.join("generations/3");
    fs::create_dir(&orphan)?;
    reject()?;
    fs::remove_dir(&orphan)?;
    std::os::unix::fs::symlink("generations/2", domain.join("current"))?;
    reject()?;
    fs::remove_file(domain.join("current"))?;
    let output = common::run(
        store
            .command(&recover)
            .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", "generation-after-abort"),
        None,
    )?;
    assert!(!output.status.success());
    assert_eq!(read(&journal)?["status"], "aborted");
    assert!(prepared.exists());
    store.run(&recover)?;
    assert!(!prepared.exists());
    assert_eq!(store.admit(false)?["generation"], 3);
    Ok(())
}

/// An interrupted append can target a segment owned by an older committed
/// transaction. Recovery must protect the published prefix and never reuse the tail.
#[test]
fn interrupted_segment_writes_preserve_published_bytes_and_recover_once() -> Result<()> {
    for failure in [
        "segment-after-padding",
        "segment-after-data",
        "segment-after-readonly",
        "segment-after-seal-record",
    ] {
        let store = Store::new()?;
        store.admit(true)?;
        let pointer = store.pool.join("objects/current-segment");
        let id = fs::read_to_string(&pointer)?.trim().to_owned();
        let stem = store.pool.join("objects/segments").join(&id);
        let blob = stem.with_extension("blob");
        let header = stem.with_extension("json");
        let original = fs::read(&blob)?;
        let before = read(&header)?;
        let addition = format!("{hash}-addition", hash = "b".repeat(32));
        fs::write(store.physical.join(&addition), b"new bytes")?;
        writeln!(
            fs::OpenOptions::new()
                .append(true)
                .open(store.closure.join("store-paths"))?,
            "/nix/store/{addition}"
        )?;
        let mut command = store.admission();
        if matches!(
            failure,
            "segment-after-readonly" | "segment-after-seal-record"
        ) {
            // A change of capacity forces a seal before replacement allocation.
            command.args(["--segment-target-bytes", "1048576"]);
        }
        let output = common::run(
            command.env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!output.status.success(), "{failure}");
        let interrupted = fs::read(&blob)?;
        assert!(interrupted.starts_with(&original));
        let tail = interrupted.len() - original.len();
        if matches!(failure, "segment-after-padding" | "segment-after-data") {
            assert!(tail > 0, "{failure}");
        }
        let recover = || store.run(&["pool", "recover", "--pool-root", store.pool_text()]);
        let repaired = recover()?;
        if tail > 0 {
            assert_eq!(repaired["unpublished_segment_bytes"][&id], tail);
            assert_eq!(repaired["sealed_interrupted_segments"], json!([id]));
        }
        let after = read(&header)?;
        assert_eq!(after["sealed"], true, "{failure}");
        assert_eq!(after["objects"], before["objects"]);
        assert_eq!(after["used_bytes"], original.len());
        assert_eq!(after["unpublished_bytes"], tail);
        assert!(!pointer.exists());
        let retry = recover()?;
        assert_eq!(retry["unpublished_segment_bytes"], json!({}));
        assert_eq!(retry["sealed_interrupted_segments"], json!([]));
        assert_eq!(read(&header)?, after);
        store.admit(true)?;
        assert_ne!(fs::read_to_string(&pointer)?.trim(), id);
        assert_eq!(fs::read(&blob)?, interrupted, "{failure}");
    }
    Ok(())
}

/// Interrupted segment promotion cannot publish a generation or strand permanently protected bytes.
#[test]
fn interrupted_received_segments_recover_without_activation() -> Result<()> {
    for failure in [
        "generation-after-reservation",
        "segment-after-reservation",
        "segment-after-create",
        "segment-before-group-accounting",
        "artifact-after-segment-publish",
        "object-after-metadata",
        "artifact-before-generation-commit",
        "generation-after-manifest",
    ] {
        let store = Store::new()?;
        let output = common::run(
            store
                .receiver()
                .env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            Some(store.artifact()?),
        )?;
        assert!(!output.status.success(), "{failure}");
        assert!(manifests(&store)?.is_empty(), "{failure}");
        store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
        assert!(manifests(&store)?.is_empty());
        store.run(&[
            "pool",
            "gc",
            "--pool-root",
            store.pool_text(),
            "--keep-generations",
            "0",
        ])?;
        assert_eq!(
            fs::read_dir(store.pool.join("objects/segments"))?.count(),
            0
        );
        let receipt = common::json(&mut store.receiver(), Some(store.artifact()?))?;
        assert_eq!(receipt["status"], "passed");
        assert_eq!(receipt["activated"], false);
    }
    Ok(())
}

/// Once the journal commits, receiver error cleanup must leave recovery enough to finish.
#[test]
fn received_generation_survives_interruption_after_journal_commit() -> Result<()> {
    let store = Store::new()?;
    let output = common::run(
        store.receiver().env(
            "AIRLOCK_CLOSURE_STORE_FAILPOINT",
            "generation-after-tx-commit",
        ),
        Some(store.artifact()?),
    )?;
    assert!(!output.status.success());
    let paths = manifests(&store)?;
    let [path] = paths.as_slice() else {
        anyhow::bail!("the committed transaction must retain exactly one manifest");
    };
    let pending = read(path)?;
    assert_eq!(pending["status"], "prepared");
    let transaction = pending["transaction"]
        .as_str()
        .context("missing transaction")?;
    let journal = read(store.pool.join(format!("transactions/{transaction}.json")))?;
    assert_eq!(journal["status"], "committed");
    assert_eq!(journal["activated"], false);

    store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
    let committed = read(path)?;
    assert_eq!(committed["status"], "committed");
    assert_eq!(committed["transaction"], transaction);
    assert_eq!(committed["retention"]["retain"], true);
    assert_eq!(
        store.run(&[
            "pool",
            "describe-generation",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            "1",
        ])?["selected"],
        false
    );
    Ok(())
}

/// A transfer into an active local pool shares object placements and reserves
/// its own generation without changing the independently selected predecessor.
#[test]
fn local_and_received_generations_share_publication_and_reuse() -> Result<()> {
    let store = Store::new()?;
    let local = store.admit(true)?;
    let received = common::json(&mut store.receiver(), Some(store.artifact()?))?;
    assert_eq!(received["generation"], 2);
    assert_eq!(received["previous_generation"], local["generation"]);
    assert_eq!(received["current_generation"], local["generation"]);
    assert_eq!(received["activated"], false);
    assert_eq!(received["retained"], true);
    assert_eq!(received["objects_admitted"], 0);
    assert_eq!(received["objects_reused"], 1);

    let domain = store.pool.join("domains/usr-home-runtime-store");
    for (number, active) in [(1, true), (2, false)] {
        let manifest = read(domain.join(format!("generations/{number}/manifest.json")))?;
        let id = manifest["transaction"]
            .as_str()
            .context("missing transaction")?;
        let journal = read(store.pool.join(format!("transactions/{id}.json")))?;
        assert_eq!(journal["generation"], number);
        assert_eq!(journal["status"], "committed");
        assert_eq!(journal["activation_requested"], active);
        assert_eq!(journal["activated"], active);
    }
    store.run(&["pool", "recover", "--pool-root", store.pool_text()])?;
    assert_eq!(
        fs::read_link(domain.join("current"))?,
        Path::new("generations/1")
    );
    Ok(())
}

/// Recovery preserves a damaged selected generation for explicit repair.
#[test]
fn damaged_selected_generation_is_kept() -> Result<()> {
    let store = Store::new()?;
    let receipt = store.admit(true)?;
    let path = Path::new(receipt["manifest"].as_str().unwrap());
    let mut manifest = read(path)?;
    manifest["schema"] = json!("damaged");
    fs::write(path, serde_json::to_vec(&manifest)?)?;
    assert!(
        !common::run(
            &mut store.command(&["pool", "recover", "--pool-root", store.pool_text()]),
            None
        )?
        .status
        .success()
    );
    assert_eq!(read(path)?["schema"], "damaged");
    assert!(
        store
            .pool
            .join("domains/usr-home-runtime-store/current")
            .is_symlink()
    );
    Ok(())
}

/// Damaged current pointers stop recovery without deleting retained manifests.
#[test]
fn bad_current_pointer_stops_recovery() -> Result<()> {
    for target in [
        None,
        Some("../elsewhere/1"),
        Some("/elsewhere/generations/1"),
        Some("generations/0"),
    ] {
        let store = Store::new()?;
        let receipt = store.admit(true)?;
        let pointer = store.pool.join("domains/usr-home-runtime-store/current");
        fs::remove_file(&pointer)?;
        if let Some(target) = target {
            std::os::unix::fs::symlink(target, pointer)?;
        } else {
            fs::write(pointer, b"damaged pointer")?;
        }
        assert!(
            !common::run(
                &mut store.command(&["pool", "recover", "--pool-root", store.pool_text()]),
                None
            )?
            .status
            .success()
        );
        assert!(Path::new(receipt["manifest"].as_str().unwrap()).exists());
    }
    Ok(())
}
