use super::*;

/// Rewrite an actual produced archive so corruption cases exercise the real admission stream parser.
fn archive(
    payload: Vec<u8>,
    mutate: impl FnOnce(&mut BTreeMap<String, Vec<u8>>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut contents = BTreeMap::new();
    for entry in tar::Archive::new(payload.as_slice()).entries()? {
        let mut entry = entry?;
        let name = entry.path()?.to_str().unwrap().to_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        contents.insert(name, bytes);
    }
    mutate(&mut contents)?;
    let mut result = tar::Builder::new(Vec::new());
    for (name, bytes) in contents {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o444);
        header.set_cksum();
        result.append_data(&mut header, name, bytes.as_slice())?;
    }
    Ok(result.into_inner()?)
}

/// Invalid object identity, provenance or bounds cannot replace even an already committed generation.
#[test]
fn artifact_manifest_rejection_preserves_existing_generations() -> Result<()> {
    for damage in [
        "domain",
        "system",
        "revision",
        "lock",
        "count",
        "references",
        "duplicate",
        "entry",
        "fragment",
        "tree",
        "nar-size",
        "nar-hash",
    ] {
        let store = Store::new()?;
        let prior = store.admit(true)?;
        let before = manifests(&store.pool.join("domains"))?;
        let payload = archive(store.artifact()?, |members| {
            let mut manifest: Value = serde_json::from_slice(&members["manifest.json"])?;
            match damage {
                "domain" => manifest["domain"] = json!("other-vm"),
                "system" => {
                    manifest["system"] =
                        json!(format!("/nix/store/{hash}-missing", hash = "z".repeat(32)))
                }
                "revision" => manifest["source_revision"] = json!("dirty"),
                "lock" => manifest["lock_hash"] = json!("invalid"),
                "count" => {
                    manifest["object_count"] = json!(manifest["object_count"].as_u64().unwrap() + 1)
                }
                "references" => {
                    manifest["objects"][0]["references"] =
                        json!([format!("/nix/store/{hash}-missing", hash = "z".repeat(32))])
                }
                "duplicate" => {
                    let object = manifest["objects"][0].clone();
                    manifest["objects"].as_array_mut().unwrap().push(object);
                    manifest["object_count"] =
                        json!(manifest["object_count"].as_u64().unwrap() + 1);
                }
                "entry" => manifest["objects"][0]["entry"] = json!("../escape"),
                "fragment" => manifest["objects"][0]["fragment"] = json!("../escape.tar"),
                "tree" => manifest["objects"][0]["tree_hash"] = json!("0".repeat(64)),
                "nar-size" => manifest["objects"][0]["nar_size"] = json!(-1),
                "nar-hash" => manifest["objects"][0]["nar_hash"] = json!(""),
                _ => unreachable!(),
            }
            members.insert("manifest.json".into(), serde_json::to_vec(&manifest)?);
            Ok(())
        })?;
        // A rejected manifest can close stdin before the remaining archive is sent.
        // This runner retains the failing exit status and diagnostics in that case.
        let rejected = airlock_nix_core::runtime::process::run(
            &mut store.receiver(),
            Some(payload),
            Some(Duration::from_secs(30)),
        )?;
        assert!(!rejected.status.success(), "accepted {damage}");
        assert_eq!(manifests(&store.pool.join("domains"))?, before);
        assert_eq!(
            store.run(&[
                "pool",
                "describe-generation",
                "--pool-root",
                store.pool_text(),
                "--domain",
                "usr-home-runtime-store",
                "--generation",
                &prior["generation"].to_string()
            ])?["selected"],
            true
        );
        assert_eq!(fs::read_dir(store.pool.join("tmp"))?.count(), 0);
    }
    let store = Store::new()?;
    let payload = store.artifact()?;
    let first = common::json(&mut store.receiver(), Some(payload.clone()))?;
    let second = common::json(&mut store.receiver(), Some(payload))?;
    assert_eq!(first["generation"], second["generation"]);
    assert_eq!(second["objects_admitted"], 0);

    // Losing one half of an object record must not permit a different tree to
    // replace the surviving identity under the same store name.
    let before = manifests(&store.pool.join("domains"))?;
    let name = Path::new(&store.system)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap();
    fs::remove_file(
        store
            .pool
            .join("objects/blob-metadata")
            .join(format!("{name}.json")),
    )?;
    fs::write(
        store.physical.join(name).join("init"),
        "substituted contents",
    )?;
    let rejected = common::run(&mut store.receiver(), Some(store.artifact()?))?;
    assert!(!rejected.status.success());
    assert_eq!(manifests(&store.pool.join("domains"))?, before);
    Ok(())
}

/// Negotiation rejects a substituted prepared identity before asking the sender for any object bytes.
#[test]
fn artifact_negotiation_rejects_changed_prepared_identity_and_bad_frames() -> Result<()> {
    let store = Store::new()?;
    let identity = store.temporary.path().join("identity.json");
    let mut inventory = json!({"schema": "airlock.pool-artifact.v4", "domain": "usr-home", "system": store.system,
        "closure_source":format!("/nix/store/{hash}-closure",hash="c".repeat(32)),
        "root_source":format!("/nix/store/{hash}-root/root.img",hash="d".repeat(32)), "kernel_name": "",
        "source_revision": "a".repeat(40), "lock_hash": "b".repeat(64),
        "root_artifact":{"schema":"airlock.root-artifact.v1", "sha256":"d".repeat(64),
            "logical_bytes":65536,"payload_bytes":64,"format":"ext4","boot_abi":"airlock.nix-closure-root.v1"}});
    let mut expected = inventory.clone();
    expected.as_object_mut().unwrap().remove("schema");
    let mut malformed = expected.clone();
    malformed["root_artifact"] = json!({"changed": true});
    inventory["objects"] = json!([]);
    inventory["object_count"] = json!(0);
    let mut substituted = inventory.clone();
    substituted["kernel_name"] = json!("other-kernel");
    let receiver = || {
        let mut command = store.command(&["artifact", "receive-incremental", "--pool-root"]);
        command.arg(&store.pool).args([
            "--expected-domain",
            "usr-home",
            "--approved-by",
            "sys-ctrl",
        ]);
        command
    };
    // Both malformed protected records and well-formed substituted offers must fail before transfer.
    for (expected, offered) in [(malformed, inventory), (expected, substituted)] {
        fs::write(&identity, serde_json::to_vec(&expected)?)?;
        let mut wire = serde_json::to_vec(&offered)?;
        wire.push(b'\n');
        let output = common::run(
            receiver().arg("--expected-identity").arg(&identity),
            Some(wire),
        )?;
        assert!(!output.status.success());
        let error: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(error["schema"], "airlock.pool-artifact-error.v1");
        assert!(
            error["error"]
                .as_str()
                .unwrap()
                .contains("prepared candidate"),
            "{error}"
        );
        assert!(manifests(&store.pool.join("domains"))?.is_empty());
    }
    // A pinned object contributes its verified tree, never transfer evidence for absent bytes.
    let full = store.artifact()?;
    common::json(&mut store.receiver(), Some(full.clone()))?;
    let before = manifests(&store.pool.join("domains"))?;
    let mut wire = Vec::new();
    let payload = archive(full, |members| {
        let mut final_manifest: Value = serde_json::from_slice(&members["manifest.json"])?;
        final_manifest["schema"] = json!("airlock.pool-artifact.v4");
        let mut offer = final_manifest.clone();
        for object in offer["objects"].as_array_mut().unwrap() {
            let object = object.as_object_mut().unwrap();
            object.remove("fragment_size");
            object.remove("fragment_sha256");
        }
        wire = serde_json::to_vec(&offer)?;
        wire.push(b'\n');
        members.clear();
        members.insert("manifest.json".into(), serde_json::to_vec(&final_manifest)?);
        Ok(())
    })?;
    wire.extend(payload);
    let output = common::run(&mut receiver(), Some(wire))?;
    assert!(!output.status.success());
    let response = String::from_utf8(output.stdout)?;
    assert!(
        response.contains("pinned artifact carries transfer evidence"),
        "{response}"
    );
    assert_eq!(manifests(&store.pool.join("domains"))?, before);
    assert_eq!(fs::read_dir(store.pool.join("tmp"))?.count(), 0);

    for message in [b"{}".as_slice(), b"{invalid}\n", b"[]\n"] {
        let output = common::run(&mut receiver(), Some(message.to_vec()))?;
        assert!(!output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout)?["schema"],
            "airlock.pool-artifact-error.v1"
        );
    }
    Ok(())
}

/// Sparse identity depends on disk contents rather than host allocation and remains independent of private edits.
#[test]
fn root_artifacts_preserve_sparse_disk_identity_and_private_copy_independence() -> Result<()> {
    let store = Store::new()?;
    let dense = store.temporary.path().join("dense.img");
    fs::write(&dense, fs::read(&store.root)?)?;
    let expected = common::json(
        store
            .command(&["image", "root-descriptor"])
            .arg(&store.root),
        None,
    )?;
    assert_eq!(
        common::json(
            store.command(&["image", "root-descriptor"]).arg(dense),
            None
        )?,
        expected
    );
    assert!(
        expected["payload_bytes"].as_u64().unwrap()
            < expected["logical_bytes"].as_u64().unwrap() / 10
    );
    let receipt = common::json(&mut store.receiver(), Some(store.artifact()?))?;
    let retained = store
        .pool
        .join("root-artifacts")
        .join(expected["sha256"].as_str().unwrap())
        .join("root.img");
    assert_eq!(receipt["root_artifact"], expected);
    assert_eq!(fs::read(&retained)?, fs::read(&store.root)?);
    assert!(retained.metadata()?.blocks() * 512 < retained.metadata()?.len() / 10);
    let private = store.temporary.path().join("private.img");
    fs::copy(&retained, &private)?;
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600))?;
    let mut file = fs::OpenOptions::new().write(true).open(&private)?;
    file.seek(SeekFrom::Start(2 * 65536))?;
    file.write_all(b"private change")?;
    assert_eq!(
        common::json(
            store.command(&["image", "root-descriptor"]).arg(retained),
            None
        )?,
        expected
    );
    assert_ne!(
        common::json(
            store.command(&["image", "root-descriptor"]).arg(private),
            None
        )?,
        expected
    );
    Ok(())
}

/// Sparse stream corruption, overlap, unsupported formats and redirected retention roots cannot publish artifacts.
#[test]
fn damaged_or_redirected_root_artifacts_are_never_retained() -> Result<()> {
    for damage in [
        "checksum",
        "truncated",
        "overlap",
        "format",
        "abi",
        "zero-extent",
    ] {
        let store = Store::new()?;
        let payload = archive(store.artifact()?, |members| {
            let mut manifest: Value = serde_json::from_slice(&members["manifest.json"])?;
            match damage {
                "checksum" => manifest["root_artifact"]["sha256"] = json!("0".repeat(64)),
                "truncated" => {
                    members.get_mut("root.sparse").unwrap().pop();
                }
                "overlap" | "zero-extent" => {
                    let data = members.get_mut("root.sparse").unwrap();
                    let first = b"AIRLOCK-ROOT-SPARSE-1\n".len() + 8;
                    if damage == "overlap" {
                        let second = first + 12 + 65536;
                        data[second..second + 8].fill(0);
                    } else {
                        data[first + 12..first + 12 + 65536].fill(0);
                    }
                    manifest["root_artifact"]["sha256"] =
                        json!(format!("{hash:x}", hash = Sha256::digest(data)));
                }
                "format" => manifest["root_artifact"]["format"] = json!("unsupported"),
                "abi" => manifest["root_artifact"]["boot_abi"] = json!("unsupported"),
                _ => unreachable!(),
            }
            members.insert("manifest.json".into(), serde_json::to_vec(&manifest)?);
            Ok(())
        })?;
        assert!(
            !common::run_file(&mut store.receiver(), &payload)?
                .status
                .success(),
            "accepted {damage}"
        );
        assert!(manifests(&store.pool.join("domains"))?.is_empty());
        assert_eq!(fs::read_dir(store.pool.join("tmp"))?.count(), 0);
        let retained = store.pool.join("root-artifacts");
        if retained.is_dir() {
            for entry in fs::read_dir(retained)? {
                assert!(!entry?.path().join("root.img").exists());
            }
        }
    }
    let store = Store::new()?;
    store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    let outside = store.temporary.path().join("outside");
    fs::create_dir(&outside)?;
    symlink(&outside, store.pool.join("root-artifacts"))?;
    assert!(
        !common::run_file(&mut store.receiver(), &store.artifact()?)?
            .status
            .success()
    );
    assert_eq!(fs::read_dir(outside)?.count(), 0);
    Ok(())
}

/// Unsupported pool formats remain byte-for-byte intact, including their directory layout.
#[test]
fn unsupported_pool_formats_and_invalid_extents_fail_before_mutation() -> Result<()> {
    let store = Store::new()?;
    store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    let before = snapshot(&store.pool)?;
    store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    assert_eq!(snapshot(&store.pool)?, before);
    for layout in ["single-blob", "unsegmented-manifest", "wrong-schema"] {
        let store = Store::new()?;
        fs::create_dir(&store.pool)?;
        if layout == "single-blob" {
            fs::create_dir(store.pool.join("objects"))?;
            fs::write(store.pool.join("objects/data.blob"), b"retained data")?;
        } else {
            let value = if layout == "unsegmented-manifest" {
                json!({"schema": "airlock.closure-store.v1", "object_key": "nix-store-basename", "object_store": {"data": "objects/data.blob"}})
            } else {
                json!({"schema": "unknown"})
            };
            fs::write(
                store.pool.join("MANIFEST.json"),
                serde_json::to_vec(&value)?,
            )?;
        }
        let before = snapshot(&store.pool)?;
        let directories = fs::read_dir(&store.pool)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        assert!(
            !common::run(
                &mut store.command(&["pool", "status", "--pool-root", store.pool_text()]),
                None
            )?
            .status
            .success()
        );
        assert_eq!(snapshot(&store.pool)?, before);
        assert_eq!(
            fs::read_dir(&store.pool)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<BTreeSet<_>>>()?,
            directories
        );
    }
    for (field, value) in [
        ("segment_id", json!("../escape")),
        ("segment_offset", json!(-1)),
        ("length", json!(u64::MAX)),
        ("logical_offset", json!(512)),
    ] {
        let store = Store::new()?;
        let receipt = store.admit(true)?;
        let path = Path::new(receipt["canonical_blob_map"].as_str().unwrap());
        let mut map = read(path)?;
        map["extents"][0][field] = value;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        fs::write(path, serde_json::to_vec(&map)?)?;
        assert!(
            !common::run(
                &mut store.command(&[
                    "pool",
                    "attach-blob-view",
                    "--pool-root",
                    store.pool_text(),
                    "--domain",
                    "usr-home-runtime-store",
                    "--generation",
                    "1"
                ]),
                None
            )?
            .status
            .success()
        );
        assert_eq!(fs::read_dir(store.pool.join("runtime"))?.count(), 0);
    }
    Ok(())
}
