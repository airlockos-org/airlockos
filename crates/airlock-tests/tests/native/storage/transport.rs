use super::*;

/// A full artifact is retained without changing the selected generation.
#[test]
fn full_artifact_is_retained_inactive() -> Result<()> {
    let store = Store::new()?;
    let small = format!(
        "{hash}-{name}",
        hash = "b".repeat(32),
        name = "long-name-".repeat(16)
    );
    let large = format!("{hash}-large", hash = "c".repeat(32));
    fs::write(store.physical.join(&small), b"small payload")?;
    fs::write(store.physical.join(&large), vec![7; 32768])?;
    let paths = [
        store.system.clone(),
        format!("/nix/store/{small}"),
        format!("/nix/store/{large}"),
    ];
    fs::write(
        store.closure.join("store-paths"),
        format!("{}\n", paths.join("\n")),
    )?;
    let metadata: serde_json::Map<String, Value> = paths
        .iter()
        .map(|path| {
            (
                path.clone(),
                json!({"narHash":"sha256:fixture", "narSize":32768, "references":[]}),
            )
        })
        .collect();
    fs::write(
        store.temporary.path().join("path-info.json"),
        serde_json::to_vec(&metadata)?,
    )?;
    let receipt = common::json(
        store
            .receiver()
            .env("AIRLOCK_CLOSURE_STORE_SEGMENT_TARGET_BYTES", "16384"),
        Some(store.artifact()?),
    )?;
    let fragments: Vec<_> = paths
        .iter()
        .map(|path| {
            read(
                store
                    .pool
                    .join("objects/blob-metadata")
                    .join(format!("{}.json", path.rsplit('/').next().unwrap())),
            )
        })
        .collect::<Result<_>>()?;
    let ids: Vec<_> = fragments
        .iter()
        .map(|fragment| {
            fragment["locations"][0]["segment_id"]
                .as_str()
                .context("segment ID")
        })
        .collect::<Result<_>>()?;
    assert_eq!(ids[0], ids[1]);
    assert_ne!(ids[1], ids[2]);
    assert_eq!(receipt["retained"], true);
    assert_eq!(receipt["activated"], false);
    assert_eq!(receipt["objects_admitted"], 3);
    for key in [
        "receive_seconds",
        "admission_seconds",
        "manifest_validation_seconds",
    ] {
        assert!(
            receipt["timings"][key]
                .as_f64()
                .is_some_and(|seconds| seconds >= 0.0)
        );
    }
    assert_eq!(receipt["domain"], "usr-home");
    let manifest = read(receipt["manifest"].as_str().unwrap())?;
    assert_eq!(manifest["domain"], "usr-home-runtime-store");
    assert!(
        !store
            .pool
            .join("domains/usr-home-runtime-store/current")
            .exists()
    );
    Ok(())
}

/// Incremental reuse transfers no repeated payload and propagates receiver rejection.
#[test]
fn incremental_channel_reuses_bytes_and_propagates_rejection() -> Result<()> {
    let store = Store::new()?;
    let first = common::json(&mut store.sender()?, None)?;
    let second = common::json(store.sender()?.arg("--reuse-generation"), None)?;
    assert_eq!(second["generation_reused"], true);
    assert_eq!(second["generation"], first["generation"]);
    assert_eq!(second["objects_transferred"], 0);
    assert_eq!(second["root_payload_bytes_transferred"], 0);

    // A fresh command avoids duplicate CLI flags while changing the declared domain.
    let command = store.sender()?;
    let args: Vec<_> = command
        .get_args()
        .map(|arg| {
            if arg == "usr-home" {
                "other-vm".into()
            } else {
                arg.to_owned()
            }
        })
        .collect();
    let mut rejected = Command::new(&store.cli);
    store
        .environment(&mut rejected)
        .args(args)
        .env("AIRLOCK_TEST_RECEIVER", &store.service)
        .env("AIRLOCK_TEST_POOL", &store.pool);
    let output = common::run(&mut rejected, None)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("pool receiver rejected admission"));
    Ok(())
}

/// Archive names, including absolute paths and traversal, cannot escape receiver staging.
#[test]
fn unexpected_archive_members_cannot_escape_staging() -> Result<()> {
    for name in [
        "../escape",
        "/absolute",
        "objects/../escape.tar",
        "objects/a.tar",
    ] {
        let store = Store::new()?;
        // Raw header names are intentional: safe archive-builder APIs reject these before the receiver sees them.
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(4);
        header.set_mode(0o644);
        header.set_cksum();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append(&header, &b"evil"[..])?;
        let payload = builder.into_inner()?;
        assert!(
            !common::run(&mut store.receiver(), Some(payload))?
                .status
                .success(),
            "{name}"
        );
        assert!(!store.temporary.path().join("escape").exists());
        assert_eq!(fs::read_dir(store.pool.join("tmp"))?.count(), 0);
    }
    Ok(())
}

/// Split gzip signatures still require a valid trailer before an artifact is committed.
#[test]
fn gzip_trailer_is_checked_after_split_signature() -> Result<()> {
    for corrupt in [false, true] {
        let store = Store::new()?;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&store.artifact()?)?;
        let mut payload = encoder.finish()?;
        if corrupt {
            let index = payload.len() - 8;
            payload[index] ^= 1;
        }
        // Admission performs durable filesystem writes. Use the normal process
        // budget, not the three-second fixture-handshake budget, under image-build I/O.
        let logs = tempfile::tempdir()?;
        let mut job = airlock_tests::system::Job::spawn_input(
            &mut store.receiver(),
            logs.path(),
            Stdio::piped(),
        )?;
        let mut input = job.take_stdin().context("gzip receiver input")?;
        input.write_all(&payload[..1])?;
        input.flush()?;
        // The receiver must consume the first signature byte in a separate read.
        airlock_tests::process::wait_for(
            Duration::from_secs(5),
            "receiver to drain the first gzip byte",
            || {
                anyhow::ensure!(
                    job.running()?,
                    "receiver exited before the rest of the gzip stream"
                );
                Ok(rustix::io::ioctl_fionread(&input)? == 0)
            },
        )?;
        input.write_all(&payload[1..])?;
        drop(input);
        let status = job.wait(Duration::from_secs(30)).with_context(|| {
            format!(
                "gzip receiver did not finish: {error}",
                error = fs::read_to_string(logs.path().join("stderr.log")).unwrap_or_default()
            )
        })?;
        if corrupt {
            assert!(!status.success());
            assert!(manifests(&store)?.is_empty());
        } else {
            assert!(status.success());
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(logs.path().join("stdout.log"))?)?["retained"],
                true
            );
        }
    }
    Ok(())
}

/// Rehashed fragments still cannot conceal nonzero bytes after the inner tar terminator.
#[test]
fn fragment_cannot_hide_bytes_after_tar_terminator() -> Result<()> {
    let store = Store::new()?;
    let payload = store.artifact()?;
    let mut source = tar::Archive::new(&payload[..]);
    let mut members = Vec::new();
    for entry in source.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.to_string_lossy().into_owned();
        let header = entry.header().clone();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if name.starts_with("objects/") {
            bytes.extend_from_slice(&[0; 1024]);
            let mut hidden = [0; 512];
            hidden[..6].copy_from_slice(b"hidden");
            bytes.extend_from_slice(&hidden);
        }
        members.push((name, header, bytes));
    }
    let mut manifest: Value =
        serde_json::from_slice(&members.iter().find(|m| m.0 == "manifest.json").unwrap().2)?;
    for object in manifest["objects"].as_array_mut().unwrap() {
        let fragment = &members
            .iter()
            .find(|m| Some(m.0.as_str()) == object["fragment"].as_str())
            .unwrap()
            .2;
        object["fragment_size"] = json!(fragment.len());
        object["fragment_sha256"] = json!(format!("{hash:x}", hash = Sha256::digest(fragment)));
    }

    let mut target = tar::Builder::new(Vec::new());
    for (name, mut header, bytes) in members {
        let bytes = if name == "manifest.json" {
            serde_json::to_vec(&manifest)?
        } else {
            bytes
        };
        header.set_size(bytes.len() as u64);
        header.set_cksum();
        target.append(&header, &bytes[..])?;
    }
    assert!(
        !common::run(&mut store.receiver(), Some(target.into_inner()?))?
            .status
            .success()
    );
    assert!(manifests(&store)?.is_empty());
    Ok(())
}
