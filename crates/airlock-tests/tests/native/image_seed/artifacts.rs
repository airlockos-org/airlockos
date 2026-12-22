//! Prepared artifact identity, reuse and verification.

use super::*;

/// Shared payloads are read once per verification, conflicting expectations fail, and later corruption is detected.
#[test]
fn prepared_image_verification_deduplicates_shared_files() -> Result<()> {
    use rustix::fs::inotify;
    use std::mem::MaybeUninit;

    let seed = Seed::new()?;
    seed.install()?;
    let first: Value =
        serde_json::from_slice(&fs::read(seed.descriptors.join("variant-0/prepared.json"))?)?;
    let second_path = seed.descriptors.join("variant-1/prepared.json");
    let second: Value = serde_json::from_slice(&fs::read(&second_path)?)?;
    let first_files = first["files"].as_object().unwrap();
    let second_files = second["files"].as_object().unwrap();
    let shared = first_files
        .keys()
        .find(|path| path.ends_with(".blob") && second_files.contains_key(*path))
        .unwrap();
    let unique = first_files
        .keys()
        .chain(second_files.keys())
        .collect::<BTreeSet<_>>()
        .len();
    let blob = seed.installed.join(shared);

    let watch = inotify::init(inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC)?;
    // Close events separate opens so the kernel cannot coalesce repeated reads into one event.
    inotify::add_watch(
        &watch,
        &blob,
        inotify::WatchFlags::OPEN | inotify::WatchFlags::CLOSE_NOWRITE,
    )?;
    let mut buffer = [MaybeUninit::uninit(); 512];
    let mut events = inotify::Reader::new(&watch, &mut buffer);
    for invocation in 0..2 {
        let report: Value = serde_json::from_slice(&seed.outputs()?.checked()?)?;
        assert_eq!(report["variants"], 2);
        assert_eq!(report["files"], unique);
        let mut opens = 0;
        loop {
            match events.next() {
                Ok(event) => {
                    assert!(!event.events().contains(inotify::ReadFlags::QUEUE_OVERFLOW));
                    if event.events().contains(inotify::ReadFlags::OPEN) {
                        opens += 1;
                    }
                }
                Err(rustix::io::Errno::AGAIN) => break,
                Err(error) => return Err(error.into()),
            }
        }
        assert_eq!(opens, 1, "verification invocation {invocation}");
    }

    for (field, invalid) in [
        (
            "size",
            json!(first["files"][shared]["size"].as_u64().unwrap() + 1),
        ),
        ("sha256", json!("0".repeat(64))),
    ] {
        let mut conflicting = second.clone();
        conflicting["files"][shared][field] = invalid;
        fs::write(&second_path, serde_json::to_vec(&conflicting)?)?;
        let failed = seed.outputs()?;
        assert!(!failed.status.success());
        let report: Value = serde_json::from_slice(&failed.stdout)?;
        let error = report["error"].as_str().unwrap();
        assert!(
            error.contains("conflicting prepared fingerprints"),
            "{error}"
        );
        assert!(error.contains(shared), "{error}");
    }
    // The first descriptor also covers the shared blob. Its presence there
    // cannot cover up an omission from the second variant.
    let mut incomplete = second.clone();
    incomplete["files"].as_object_mut().unwrap().remove(shared);
    fs::write(&second_path, serde_json::to_vec(&incomplete)?)?;
    assert!(!seed.outputs()?.status.success());
    let mut misbound = second.clone();
    misbound["system"] = first["system"].clone();
    fs::write(&second_path, serde_json::to_vec(&misbound)?)?;
    assert!(!seed.outputs()?.status.success());
    fs::write(second_path, serde_json::to_vec(&second)?)?;

    fs::set_permissions(&blob, fs::Permissions::from_mode(0o600))?;
    let mut bytes = fs::read(&blob)?;
    bytes[0] ^= 1;
    fs::write(blob, bytes)?;
    let failed = seed.outputs()?;
    assert!(!failed.status.success());
    let report: Value = serde_json::from_slice(&failed.stdout)?;
    let error = report["error"].as_str().unwrap();
    assert!(error.contains("prepared integrity check failed"), "{error}");
    Ok(())
}

/// Independent cached artifacts reproduce the original pool without rehashing or repacking package trees.
#[test]
fn prepared_image_reuses_cached_artifacts_and_rejects_corruption() -> Result<()> {
    let seed = Seed::create(true)?;
    let cache = seed.cache(None)?;
    let root = seed.store.temporary.path();
    // Preserve the root image, but make every original package unavailable to the preparer.
    for path in fs::read_dir(&seed.store.physical)? {
        let path = path?.path();
        if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .ends_with("-system")
        {
            fs::remove_dir_all(path)?;
        }
    }
    let pool = root.join("cached-pool");
    let descriptors = root.join("cached-descriptors");
    let calls = root.join("cached-indexes.jsonl");
    common::run(
        seed.prepare_command(&pool, &descriptors)?
            .arg("--cache")
            .arg(&cache)
            .env("AIRLOCK_TEST_EROFS_CALLS", &calls),
        None,
    )?
    .checked()?;
    let calls = fs::read_to_string(calls)?;
    assert!(
        !calls.contains("--tar=i"),
        "cached preparation rebuilt a common index: {calls}"
    );
    assert_eq!(
        common::json(
            seed.store
                .command(&["image", "verify-outputs"])
                .arg(&pool)
                .arg(&descriptors),
            None
        )?["status"],
        "passed"
    );

    let manifest: Value = serde_json::from_slice(&fs::read(&cache)?)?;
    let blob = Path::new(manifest["segments"][0]["blob"].as_str().unwrap());
    let original = fs::read(blob)?;
    let mut damaged = original.clone();
    damaged[0] ^= 0xff;
    fs::write(blob, damaged)?;
    let result = common::run(
        seed.prepare_command(
            &root.join("damaged-pool"),
            &root.join("damaged-descriptors"),
        )?
        .arg("--cache")
        .arg(&cache),
        None,
    )?;
    assert!(!result.status.success());
    let diagnostic = format!(
        "{stdout}{stderr}",
        stdout = String::from_utf8_lossy(&result.stdout),
        stderr = String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        diagnostic.contains("segment extent checksum mismatch"),
        "{diagnostic}"
    );
    fs::write(blob, original)?;

    let index = Path::new(manifest["indexes"][0].as_str().unwrap()).join("store.erofs");
    fs::write(index, b"corrupt cached index")?;
    let result = common::run(
        seed.prepare_command(
            &root.join("damaged-index-pool"),
            &root.join("damaged-index-descriptors"),
        )?
        .arg("--cache")
        .arg(&cache),
        None,
    )?;
    assert!(!result.status.success());
    let diagnostic = format!(
        "{stdout}{stderr}",
        stdout = String::from_utf8_lossy(&result.stdout),
        stderr = String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        diagnostic.contains("cached image index checksum mismatch"),
        "{diagnostic}"
    );
    Ok(())
}

/// The build-time command decodes the complete boot topology before any Qubes work is attempted.
#[test]
fn prepared_topology_uses_runtime_validation() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("topology.json");
    let object = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-prepared";
    let mut topology = json!({
        "schema":"airlock.qubes-topology.v1", "domains":{"sys-gui":{
            "class":"StandaloneVM", "backend":{
                "type":"nix-closure", "system":{"source":object},
                "root":{"source":format!("{object}/root.img")}, "kernel":{"name":"test"},
                "store":{"source":format!("{object}/sys-gui"), "mode":"shared-closure",
                    "mountpoint":"/nix/store", "device":"/dev/xvde",
                    "blobDevice":"/dev/xvdf", "viewBackend":"erofs-objectmap"},
            },
        }},
    });
    let check = |topology: &Value| -> Result<airlock_vm_service::support::Output> {
        fs::write(&path, serde_json::to_vec(topology)?)?;
        common::run(
            Command::new(common::binary("AIRLOCK_DOM0_BIN", "airlock-dom0-service"))
                .args(["storage", "image", "verify-topology"])
                .arg(&path),
            None,
        )
    };
    let result: Value = serde_json::from_slice(&check(&topology)?.checked()?)?;
    assert_eq!(result["domains"], 1);

    topology["domains"]["sys-gui"]["backend"]["store"]["source"] =
        json!(format!("{object}/../sys-gui"));
    assert!(!check(&topology)?.status.success());
    topology["domains"]["sys-gui"]["backend"]["store"]["source"] = json!(object);
    topology["schema"] = json!("airlock.qubes-topology.v999");
    assert!(!check(&topology)?.status.success());
    topology["schema"] = json!("airlock.qubes-topology.v1");
    topology["domains"]["sys-gui"]["backend"]["kernel"]["name"] = json!("../invalid");
    assert!(!check(&topology)?.status.success());
    Ok(())
}

/// Rebuilding deterministic outputs can reuse either cache half despite changed source timestamps.
#[test]
fn prepared_image_outputs_are_independently_reusable() -> Result<()> {
    let seed = Seed::create(true)?;
    let indexes = seed.store.temporary.path().join("indexes.jsonl");
    let builds = || -> Result<usize> {
        Ok(fs::read_to_string(&indexes)?
            .lines()
            .map(serde_json::from_str::<Vec<String>>)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .filter(|args| args.iter().any(|arg| arg == "--tar=i"))
            .count())
    };
    // Two distinct guest closures and one shared builder layout require three indexes, not four.
    assert_eq!(builds()?, 3);
    let builder = |role| -> Result<Value> {
        let path = seed.store.pool.join(format!(
            "domains/{role}-build-store/generations/1/manifest.json"
        ));
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    };
    let control = builder("sys-ctrl")?;
    let assistant = builder("usr-assistant")?;
    assert_ne!(control["builder"]["domain"], assistant["builder"]["domain"]);
    assert_ne!(
        control["builder"]["metadata_image"],
        assistant["builder"]["metadata_image"]
    );
    assert_ne!(
        control["store"]["closure_hash"],
        assistant["store"]["closure_hash"]
    );
    assert_eq!(
        control["store"]["integrity"]["layout_sha256"],
        assistant["store"]["integrity"]["layout_sha256"]
    );
    assert_eq!(
        control["store"]["integrity"]["metadata_sha256"],
        assistant["store"]["integrity"]["metadata_sha256"]
    );
    let old_pool = seed.store.temporary.path().join("cached-pool");
    let old_descriptors = seed.store.temporary.path().join("cached-descriptors");
    fs::rename(&seed.store.pool, &old_pool)?;
    fs::rename(&seed.descriptors, &old_descriptors)?;
    let original = snapshot(&seed.store.physical)?;
    for path in original.keys() {
        File::options()
            .write(true)
            .open(seed.store.physical.join(path))?
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(3))?;
    }
    seed.prepare(&seed.store.pool, &seed.descriptors)?;
    // A separate preparation command must construct and validate its own indexes.
    assert_eq!(builds()?, 6);
    let content = |root: &Path| -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        Ok(snapshot(root)?
            .into_iter()
            .map(|(path, (bytes, _))| (path, bytes))
            .collect())
    };
    assert_eq!(content(&old_pool)?, content(&seed.store.pool)?);
    assert_eq!(content(&old_descriptors)?, content(&seed.descriptors)?);
    fs::write(
        old_descriptors.join("cached-validation.json"),
        "{\"status\":\"passed\"}",
    )?;
    for (pool, descriptors) in [
        (&seed.store.pool, &old_descriptors),
        (&old_pool, &seed.descriptors),
    ] {
        let result = common::json(
            seed.store
                .command(&["image", "verify-outputs"])
                .arg(pool)
                .arg(descriptors),
            None,
        )?;
        assert_eq!(result["status"], "passed");
    }
    Ok(())
}

/// Real shared indexes serve the complete packages while each builder retains its own injected identity.
#[test]
#[ignore = "requires explicitly prepared AIRLOCK_EROFS_MKFS and fsck.erofs"]
fn packaged_image_indexes_preserve_both_builder_identities() -> Result<()> {
    let seed = Seed::create(true)?;
    let root = seed.store.temporary.path();
    let pool = root.join("real-pool");
    let descriptors = root.join("real-descriptors");
    let mkfs = std::env::var_os("AIRLOCK_EROFS_MKFS").expect("prepare EROFS explicitly");
    let cache = seed.cache(Some(&mkfs))?;
    let output = common::run(
        seed.prepare_command(&pool, &descriptors)?
            .arg("--cache")
            .arg(cache)
            .env("AIRLOCK_MKFS_EROFS", mkfs),
        None,
    )?;
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Reusing verified shared EROFS index")
    );
    output.checked()?;
    fs::rename(&pool, &seed.installed)?;

    for role in ["sys-ctrl", "usr-assistant"] {
        let manifest: Value = serde_json::from_slice(&fs::read(seed.installed.join(format!(
            "domains/{role}-build-store/generations/1/manifest.json"
        )))?)?;
        let receipt = json!({"canonical_metadata_image":manifest["builder"]["metadata_image"],"canonical_blob_map":manifest["store"]["canonical_blob_map"]});
        let extracted = crate::storage_integrity::extract(&seed.store, &receipt)?;
        let identity: Value =
            serde_json::from_slice(&fs::read(extracted.join(".airlock-builder/identity.json"))?)?;
        assert_eq!(identity["domain"], format!("{role}-build-store"));
        for spec in seed.specs.as_array().unwrap().iter().take(2) {
            let name = Path::new(spec["system"].as_str().unwrap())
                .file_name()
                .unwrap();
            assert_eq!(
                fs::read(extracted.join(name).join("payload"))?,
                fs::read(seed.store.physical.join(name).join("payload"))?
            );
        }
        fs::remove_dir_all(extracted)?;
    }
    Ok(())
}

/// Both sealed variants adopt without original packages, repacking or mutating stored blobs.
#[test]
fn prepared_image_adoption_needs_no_source_or_repacking() -> Result<()> {
    let seed = Seed::new()?;
    seed.install()?;
    let before: BTreeMap<_, _> = snapshot(&seed.installed)?
        .into_iter()
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|extension| extension == "blob")
        })
        .collect();
    for index in 0..2 {
        let result: Value = serde_json::from_slice(&seed.verify(&seed.request(index))?.checked()?)?;
        assert_eq!(result, json!(index + 1));
        let mut pinned = seed.request(index);
        pinned["generation"] = json!(index + 1);
        assert!(seed.verify(&pinned)?.status.success());
        pinned["generation"] = json!(2 - index);
        assert!(!seed.verify(&pinned)?.status.success());
        pinned["generation"] = json!(0);
        assert!(!seed.verify(&pinned)?.status.success());
    }
    assert_eq!(
        fs::read_dir(seed.installed.join("objects/metadata"))?.count(),
        3
    );
    let after: BTreeMap<_, _> = snapshot(&seed.installed)?
        .into_iter()
        .filter(|(path, _)| {
            path.extension()
                .is_some_and(|extension| extension == "blob")
        })
        .collect();
    assert_eq!(before, after);
    Ok(())
}

/// Boot-adoption checks metadata and identity, while complete validation additionally authenticates trusted image payload bytes.
#[test]
fn prepared_image_rejects_corruption_at_the_correct_boundary() -> Result<()> {
    for damage in [
        "truncated",
        "metadata",
        "missing",
        "identity",
        "escape",
        "manifest",
        "payload",
    ] {
        let seed = Seed::new()?;
        seed.install()?;
        let mut request = seed.request(0);
        let files = snapshot(&seed.installed)?;
        let blob = seed.installed.join(
            files
                .keys()
                .find(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "blob")
                })
                .unwrap(),
        );
        match damage {
            "truncated" | "payload" => {
                fs::set_permissions(&blob, fs::Permissions::from_mode(0o600))?;
                let mut bytes = fs::read(&blob)?;
                if damage == "truncated" {
                    bytes.pop();
                } else {
                    bytes[0] ^= 1;
                }
                fs::write(blob, bytes)?;
            }
            "metadata" => {
                let descriptor: Value = serde_json::from_slice(&fs::read(
                    seed.descriptors.join("variant-0/prepared.json"),
                )?)?;
                let relative = descriptor["files"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .find(|path| path.ends_with("store.blob-map.json"))
                    .unwrap();
                fs::write(seed.installed.join(relative), "{}")?;
            }
            "missing" => fs::remove_file(blob)?,
            "identity" => {
                request["system"] = json!("/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-wrong")
            }
            "escape" => {
                let path = seed.descriptors.join("variant-0/prepared.json");
                let mut descriptor: Value = serde_json::from_slice(&fs::read(&path)?)?;
                descriptor["files"]["../outside"] = json!({"size": 0, "sha256": ""});
                fs::write(path, serde_json::to_vec(&descriptor)?)?;
            }
            _ => {
                let path = seed
                    .installed
                    .join("domains/sys-gui-runtime-store/generations/1/manifest.json");
                let mut manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
                manifest["transaction"] = json!("different-build-transaction");
                fs::write(path, serde_json::to_vec(&manifest)?)?;
            }
        }
        if damage == "payload" {
            assert!(seed.verify(&request)?.status.success());
            assert!(!seed.outputs()?.status.success());
        } else {
            assert!(!seed.verify(&request)?.status.success(), "{damage}");
        }
    }
    let store = Store::new()?;
    let result = common::json(
        &mut store.command(&["image", "verify-prepared", "--request", "-"]),
        Some(serde_json::to_vec(
            &json!({"artifact": store.temporary.path()}),
        )?),
    )?;
    assert!(result.is_null());
    Ok(())
}
