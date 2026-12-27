use super::*;

/// Cached metadata indexes preserve exact closure membership across additions, replacements and removals.
#[test]
#[ignore = "requires explicitly prepared AIRLOCK_EROFS_MKFS with Airlock metadata-index support and fsck.erofs"]
fn packaged_erofs_indexes_preserve_predecessors_and_reject_corruption() -> Result<()> {
    let mkfs = std::env::var_os("AIRLOCK_EROFS_MKFS")
        .expect("prepare the patched EROFS package explicitly");
    let mut store = Store::new()?;
    let shared = format!("{hash}-shared", hash = "b".repeat(32));
    fs::write(store.physical.join(&shared), "shared payload")?;
    fs::write(
        store.closure.join("store-paths"),
        format!("{system}\n/nix/store/{shared}\n", system = store.system),
    )?;
    let first = common::json(store.admission().env("AIRLOCK_MKFS_EROFS", &mkfs), None)?;
    let before = fs::read(first["canonical_metadata_image"].as_str().unwrap())?;
    let addition = format!("{hash}-addition", hash = "0".repeat(32));
    let relative = Path::new(&addition)
        .join("long-name-")
        .join("x".repeat(160));
    fs::create_dir_all(store.physical.join(&relative).parent().unwrap())?;
    fs::write(store.physical.join(&relative), "new payload")?;
    fs::set_permissions(
        store.physical.join(&relative),
        fs::Permissions::from_mode(0o755),
    )?;
    let long_target = "long-target-".repeat(20);
    symlink(
        &long_target,
        store.physical.join(&addition).join("long-link"),
    )?;
    fs::write(store.physical.join(&addition).join("empty"), [])?;
    let mut paths = fs::OpenOptions::new()
        .append(true)
        .open(store.closure.join("store-paths"))?;
    writeln!(paths, "/nix/store/{addition}")?;
    let second = common::json(
        store
            .admission()
            .env("AIRLOCK_MKFS_EROFS", &mkfs)
            .args(["--previous-generation", &first["generation"].to_string()]),
        None,
    )?;
    assert_eq!(second["store"]["index_depth"], 0);
    assert_eq!(
        fs::read(first["canonical_metadata_image"].as_str().unwrap())?,
        before
    );
    let target = extract(&store, &second)?;
    assert_eq!(
        fs::read_to_string(
            target
                .join(Path::new(&store.system).file_name().unwrap())
                .join("init")
        )?,
        "system fixture"
    );
    assert_eq!(fs::read_to_string(target.join(&relative))?, "new payload");
    assert_eq!(
        fs::metadata(target.join(&relative))?.permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::read_link(target.join(&addition).join("long-link"))?,
        PathBuf::from(long_target)
    );
    assert_eq!(fs::metadata(target.join(&addition).join("empty"))?.len(), 0);
    fs::remove_dir_all(&target)?;

    let previous_image = fs::read(second["canonical_metadata_image"].as_str().unwrap())?;
    let replacement = format!("{hash}-system", hash = "c".repeat(32));
    fs::create_dir(store.physical.join(&replacement))?;
    fs::write(
        store.physical.join(&replacement).join("init"),
        "replacement system",
    )?;
    store.system = format!("/nix/store/{replacement}");
    fs::write(
        store.closure.join("store-paths"),
        format!("{system}\n/nix/store/{shared}\n", system = store.system),
    )?;
    let third = common::json(
        store
            .admission()
            .env("AIRLOCK_MKFS_EROFS", &mkfs)
            .args(["--previous-generation", &second["generation"].to_string()]),
        None,
    )?;
    let target = extract(&store, &third)?;
    assert_eq!(
        fs::read_to_string(target.join(&replacement).join("init"))?,
        "replacement system"
    );
    assert_eq!(fs::read_to_string(target.join(&shared))?, "shared payload");
    let names: BTreeSet<_> = fs::read_dir(&target)?
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        [
            std::ffi::OsString::from(&shared),
            std::ffi::OsString::from(&replacement)
        ]
        .into_iter()
        .collect()
    );
    let map = read(third["canonical_blob_map"].as_str().unwrap())?;
    assert_eq!(map["objects"].as_array().unwrap().len(), 2);
    assert!(
        !map["objects"]
            .as_array()
            .unwrap()
            .contains(&json!(addition))
    );
    assert_eq!(
        fs::read(second["canonical_metadata_image"].as_str().unwrap())?,
        previous_image
    );

    // Corrupt cached metadata must fail closed, even though its package bytes
    // are still valid and a previous generation can still read them.
    let cached = store
        .pool
        .join("objects/file-indexes")
        .join(format!("{shared}.json"));
    let mut metadata = read(&cached)?;
    metadata[0]["offset"] = json!(0);
    fs::set_permissions(&cached, fs::Permissions::from_mode(0o600))?;
    fs::write(&cached, serde_json::to_vec(&metadata)?)?;
    let extra = format!("{hash}-extra", hash = "d".repeat(32));
    fs::write(store.physical.join(&extra), "extra")?;
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .open(store.closure.join("store-paths"))?,
        "/nix/store/{extra}"
    )?;
    let rejected = common::run(store.admission().env("AIRLOCK_MKFS_EROFS", &mkfs), None)?;
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stdout).contains("cached file index checksum mismatch"),
        "{stdout}",
        stdout = String::from_utf8_lossy(&rejected.stdout)
    );

    let store = Store::new()?;
    let first = common::json(store.admission().env("AIRLOCK_MKFS_EROFS", &mkfs), None)?;
    let path = Path::new(first["canonical_metadata_image"].as_str().unwrap());
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    fs::write(path, b"corrupt metadata")?;
    let addition = format!("{hash}-addition", hash = "b".repeat(32));
    fs::write(store.physical.join(&addition), "new")?;
    let mut paths = fs::OpenOptions::new()
        .append(true)
        .open(store.closure.join("store-paths"))?;
    writeln!(paths, "/nix/store/{addition}")?;
    let output = common::run(
        store
            .admission()
            .env("AIRLOCK_MKFS_EROFS", mkfs)
            .args(["--previous-generation", &first["generation"].to_string()]),
        None,
    )?;
    assert!(!output.status.success());
    assert_eq!(
        store.run(&[
            "pool",
            "describe-generation",
            "--pool-root",
            store.pool_text(),
            "--domain",
            "usr-home-runtime-store",
            "--generation",
            &first["generation"].to_string()
        ])?["selected"],
        true
    );
    Ok(())
}

/// Normal admission invokes actual Nix verification before publication and keeps small objects in one open segment.
#[test]
fn pool_verification_and_segment_packing_preserve_admission_boundaries() -> Result<()> {
    let store = Store::new()?;
    common::peer_link(store.temporary.path(), "nix")?;
    let arguments = store.temporary.path().join("nix-verify.json");
    let path = format!(
        "{root}:{path}",
        root = store.temporary.path().display(),
        path = std::env::var("PATH")?
    );
    let receipt = common::json(
        store
            .admission_mode("nix-store")
            .env("PATH", &path)
            .env("AIRLOCK_TEST_NIX_ARGS", &arguments),
        None,
    )?;
    assert_eq!(receipt["verification"]["mode"], "nix-store");
    let command = read(&arguments)?;
    for option in ["--extra-experimental-features", "nix-command"] {
        assert!(command.as_array().unwrap().contains(&json!(option)));
    }
    let rejected_pool = store.temporary.path().join("rejected-pool");
    // Replace the destination argument without duplicating a clap option or weakening production verification.
    let mut command = store.admission_mode("nix-store");
    let args: Vec<_> = command
        .get_args()
        .map(|value| {
            if value == store.pool.as_os_str() {
                rejected_pool.clone().into_os_string()
            } else {
                value.to_owned()
            }
        })
        .collect();
    command = store.command(&[]);
    command
        .args(args.into_iter().skip(1))
        .env("PATH", path)
        .env("AIRLOCK_TEST_NIX_ARGS", arguments)
        .env("AIRLOCK_TEST_NIX_EXIT", "1");
    assert!(!common::run(&mut command, None)?.status.success());
    assert!(manifests(&rejected_pool.join("domains"))?.is_empty());
    let journals = rejected_pool.join("transactions");
    assert!(!journals.exists() || fs::read_dir(journals)?.next().is_none());

    let store = Store::new()?;
    let mut objects = vec![store.system.clone()];
    for letter in ["b", "c", "d"] {
        let name = format!("{hash}-small", hash = letter.repeat(32));
        fs::write(store.physical.join(&name), letter.repeat(1024))?;
        objects.push(format!("/nix/store/{name}"));
    }
    fs::write(
        store.closure.join("store-paths"),
        format!("{paths}\n", paths = objects.join("\n")),
    )?;
    let admitted = common::json(
        store
            .admission()
            .args(["--segment-target-bytes", "1048576"]),
        None,
    )?;
    // EOF may append to the same open segment. Its recorded size must include
    // that final append even when earlier objects share a metadata snapshot.
    let map = read(admitted["canonical_blob_map"].as_str().unwrap())?;
    for segment in map["segments"].as_array().unwrap() {
        assert_eq!(
            segment["size"].as_u64().unwrap(),
            fs::metadata(segment["blob"].as_str().unwrap())?.len()
        );
    }
    let mut segments = BTreeSet::new();
    for path in objects {
        let name = Path::new(&path).file_name().unwrap();
        let value = read(
            store
                .pool
                .join("objects/blob-metadata")
                .join(name)
                .with_extension("json"),
        )?;
        segments.insert(
            value["locations"][0]["segment_id"]
                .as_str()
                .context("segment ID")?
                .to_owned(),
        );
    }
    assert_eq!(segments.len(), 1);
    let status = store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    assert_eq!(status["segment_count"], 1);
    assert_eq!(status["open_segment_count"], 1);
    Ok(())
}

/// A builder can append earlier-sorting packages without moving old data.
/// Read back each independent generation and cross the full rebuild limit.
#[test]
#[ignore = "requires explicitly prepared AIRLOCK_EROFS_MKFS and fsck.erofs"]
fn packaged_erofs_extends_only_the_shared_builder_and_compacts() -> Result<()> {
    let mkfs = std::env::var_os("AIRLOCK_EROFS_MKFS").context("prepare patched EROFS")?;
    let store = Store::new()?;
    let admit = |previous: Option<u64>| -> Result<Value> {
        let mut command = store.admission_for(airlock_nix_core::builder_store::DOMAIN, "tree");
        command.env("AIRLOCK_MKFS_EROFS", &mkfs);
        if let Some(generation) = previous {
            command.args(["--previous-generation", &generation.to_string()]);
        }
        common::json(&mut command, None)
    };
    let first = admit(None)?;
    let original = Path::new(first["canonical_metadata_image"].as_str().unwrap());
    let bytes = fs::read(original)?;
    let mut previous = first["generation"].as_u64().context("initial generation")?;
    let mut names = Vec::new();
    for index in (0..9).rev() {
        let name = format!("{index:032}-application");
        fs::write(store.physical.join(&name), &name)?;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(store.closure.join("store-paths"))?;
        writeln!(file, "/nix/store/{name}")?;
        names.push(name);
        let next = admit(Some(previous))?;
        previous = next["generation"].as_u64().context("new generation")?;
        let image = Path::new(next["canonical_metadata_image"].as_str().unwrap());
        let manifest = read(image.with_file_name("manifest.json"))?;
        let depth = manifest["extensions_since_rebuild"].as_u64().unwrap_or(0);
        assert_eq!(depth, names.len() as u64 % 9);
        assert_eq!(fs::read(original)?, bytes);
        let target = extract(&store, &next)?;
        for item in &names {
            assert_eq!(&fs::read_to_string(target.join(item))?, item);
        }
        assert_eq!(fs::read_dir(&target)?.count(), names.len() + 1);
        fs::remove_dir_all(target)?;
        if names.len() == 2 {
            let reused = admit(None)?;
            assert_eq!(
                reused["canonical_metadata_image"],
                next["canonical_metadata_image"]
            );
        }
    }
    Ok(())
}
