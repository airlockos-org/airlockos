//! Host image publication and bootstrap store recovery.

use super::*;

/// Failed host preparation reopens only copied lock files and never changes the immutable seed.
#[test]
fn failed_host_image_preparation_keeps_input_immutable() -> Result<()> {
    let store = Store::new()?;
    let root = store.temporary.path();
    let seed = root.join("seed");
    let pool = seed.join("pool");
    fs::create_dir_all(pool.join("objects"))?;
    let names = [
        "admission.lock",
        "objects/segments.lock",
        "objects/sealed.blob",
        "index.erofs",
    ];
    for name in names {
        fs::write(pool.join(name), "seed")?;
        fs::set_permissions(pool.join(name), fs::Permissions::from_mode(0o444))?;
    }
    // Unknown records are opaque even if they contain escaped pool paths.
    // Only the typed backing field in the placement record moves.
    let unchanged = r#"{"path":"/var/lib/airlock/closure-store-other"}"#;
    fs::write(pool.join("index.json"), unchanged)?;
    fs::set_permissions(pool.join("index.json"), fs::Permissions::from_mode(0o444))?;
    fs::write(
        pool.join("paths.json"),
        r#"["/var/lib/airlock/closure-store",{"path":"\/var/lib/airlock/closure-store/objects"}]"#,
    )?;

    fs::create_dir_all(pool.join("objects/blob-metadata"))?;
    fs::write(
        pool.join("objects/blob-metadata/object.json"),
        r#"{"locations":[{"segment_blob":"\/var/lib/airlock/closure-store/objects/sealed.blob","note":"/var/lib/airlock/closure-store/objects"}],"path":"/var/lib/airlock/closure-store"}"#,
    )?;
    fs::set_permissions(pool.join("objects"), fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(&pool, fs::Permissions::from_mode(0o555))?;
    fs::write(root.join("registration"), "invalid registration")?;
    fs::write(root.join("choices.json"), "{}")?;
    let output = root.join("output");
    let result = common::run(
        store
            .command(&["image", "prepare-host"])
            .arg(seed)
            .arg(&output)
            .arg(root.join("registration"))
            .arg(&store.system)
            .arg(root.join("choices.json")),
        None,
    )?;
    assert!(!result.status.success());
    let copy = output.join("pool");
    assert_eq!(fs::read_to_string(copy.join("index.json"))?, unchanged);
    assert_eq!(
        fs::metadata(copy.join("index.json"))?.permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::read(copy.join("paths.json"))?,
        fs::read(pool.join("paths.json"))?
    );
    let placed: Value =
        serde_json::from_slice(&fs::read(copy.join("objects/blob-metadata/object.json"))?)?;
    assert_eq!(
        placed["locations"][0]["segment_blob"],
        json!(copy.join("objects/sealed.blob"))
    );
    assert_eq!(
        placed["locations"][0]["note"],
        "/var/lib/airlock/closure-store/objects"
    );
    assert_eq!(placed["path"], "/var/lib/airlock/closure-store");

    for name in names {
        let path = output.join("pool").join(name);
        let lock = name.ends_with(".lock");
        assert_eq!(
            path.metadata()?.permissions().mode() & 0o777,
            if lock { 0o600 } else { 0o444 }
        );
        if lock {
            rustix::fs::flock(
                &File::options().read(true).write(true).open(path)?,
                rustix::fs::FlockOperation::NonBlockingLockExclusive,
            )?;
        } else {
            assert_eq!(fs::read(path)?, b"seed");
        }
        assert_eq!(
            pool.join(name).metadata()?.permissions().mode() & 0o777,
            0o444
        );
    }
    Ok(())
}

/// Produce a sealed guest pool, shared package cache and two host choices.
fn host_inputs() -> Result<Seed> {
    let mut seed = Seed::create(true)?;
    let cache = seed.cache(None)?;
    let root = seed.store.temporary.path();
    seed.installed = PathBuf::from("/var/lib/airlock/closure-store");
    let guest = root.join("guest");
    fs::create_dir(&guest)?;
    let choices = root.join("choices.json");
    let system = &seed.store.system;
    let alias = format!("{system}/specialisation/alternate");
    fs::write(
        &choices,
        serde_json::to_vec(&json!({(alias):seed.specs[0]["system"]}))?,
    )?;
    let specs = root.join("guest-descriptors");
    common::run(
        seed.prepare_command(&guest.join("pool"), &specs)?
            .arg("--cache")
            .arg(&cache),
        None,
    )?
    .checked()?;
    Ok(seed)
}

fn host_command(seed: &Seed, input: &Path, output: &Path) -> Command {
    let root = seed.store.temporary.path();
    let mut cmd = seed.store.command(&["image", "prepare-host"]);
    cmd.arg(input)
        .arg(output)
        .arg(root.join("builder-closure/registration"))
        .arg(&seed.store.system)
        .arg(root.join("choices.json"))
        .arg("--cache")
        .arg(root.join("artifact-cache/manifest.json"));
    cmd
}

/// Every requested host boot choice becomes visible together. Reusing an
/// interrupted private pool must resume the committed generation exactly once.
#[test]
fn host_publication_recovers_the_complete_registered_boot_set() -> Result<()> {
    let seed = host_inputs()?;
    let root = seed.store.temporary.path();
    let registration = root.join("builder-closure/registration");
    let guest = root.join("guest");
    let prepare = |input: &Path, output: &Path| host_command(&seed, input, output);
    for failure in [
        "image-after-seal",
        "image-after-relocation",
        "image-before-receipt",
    ] {
        let output = root.join(failure);
        let failed = common::run(
            prepare(&guest, &output).env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!failed.status.success());
        assert!(!output.join("receipt.json").exists());
        assert_eq!(
            output.join("pool-fingerprints.json").exists(),
            failure == "image-before-receipt"
        );
    }

    for failure in [
        "host-after-registration",
        "generation-after-tx-commit",
        "host-before-boot-record",
        "host-after-staged-choice",
        "host-after-boot-record",
    ] {
        let partial = root.join(failure);
        let result = common::run(
            prepare(&guest, &partial).env("AIRLOCK_CLOSURE_STORE_FAILPOINT", failure),
            None,
        )?;
        assert!(!result.status.success());
        let message = format!(
            "{stdout}{stderr}",
            stdout = String::from_utf8_lossy(&result.stdout),
            stderr = String::from_utf8_lossy(&result.stderr)
        );
        assert!(message.contains(failure), "{message}");
        let pool = partial.join("pool");
        let boots = pool.join("host/boots");
        if failure == "host-after-boot-record" {
            assert_eq!(fs::read_dir(boots)?.count(), 2);
        } else {
            assert!(!boots.exists());
        }
        let generation = pool.join("domains/dom0/generations/1");
        assert_eq!(
            fs::read(generation.join("registration"))?,
            fs::read(&registration)?
        );
        assert_eq!(
            generation.join("manifest.json").exists(),
            failure != "host-after-registration"
        );
        assert!(!partial.join("receipt.json").exists());

        // Image commands require fresh output. Replay the saved pool at the
        // original physical location, exactly as a live retry would see it.
        let saved = root.join(format!("saved-{failure}"));
        fs::rename(&partial, &saved)?;
        if failure == "generation-after-tx-commit" {
            let registration_path = saved.join("pool/domains/dom0/generations/1/registration");
            fs::remove_file(&registration_path)?;
            fs::write(&registration_path, "corrupt")?;
            let corrupt = common::run(&mut prepare(&saved, &partial), None)?;
            assert!(!corrupt.status.success());
            assert!(!pool.join("host/boots").exists());
            fs::remove_dir_all(&partial)?;
            fs::copy(&registration, &registration_path)?;
        }
        common::run(&mut prepare(&saved, &partial), None)?.checked()?;
        let expected = if failure == "host-after-registration" {
            2
        } else {
            1
        };
        assert_eq!(
            fs::read_dir(pool.join("domains/dom0/generations"))?.count(),
            1
        );
        assert_eq!(fs::read_dir(pool.join("host/pending"))?.count(), 0);
        let boots = fs::read_dir(pool.join("host/boots"))?.collect::<Result<Vec<_>, _>>()?;
        assert_eq!(boots.len(), 2);
        for boot in boots {
            let record: Value = serde_json::from_slice(&fs::read(boot.path())?)?;
            assert_eq!(record["generation"], expected);
        }
    }

    let completed = root.join("complete");
    common::run(&mut prepare(&guest, &completed), None)?.checked()?;
    let pool = completed.join("pool");
    assert_eq!(fs::read_dir(pool.join("host/boots"))?.count(), 2);
    assert_eq!(fs::read_dir(pool.join("host/pending"))?.count(), 0);
    assert!(completed.join("receipt.json").exists());
    Ok(())
}

/// Removing the bootstrap store keeps only an independent, verified recovery closure and refuses unpublished or misbound entries.
#[test]
fn bootstrap_store_removal_preserves_only_verified_recovery() -> Result<()> {
    let seed = host_inputs()?;
    let store = &seed.store;
    let temp = store.temporary.path();
    let host = store.system.as_str();
    let recovery = seed.specs[1]["system"].as_str().unwrap();
    for damage in [
        "",
        "unpublished",
        "wrong-system",
        "registration",
        "missing-choice",
        "preserved",
    ] {
        let root = temp.join(format!("image-{damage}"));
        let prepared = temp.join(format!("prepared-{damage}"));
        common::run(
            &mut host_command(&seed, &temp.join("guest"), &prepared),
            None,
        )?
        .checked()?;
        for logical in [host, recovery] {
            let path = root.join(logical.trim_start_matches('/'));
            fs::create_dir_all(&path)?;
            fs::write(path.join("payload"), logical)?;
        }
        let pool = root.join("var/lib/airlock/closure-store");
        fs::create_dir_all(pool.parent().unwrap())?;
        fs::rename(prepared.join("pool"), &pool)?;
        if damage == "registration" {
            fs::remove_file(pool.join("domains/dom0/generations/1/registration"))?;
        }
        if damage == "missing-choice" {
            let alias = Path::new(seed.specs[0]["system"].as_str().unwrap())
                .file_name()
                .unwrap();
            fs::remove_file(pool.join("host/boots").join(alias).with_extension("json"))?;
        }
        let marker = root
            .join(recovery.trim_start_matches('/'))
            .join("etc/airlock");
        fs::create_dir_all(&marker)?;
        fs::write(marker.join("boot-role"), "recovery\n")?;
        fs::create_dir_all(root.join("boot/loader/entries"))?;
        fs::create_dir_all(root.join("boot/EFI/nixos"))?;
        fs::write(
            root.join("boot/loader/entries/xen-0123456789abcdef.conf"),
            "title Airlock (recovery)\nefi /EFI/nixos/xen-0123456789abcdef.efi\n",
        )?;
        let system = if damage == "wrong-system" {
            host
        } else {
            recovery
        };
        fs::write(
            root.join("boot/EFI/nixos/xen-0123456789abcdef.efi"),
            pe(&format!(
                "kernel=kernel init={system}/init\nramdisk=initrd\n"
            )),
        )?;
        for name in ["kernel", "initrd"] {
            fs::write(root.join("boot/EFI/nixos").join(name), "boot artifact")?;
        }
        if damage == "unpublished" {
            fs::create_dir(root.join("nix/store/unpublished"))?;
        }
        let paths = root.join("recovery-paths");
        fs::write(&paths, format!("{recovery}\n"))?;
        let mut command = store.command(&["image", "install-host"]);
        command.arg(&root).arg(paths).arg(recovery);
        if damage == "preserved" {
            command.env(
                "AIRLOCK_CLOSURE_STORE_FAILPOINT",
                "image-after-recovery-preserved",
            );
        }
        let result = common::run(&mut command, None)?;
        if damage.is_empty() {
            result.checked()?;
            assert_eq!(fs::read_dir(root.join("nix/store"))?.count(), 0);
            let retained = root.join("var/lib/airlock/recovery-store");
            assert_eq!(fs::read_dir(&retained)?.count(), 1);
            assert!(
                retained
                    .join(Path::new(recovery).file_name().unwrap())
                    .is_dir()
            );
        } else {
            assert!(!result.status.success());
            assert!(root.join(host.trim_start_matches('/')).exists());
            assert!(
                !root
                    .join("var/lib/airlock/host-store-install.json")
                    .exists()
            );
            if damage == "preserved" {
                assert!(
                    root.join("var/lib/airlock/recovery-store")
                        .join(Path::new(recovery).file_name().unwrap())
                        .is_dir()
                );
            } else {
                assert!(root.join(recovery.trim_start_matches('/')).exists());
            }
        }
    }
    Ok(())
}

/// The final builder metadata supersedes the guest-only manifest even when
/// every store object is already registered. Another registered path cannot
/// replace the frozen seed in the offline file.
#[test]
fn host_assembly_binds_the_evaluation_seed_to_the_final_input_set() -> Result<()> {
    use sha2::{Digest, Sha256};

    let seed = host_inputs()?;
    let root = seed.store.temporary.path();
    let closure = root.join("builder-closure");
    let registration = fs::read(closure.join("registration"))?;
    let evaluation = &seed.specs[0]["system"];
    let mut offline = json!({
        "schema": "airlock.sys-agent-offline-inputs.v1",
        "lock_hash": "a".repeat(64),
        "inputs": {"nixpkgs": seed.store.system},
        "evaluation_seed": evaluation,
    });
    let metadata = json!({
        "schema": "airlock.build-seed.v1",
        "inputs": {"roots": [evaluation, seed.specs[1]["system"]], "offline_inputs": offline},
        "registration_sha256": format!("{digest:x}", digest = Sha256::digest(registration)),
        "builder_nar_bytes": 126, "runtime_nar_bytes": 84, "build_only_nar_bytes": 42,
    });
    fs::write(
        closure.join("build-seed.json"),
        serde_json::to_vec(&metadata)?,
    )?;
    let assemble = |name: &str, inputs: &Value| {
        fs::write(
            closure.join("flake-inputs.json"),
            serde_json::to_vec(inputs)?,
        )?;
        common::run(
            host_command(&seed, &root.join("guest"), &root.join(name))
                .arg("--builder-closure")
                .arg(&closure),
            None,
        )
    };
    assemble("valid-seed", &offline)?.checked()?;
    let generations = root.join("valid-seed/pool/domains/shared-build-store/generations");
    let files = fs::read_dir(generations)?
        .map(|entry| entry.map(|entry| entry.path().join("flake-inputs.json")))
        .collect::<Result<Vec<_>, _>>()?;
    let installed: Vec<_> = files.iter().filter(|path| path.exists()).collect();
    let [path] = installed.as_slice() else {
        anyhow::bail!("expected a single installed offline manifest");
    };
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(path)?)?, offline);

    let mut missing = offline.clone();
    missing.as_object_mut().unwrap().remove("evaluation_seed");
    assert!(!assemble("missing-seed", &missing)?.status.success());

    offline["evaluation_seed"] = seed.specs[1]["system"].clone();
    let denied = assemble("wrong-seed", &offline)?;
    assert!(!denied.status.success());
    let message = format!(
        "{stdout}{stderr}",
        stdout = String::from_utf8_lossy(&denied.stdout),
        stderr = String::from_utf8_lossy(&denied.stderr),
    );
    assert!(message.contains("evaluation seed differs"), "{message}");
    Ok(())
}
