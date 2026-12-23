//! Native VM root, private volumes and boot identity.

use super::*;

/// Supply valid source descriptors while leaving actual volume mutation to an inert command peer.
fn native_vm(setup: &Setup, name: &str) -> Result<Value> {
    let system = format!("/nix/store/{hash}-system", hash = "a".repeat(32));
    let root = format!("/nix/store/{hash}-root", hash = "b".repeat(32));
    let closure = format!("/nix/store/{hash}-closure", hash = "c".repeat(32));
    let physical = |path: &str| {
        setup
            .peers
            .path("nix-root")
            .join(path.trim_start_matches('/'))
    };
    for directory in [&system, &root, &closure] {
        fs::create_dir_all(physical(directory))?;
    }
    fs::write(physical(&system).join("init"), "system fixture")?;
    fs::set_permissions(
        physical(&system).join("init"),
        fs::Permissions::from_mode(0o755),
    )?;
    fs::write(physical(&root).join("root.img"), "root fixture")?;
    fs::write(
        physical(&closure).join("store-paths"),
        format!("{system}\n"),
    )?;
    fs::write(
        physical(&closure).join("manifest.json"),
        serde_json::to_vec(&json!({
            "schema":"airlock.store-closure-manifest.v1","name":"fixture-store","read_only":true
        }))?,
    )?;
    let kernel = setup.peers.path("vm-kernels/6.12.64-1.fc41");
    fs::create_dir_all(&kernel)?;
    for name in ["vmlinuz", "initramfs", "modules.img"] {
        fs::write(kernel.join(name), name)?;
    }
    let mut vm = domain("green", Value::Null);
    vm["prefs"] = json!({"autostart":false,"memory":1024,"virt_mode":"pvh"});
    vm["features"] = json!({"airlock-managed":"1","airlock-role":name,"qrexec":"1"});
    vm["backend"] = json!({"type":"nix-closure","template":null,
        "system":{"source":system},
        "kernel":{"name":"6.12.64-1.fc41","source":null},
        "initrd":{"name":null,"source":null},"modules":{"name":null,"source":null},
        "root":{"mode":"qubes-root-image","source":format!("{root}/root.img"),"read_only":false},
        "store":{"mode":"shared-closure","source":closure,"read_only":true,
            "view_backend":"erofs-objectmap","blob_device":"/dev/xvdf","mountpoint":"/nix/store"},
        "state":{"persistent":format!("{name}-private"),"persistent_size":8589934592_u64,"volatile":null}});
    Ok(vm)
}

/// Describe the retained image selected by the inert storage peer.
fn native_root_reply(setup: &Setup) -> Value {
    let root = &setup.topology["domains"]["usr-home"]["backend"]["root"]["source"];
    let image = setup
        .peers
        .path("nix-root")
        .join(root.as_str().unwrap().trim_start_matches('/'));
    json!({
        "domain":"usr-home-runtime-store",
        "root_source":root,
        "image":image,
        "artifact":{
            "schema":"airlock.root-artifact.v1","sha256":"d".repeat(64),"logical_bytes":65536,
            "payload_bytes":64,"format":"ext4","boot_abi":"airlock.nix-closure-root.v1"
        }
    })
}

/// New native VMs import one root, enlarge private state and delegate exactly one store materialization.
#[test]
fn native_vm_setup_coordinates_root_private_and_shared_store() -> Result<()> {
    let mut setup = Setup::new(topology(), json!({}), json!({}))?;
    setup.topology["domains"]["usr-home"] = native_vm(&setup, "usr-home")?;
    let mut features = root_features("usr-home").to_vec();
    features.extend([json!({"argc":2,"exit":1}), json!({"argc":3})]);
    setup.peers.rules("qvm-features", json!(features))?;
    setup.peers.rules(
        "qvm-create",
        json!([
            {"args":["--class","StandaloneVM","--label","green","usr-home"],
             "write":{"names":"dom0\nusr-home\n","states":"dom0|Running\nusr-home|Halted\n",
                      "classes":"dom0|AdminVM\nusr-home|StandaloneVM\n"}}
        ]),
    )?;
    let report = json!({"schema":"airlock.nix-domain-storage.v1","domain":"usr-home","volume":"store",
        "mode":"shared-closure","source":setup.topology["domains"]["usr-home"]["backend"]["store"]["source"],"read_only":true,
        "volume_created":true,"volumes_created":["store","store-data"],"view_created":true,
        "metadata_changed":true,"qubesd_restart_required":false,"qubesd_restarted":true,
        "generation":1,"closure_hash":"fixture","filesystem":"erofs","view_backend":"erofs-objectmap",
        "view_image":"/pool/view.erofs","metadata_image":"/pool/view.erofs",
        "blob_map":"/pool/view.blob-map.json","blob_volume":"store-data","blob_device":"/dev/xvdf","blob_logical_size":65536,
        "system":setup.topology["domains"]["usr-home"]["backend"]["system"]["source"],
        "root_source":setup.topology["domains"]["usr-home"]["backend"]["root"]["source"],
        "kernel_name":setup.topology["domains"]["usr-home"]["backend"]["kernel"]["name"],
        "device":"/dev/xvde", "mountpoint":"/nix/store"});
    let root = native_root_reply(&setup);
    setup.peers.rules(
        "airlock-dom0-service",
        json!([
            {"prefix":["storage","pool","resolve-root"],"stdout":format!("{root}\n")},
            {"prefix":["storage","domain","ensure-store"],"stdout":format!("{report}\n")},
            {"prefix":["storage","domain","verify-native-volumes"]}
        ]),
    )?;
    setup.peers.rules("qvm-volume", json!([
        {"prefix":["info"],"stdout":"pool varlibqubes\nvid appvms/usr-home/private\nrw True\nsize 2147483648\nusage 0\n"},
        {}
    ]))?;
    for mode in ["--plan", "--apply"] {
        let result = setup.run(mode)?;
        for (key, expected) in [
            ("domains_changed", 1),
            ("root_images_changed", 1),
            ("store_volumes_changed", 2),
            ("state_volumes_changed", 1),
            ("store_views_changed", 1),
            ("unsupported_domains_count", 0),
        ] {
            assert_eq!(result[key], expected, "{mode} {key}");
        }
    }
    let calls = setup.peers.calls()?;
    assert_eq!(
        calls
            .iter()
            .filter(|call| call["command"] == "airlock-dom0-service"
                && call["args"][2] == "ensure-store")
            .count(),
        1
    );
    assert!(calls.iter().any(|call| call["command"] == "qvm-volume"
        && call["args"] == json!(["resize", "usr-home:private", "8589934592"])));

    // Publish the next boot identity only after root, private and shared-store work finishes.
    let root_import = calls
        .iter()
        .position(|call| call["command"] == "qvm-volume" && call["args"][0] == "import")
        .context("missing root import")?;
    let private_resize = calls
        .iter()
        .position(|call| call["command"] == "qvm-volume" && call["args"][0] == "resize")
        .context("missing private resize")?;
    let store_install = calls
        .iter()
        .position(|call| {
            call["command"] == "airlock-dom0-service" && call["args"][2] == "ensure-store"
        })
        .context("missing store installation")?;
    let boot_identity = calls
        .iter()
        .position(|call| {
            call["command"] == "qvm-features"
                && call["args"][1] == "airlock-system-source"
                && call["args"].as_array().is_some_and(|args| args.len() == 3)
        })
        .context("missing boot identity publication")?;
    assert!(root_import < private_resize);
    assert!(private_resize < store_install);
    assert!(store_install < boot_identity);

    // A halted VM with unavailable capacity must not acquire resizing permission.
    setup
        .peers
        .rules("qvm-volume", json!([{"prefix":["info"],"exit":1}, {}]))?;
    let output = common::run(&mut setup.command("--apply")?, None)?;
    assert!(!output.status.success());
    assert!(
        setup.result()?["reason"]
            .as_str()
            .unwrap()
            .contains("private capacity")
    );
    assert_eq!(
        setup
            .peers
            .calls()?
            .iter()
            .filter(|call| call["command"] == "qvm-volume" && call["args"][0] == "resize")
            .count(),
        1
    );
    // A killed backend can leave its Qubes helper alive. Recovery must wait until that
    // helper relinquishes the writer, even after the coordinating process is gone.
    use std::time::Duration;
    setup.peers.rules(
        "qvm-volume",
        json!([
            {"prefix":["import"], "write":{"import-in-progress":"1"}, "wait_for":"release-import"}
        ]),
    )?;
    let mut backend = airlock_nix_core::runtime::process::OwnedChild(
        setup
            .command("--apply")?
            .args(["--backend-only", "usr-home"])
            .spawn()?,
    );
    let wait = Duration::from_secs(10);
    airlock_tests::process::wait_for(wait, "root import to start", || {
        anyhow::ensure!(
            backend.0.try_wait()?.is_none(),
            "backend exited before root import"
        );
        Ok(setup.peers.path("import-in-progress").try_exists()?)
    })?;
    backend.0.kill()?;
    backend.0.wait()?;
    let lock = fs::File::open(setup.peers.path("state/root-import-locks/usr-home"))?;
    assert!(matches!(
        lock.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    fs::write(setup.peers.path("release-import"), "")?;
    airlock_tests::process::wait_for(wait, "root import lock release", || match lock.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
    })?;
    Ok(())
}

/// Running native VMs defer root, store and boot identity changes together without partial mutation.
#[test]
fn running_vm_keeps_its_root_store_and_boot_identity_until_restart() -> Result<()> {
    let mut setup = Setup::new(topology(), json!({}), json!({}))?;
    let mut vm = native_vm(&setup, "usr-home")?;
    vm["features"]["airlock-system-source"] = vm["backend"]["system"]["source"].clone();
    vm["features"]["airlock-store-generation"] = json!("new-generation");
    setup.topology["domains"]["usr-home"] = vm;
    let resolved = native_root_reply(&setup);
    setup.peers.rules(
        "airlock-dom0-service",
        json!([
            {"prefix":["storage","pool","resolve-root"],"stdout":format!("{resolved}\n")}
        ]),
    )?;
    let system = setup.peers.path("old-system").display().to_string();
    let root = setup.peers.path("old-root").display().to_string();
    let closure = setup.peers.path("old-closure").display().to_string();
    setup.peers.rules("qvm-ls", json!([
        {"args":["--raw-data","--fields","NAME","--no-spinner"],"stdout":"usr-home\n"},
        {"args":["--raw-data","--fields","NAME,STATE","--no-spinner"],"stdout":"usr-home|Running\n"},
        {"args":["--raw-data","--fields","NAME,CLASS","--no-spinner"],"stdout":"usr-home|StandaloneVM\n"}
    ]))?;
    let mut prefs = Vec::new();
    for (key, value) in [
        ("label", "green"),
        ("netvm", "none"),
        ("autostart", "False"),
        ("memory", "1024"),
        ("virt_mode", "pvh"),
        ("kernel", "6.12.64-1.fc41"),
    ] {
        prefs.push(json!({"args":["usr-home",key],"stdout":format!("{value}\n")}));
    }
    prefs.push(json!({"args":["usr-home","kernelopts"],"stdout":format!("console=hvc0 init=/sbin/init airlock.system={system} airlock.storedev=/dev/xvde airlock.storefmt=erofs airlock.storeblobdev=/dev/xvdf\n")}));
    setup.peers.rules("qvm-prefs", json!(prefs))?;
    let mut features = Vec::new();
    for (key, value) in [
        ("airlock-system-source", system.as_str()),
        ("airlock-root-source", root.as_str()),
        ("airlock-store-source", closure.as_str()),
        ("airlock-backend", "nix-closure"),
        ("airlock-store-mode", "shared-closure"),
        ("airlock-managed", "1"),
        ("airlock-role", "usr-home"),
        ("qrexec", "1"),
    ] {
        features.push(json!({"args":["usr-home",key],"stdout":format!("{value}\n")}));
    }
    features.push(json!({"argc":2,"exit":1}));
    setup.peers.rules("qvm-features", json!(features))?;
    fs::write(
        setup.peers.path("qubes.xml"),
        r#"<qubes><domains><domain><properties>
      <property name="name">usr-home</property><property name="netvm"/>
    </properties></domain></domains></qubes>"#,
    )?;
    let result = setup.run("--apply")?;
    assert_eq!(result["restart_required"], true);
    for key in [
        "root_images_changed",
        "store_volumes_changed",
        "store_views_changed",
    ] {
        assert_eq!(result[key], 0, "{key}");
    }
    assert!(
        result["live_actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|action| action["type"] == "qrexec-policy")
    );
    let actions = result["restart_actions"].as_array().unwrap();
    for kind in ["domain-root", "domain-store", "domain-system"] {
        assert!(
            actions.iter().any(|action| action["type"] == kind),
            "{kind}: {actions:?}"
        );
    }
    assert!(
        !setup
            .peers
            .calls()?
            .iter()
            .any(
                |call| (call["command"] == "qvm-volume" && call["args"][0] == "import")
                    || (call["command"] == "airlock-dom0-service"
                        && call["args"][2] == "ensure-store")
            )
    );
    Ok(())
}
