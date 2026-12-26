use super::*;

/// Review, preparation, activation and verification share one approval and do not repeat completed work.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_review_apply_and_verify_share_one_durable_approval() -> Result<()> {
    let machine = Machine::new()?;
    let identity = machine.approve(None)?;
    let prepared = machine.run(&["prepared-check", &machine.candidate], None, true)?;
    let result = machine.run(
        &[
            "apply",
            &machine.candidate,
            "--expected-state",
            prepared["state"].as_str().unwrap(),
        ],
        None,
        true,
    )?;
    assert_eq!(result["phase"], "complete");
    assert_eq!(
        result["observed"]["usr-home"]["running"],
        store("usr-home-system", 2)
    );
    assert_eq!(
        machine.run(
            &["review-control"],
            Some(json!({"op": "status", "request_id": identity})),
            true
        )?["status"],
        "deployment_started"
    );
    assert_eq!(machine.run(&["verify"], None, true)?["phase"], "complete");
    let recheck = || machine.run(&["prepared-check", &machine.candidate], None, true);
    let state = recheck()?["state"].clone();
    assert!(state.is_string());
    assert_eq!(machine.run(&["verify"], None, true)?["phase"], "complete");
    assert_eq!(recheck()?["state"], state);
    let shutdowns = |calls: Vec<Value>| {
        calls
            .iter()
            .filter(|call| call[0] == "qvm-shutdown")
            .count()
    };
    assert_eq!(shutdowns(machine.calls()?), 1);
    machine.apply_candidate(true)?;
    assert_eq!(shutdowns(machine.calls()?), 1);
    // The native backend takes a separate writer lock. Its checked generation and
    // the coordinator's start must still be evidenced by this exact attempt.
    let commands = machine
        .path("machine/transactions")
        .join(result["id"].as_str().context("missing deployment id")?)
        .join("commands");
    let mut started = false;
    let mut installed = false;
    for entry in fs::read_dir(commands)? {
        let command = read(entry?.path())?;
        let args = command["args"]
            .as_array()
            .context("missing command arguments")?;
        if command["program"] == "qvm-start" && command["args"] == json!(["usr-home"]) {
            assert_eq!(command["status"], 0);
            assert_eq!(command["limited"], false);
            started = true;
        }
        if args.get(2).is_some_and(|verb| verb == "ensure-store")
            && args.get(3).is_some_and(|domain| domain == "usr-home")
        {
            assert_eq!(command["status"], 0);
            assert_eq!(command["limited"], false);
            assert!(
                args.windows(2)
                    .any(|pair| pair[0] == "--generation" && pair[1] == "2")
            );
            installed = true;
        }
    }
    assert!(installed && started, "incomplete native deployment journal");
    Ok(())
}

/// A matching Linux system may report ready only after forwarding works on that same instance.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_deployment_requires_live_provider_forwarding() -> Result<()> {
    let mut machine = Machine::new()?;
    let path = machine.physical(&machine.candidate).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["usr-home"]["prefs"]["provides_network"] = json!(true);
    save(&path, &topology)?;
    machine.approve(None)?;
    machine.apply_candidate(true)?;

    machine.reload()?;
    machine.data["network_probes"] = json!(0);
    machine.data["network_failures"] = json!(1);
    // The first probe fails. The second succeeds across a restart. Only the third is admissible.
    machine.data["xid_observations"] = json!({"usr-home":[1, 1, 2, 2, 2]});
    machine.persist()?;
    let result = machine.run(&["verify"], None, true)?;
    assert_eq!(
        result["observed"]["usr-home"]["running"],
        store("usr-home-system", 2)
    );
    assert_eq!(read(machine.path("data.json"))?["network_probes"], 3);
    Ok(())
}

/// Missing approval and a changed prepared snapshot both fail before publishing an activation transaction.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_unapproved_or_stale_candidates_cannot_disrupt_vms() -> Result<()> {
    let mut machine = Machine::new()?;
    error(&machine.apply_candidate(false)?, "human-approved");
    assert!(!machine.calls()?.iter().any(|call| {
        ["qvm-shutdown", "qvm-start", "nix-env"]
            .iter()
            .any(|command| call[0] == *command)
    }));
    machine.approve(None)?;
    let prepared = machine.run(&["prepared-check", &machine.candidate], None, true)?;
    // Even identical effects and unchanged runtime state cannot authorize another
    // release at the same path between the receiver check and worker startup.
    let path = machine.physical(&machine.candidate).join("release.json");
    let original = read(&path)?;
    let mut changed = original.clone();
    changed["trashRetentionDays"] = json!(31);
    save(&path, &changed)?;
    let current = machine.run(&["prepared-check", &machine.candidate], None, true)?;
    assert_eq!(current["plan"], prepared["plan"]);
    assert_ne!(current["state"], prepared["state"]);
    error(
        &machine.run(
            &[
                "apply",
                &machine.candidate,
                "--expected-state",
                prepared["state"].as_str().unwrap(),
            ],
            None,
            false,
        )?,
        "stale",
    );
    assert!(!machine.path("machine/deployment-intent.json").exists());
    save(&path, &original)?;
    machine.data["running"] = json!([]);
    machine.persist()?;
    error(
        &machine.run(
            &[
                "apply",
                &machine.candidate,
                "--expected-state",
                prepared["state"].as_str().unwrap(),
            ],
            None,
            false,
        )?,
        "stale",
    );
    assert!(!machine.path("machine/latest.json").exists());
    Ok(())
}

/// Lock contention reports its owner, but read-only review status remains available during validation.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_machine_lock_preserves_readable_review_status() -> Result<()> {
    let machine = Machine::new()?;
    let identity = machine.approve(None)?;
    let replies = common::json(
        &mut machine.program(
            Path::new("/var/lib/airlock/bin/machine-lock-race"),
            &[&machine.candidate, &identity],
        )?,
        None,
    )?;
    assert_eq!(replies[0]["lock"]["held"], true, "{replies}");
    assert_eq!(replies[0]["lock"]["owner"], "Candidate validation");
    assert_eq!(replies[1]["status"], "busy");
    assert!(
        replies[1]["lock"]["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty())
    );
    Ok(())
}

/// Reviews reject a changed baseline, source identity or authorized VM scope before candidate binding.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_source_reviews_are_bound_to_baseline_revision_and_scope() -> Result<()> {
    for change in ["host", "revision", "scope"] {
        let machine = Machine::new()?;
        let context = machine.context("machine", None)?;
        if change == "host" {
            let path = machine.physical(&machine.baseline).join("release.json");
            let mut value = read(&path)?;
            value["revision"] = json!("1".repeat(40));
            save(path, &value)?;
            let result = machine.run(&["review-control"], Some(json!({"op": "decide", "request_id": context["request_id"],
                "decision": "approve", "scope": context["scope"], "review_fingerprint": "f".repeat(64)})), false)?;
            error(&result, "stale_review");
            continue;
        }
        machine.decide(
            &context,
            if change == "scope" {
                Some(json!({"allowed_vms": ["sys-gui"], "allow_reboot": true}))
            } else {
                None
            },
        )?;
        if change == "revision" {
            let path = machine.physical(&machine.candidate).join("release.json");
            let mut value = read(&path)?;
            value["revision"] = json!("1".repeat(40));
            save(path, &value)?;
        }
        let result = machine.run(
            &[
                "review-bind",
                context["request_id"].as_str().unwrap(),
                &machine.candidate,
            ],
            None,
            false,
        )?;
        error(
            &result,
            if change == "revision" {
                "source differs"
            } else {
                "scope"
            },
        );
    }
    Ok(())
}

/// Fresh images derive their baseline from installed source identity and the actually applied topology.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_fresh_image_review_uses_installed_source() -> Result<()> {
    let mut machine = Machine::new()?;
    let topology = read(machine.physical(&machine.baseline).join("topology.json"))?;
    fs::remove_dir_all(machine.physical(&machine.baseline))?;
    save(
        machine.path("host/etc/airlock/machine-source.json"),
        &json!({"schema": "airlock.machine-source.v1", "revision": revision(), "lockHash": lock_hash()}),
    )?;
    save(machine.path("system/current-topology.json"), &topology)?;
    let status = machine.run(&["status"], None, true)?;
    assert_eq!(status["phase"], "image-baseline");
    assert_eq!(status["revision"], revision());
    assert_eq!(status["baseline"]["initialized"], false);
    assert!(status["host_matches_selection"].is_null());
    error(&machine.run(&["verify"], None, false)?, "finish startup");
    assert!(!machine.physical(&machine.baseline).exists());

    let running = machine.path("closure-store/host/running.json");
    let mut other = machine.data["host_pool"].clone();
    other["registration_sha256"] = json!("e".repeat(64));
    save(&running, &other)?;
    error(
        &machine.run(
            &["review-control"],
            Some(json!({"op":"context", "revision":"e".repeat(40),
                "lock_hash":lock_hash(), "family":"machine", "target":null})),
            false,
        )?,
        "prepared host view differs",
    );
    assert!(!machine.physical(&machine.baseline).exists());
    save(&running, &machine.data["host_pool"])?;
    let result = machine.context("machine", None)?;
    assert_eq!(result["baseline"], revision());
    let manifest = machine.physical(&machine.baseline).join("release.json");
    assert_eq!(read(&manifest)?["lockHash"], lock_hash());
    assert_eq!(read(&manifest)?["hostPool"], machine.data["host_pool"]);
    let before = fs::read(&manifest)?;
    let verified = machine.run(&["verify"], None, true)?;
    assert_eq!(verified["status"], "passed");
    assert_eq!(verified["phase"], "image-baseline");
    assert_eq!(
        verified["observed"]["usr-home"]["running"],
        store("usr-home-system", 1)
    );
    assert_eq!(fs::read(&manifest)?, before);
    assert!(!machine.path("machine/selection.json").exists());
    assert!(!machine.path("machine/latest.json").exists());
    let status = machine.run(&["status"], None, true)?;
    assert_eq!(status["baseline"]["initialized"], true);
    assert_eq!(status["host_matches_baseline"], true);
    assert_eq!(status["baseline"]["source_matches_image"], true);

    let original_manifest = read(&manifest)?;
    let mut stale = original_manifest.clone();
    stale["hostPool"] = other;
    save(&manifest, &stale)?;
    error(
        &machine.run(&["verify"], None, false)?,
        "image baseline differs from the retained host",
    );
    let mut changed_manifest = original_manifest.clone();
    changed_manifest["host"] = json!(store("wrong-host", 1));
    save(&manifest, &changed_manifest)?;
    assert_eq!(
        machine.run(&["status"], None, true)?["host_matches_baseline"],
        false
    );
    error(
        &machine.run(&["verify"], None, false)?,
        "running host or profile",
    );
    save(&manifest, &original_manifest)?;

    let mut changed = topology;
    changed["domains"]["usr-home"]["prefs"]["memory"] = json!(4096);
    save(machine.path("system/current-topology.json"), &changed)?;
    error(
        &machine.run(&["verify"], None, false)?,
        "applied topology differs",
    );
    save(
        machine.path("system/current-topology.json"),
        &read(machine.physical(&machine.baseline).join("topology.json"))?,
    )?;
    save(
        machine.path("host/etc/airlock/machine-source.json"),
        &json!({"schema":"airlock.machine-source.v1", "revision":"c".repeat(40), "lockHash":lock_hash()}),
    )?;
    assert_eq!(
        machine.run(&["status"], None, true)?["baseline"]["source_matches_image"],
        false
    );
    error(&machine.run(&["verify"], None, false)?, "source differs");
    save(
        machine.path("host/etc/airlock/machine-source.json"),
        &json!({"schema":"airlock.machine-source.v1", "revision":revision(), "lockHash":lock_hash()}),
    )?;
    machine.data["generations"]["usr-home:1"]["system"] = json!(store("wrong-system", 1));
    machine.data["features"]["usr-home"]["airlock-system-source"] =
        json!(store("usr-home-system", 1));
    machine.persist()?;
    error(
        &machine.run(&["verify"], None, false)?,
        "generation system differs",
    );
    Ok(())
}

/// Offline planning orders inherited providers before their clients and grants no activation authority.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_offline_plan_orders_inherited_network_dependencies() -> Result<()> {
    let machine = Machine::new()?;
    for release in [&machine.baseline, &machine.candidate] {
        let path = machine.physical(release).join("topology.json");
        let mut topology = read(&path)?;
        topology["prefs"]["default_netvm"] = json!("z-network");
        topology["domains"]["z-network"] = declaration("z-network", 1);
        topology["domains"]["usr-home"]
            .as_object_mut()
            .unwrap()
            .remove("netvm");
        save(path, &topology)?;
    }
    let result = machine.run(
        &[
            "plan",
            &machine.candidate,
            "--baseline",
            &machine.baseline,
            "--running",
            "usr-home",
            "--host",
            HOST,
        ],
        None,
        true,
    )?;
    assert_eq!(result["authority"], "local-inspection-only");
    let start = result["plan"]["start"].as_array().unwrap();
    assert!(
        start.iter().position(|name| name == "z-network").unwrap()
            < start.iter().position(|name| name == "usr-home").unwrap()
    );
    Ok(())
}

/// VM plan transfer binds an actual protected guest approval without starting a machine deployment.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_guest_plan_binds_the_protected_approval() -> Result<()> {
    let mut machine = Machine::new()?;
    let path = machine.physical(&machine.baseline).join("topology.json");
    let mut topology = read(&path)?;
    topology["domains"]["usr-home"]["prefs"]["default_user"] = json!("user");
    save(path, &topology)?;
    machine.data["generations"]["usr-home:2"]["primary_account"] = json!("user");
    machine.persist()?;
    let mut receipt = machine.receipt();
    let context = machine.context("guest", Some("usr-home"))?;
    machine.decide(&context, None)?;
    receipt["review_authorization"] = context["request_id"].clone();
    let result = machine.run(
        &[
            "rpc",
            "--engine",
            &format!("{HOST}/sw/bin/airlock-dom0-service"),
            "guest-receive",
            "plan",
        ],
        Some(receipt),
        true,
    )?;
    assert_eq!(result["plan"]["changed"], json!(["usr-home"]));
    let mut found = false;
    for entry in fs::read_dir(machine.path("machine/reviews/bindings"))? {
        let binding = read(entry?.path())?;
        found |= binding["request_id"] == context["request_id"]
            && binding["release"] == result["candidate"];
    }
    assert!(found);
    assert!(!machine.path("machine/latest.json").exists());
    Ok(())
}

/// Development observations fingerprint canonical Unicode topology and keep disposable admission tests isolated.
#[test]
#[ignore = "requires explicitly prepared bubblewrap and unprivileged user namespaces"]
fn namespace_development_snapshot_is_read_only_and_canonical() -> Result<()> {
    let machine = Machine::new()?;
    let topology = json!({"domains": {}, "description": "Unicode ☃"});
    save(machine.path("system/current-topology.json"), &topology)?;
    save(
        machine.path("etc/boot-source.json"),
        &json!({"revision": revision()}),
    )?;
    fs::write(machine.path("etc/dev-mode"), "enabled")?;
    let result = machine.run(&["development-snapshot"], None, true)?;
    assert_eq!(result["host"], HOST);
    assert!(result["manifest"].is_null());
    // Canonical persistence uses sorted keys, ASCII escapes and Python-compatible separators.
    let canonical = br#"{"description": "Unicode \u2603", "domains": {}}"#;
    assert_eq!(
        result["topologyHash"],
        format!("{hash:x}", hash = Sha256::digest(canonical))
    );
    assert_eq!(result["topology"], topology);
    assert!(!machine.path("machine/transaction.json").exists());
    error(
        &machine.run(&["pool-admission-smoke"], None, false)?,
        "disposable vm-pool-admission-test profile",
    );
    assert!(!machine.path("pool-admission-smoke").exists());
    Ok(())
}
