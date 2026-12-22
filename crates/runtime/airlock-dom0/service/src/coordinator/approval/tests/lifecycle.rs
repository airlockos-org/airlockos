use super::*;

/// Rollback before selection must still account for the attempted candidate's VMs.
pub(super) fn rollback_before_selection() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut topology = lifecycle_topology(&fixture)?;
    topology
        .domains
        .retain(|name, _| name.as_str() == "usr-home");
    state::save(&fixture.release.path.join("topology.json"), &topology)?;
    fixture.release = Release::load(&fixture.release.path)?;
    let (record, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&record, checked)?;
    let decision = fixture
        .coordinator
        .recovery_decision(&record, airlock_deployment_core::recovery::Mode::Rollback)?;
    let baseline = Release::load(Path::new(decision.releases().1.path()))?;
    let running = BTreeSet::from(["usr-home".parse()?]);
    let plan = fixture
        .coordinator
        .make_plan(&baseline, &fixture.baseline, &running, true)?;
    assert!(plan.stop.contains(&"usr-home".parse()?));
    Ok(())
}

/// Round-trip a planner-generated native settings change through scope and dom0 authorization.
pub(super) fn reviewed_firewall_change() -> Result<()> {
    use airlock_nix_core::hermit_artifact::{Application, AuthorityMode, Descriptor, Schema};
    use airlock_nix_core::runtime::protocol::{
        FIREWALL_SETTINGS_FILE, FIREWALL_SETTINGS_SOURCE, FirewallSettingsSchema,
        FirewallSettingsUpdate,
    };

    let fixture = Fixture::new()?;
    let firewall = "sys-firewall".parse::<GuestName>()?;
    let settings = airlock_firewall_parameters::Document::default();
    let system = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-firewall";
    let artifact = Descriptor {
        schema: Schema::V1,
        executable: format!("{system}/kernel.elf").parse()?,
        bytes: 1024,
        sha256: "a".repeat(64).parse()?,
        source_revision: fixture.release.manifest.revision.clone(),
        integration_revision: "b".repeat(40).parse()?,
        build_lock: fixture.release.manifest.lock_hash.clone(),
        authority: AuthorityMode::Disconnected,
        application: Application::Firewall,
    };
    let mut before = lifecycle_topology(&fixture)?;
    before.domains.retain(|name, _| name.as_str() == "sys-net");
    before
        .domains
        .get_mut(&"sys-net".parse()?)
        .unwrap()
        .prefs
        .provides_network = Some(crate::model::BootFlag::Boolean(true));
    before.domains.insert(
        firewall.clone(),
        serde_json::from_value(json!({
            "class": "HermitVM", "netvm": "sys-net", "template": null,
            "prefs": {"provides_network": true, "memory": 256, "maxmem": 256,
                    "virt_mode": "pvh", "kernel": "", "vcpus": 1, "guivm": null, "audiovm": null},
            "features": {"qrexec": "", "gui": ""},
            "backend": {"type": "hermit", "system": {"source": system}, "artifact": artifact}
        }))?,
    );
    let set = |topology: &mut Topology, value| {
        set_feature(
            topology.domains.get_mut(&firewall).unwrap(),
            airlock_firewall_parameters::FEATURE,
            json!(
                airlock_firewall_parameters::encode(value)
                    .map_err(|_| anyhow::anyhow!("invalid test settings"))?
            ),
        )
    };
    set(&mut before, settings)?;
    set_feature(
        before.domains.get_mut(&firewall).unwrap(),
        FIREWALL_SETTINGS_SOURCE,
        json!(FIREWALL_SETTINGS_FILE),
    )?;
    let mut after = before.clone();
    set(
        &mut after,
        airlock_firewall_parameters::Document {
            report_interval_seconds: 15,
            ..settings
        },
    )?;

    let plan = planning::plan(
        &before,
        &after,
        &BTreeSet::from([firewall.clone()]),
        &[],
        false,
    )?;
    let wire = serde_json::to_value(plan)?;
    let plan: Plan = serde_json::from_value(wire.clone())?;
    let change = &plan.firewall_parameters[&firewall];
    assert_eq!(
        change.before.unwrap().document().report_interval_seconds,
        30
    );
    assert_eq!(change.after.unwrap().document().report_interval_seconds, 15);
    assert!(change.executable_unchanged && change.restart_required);
    assert_eq!(plan.stop, std::slice::from_ref(&firewall));
    assert!(plan.stage.is_empty());

    let mut approval = fixture.approval()?;
    let binding = ReleaseBinding {
        request_id: approval.request_id.clone(),
        release: ReleasePath::from_path(&fixture.release.path)?,
        revision: fixture.release.manifest.revision.clone(),
        lock_hash: fixture.release.manifest.lock_hash.clone(),
    };
    let activate = |approval: &ApprovalRecord| {
        check_review(
            approval,
            &binding,
            &fixture.release,
            &plan,
            Some(&approval.baseline_state),
            None,
            PlanBinding::new("firewall parameter fixture".into()),
        )
    };
    assert!(approval.scope.check(&plan).is_err());
    assert!(activate(&approval).is_err());
    approval.scope = airlock_nix_core::review::Scope::new(
        vec![firewall.clone().into(), "sys-net".parse()?],
        false,
    )?;
    approval.scope.check(&plan)?;
    activate(&approval)?;

    let mut invalid = wire;
    invalid["firewall_parameters"]["sys-firewall"]["after"]["report_interval_seconds"] = json!(0);
    assert!(serde_json::from_value::<Plan>(invalid).is_err());

    // Use the production candidate path with a finite inventory and an existing host pin.
    let helpers = Path::new("/var/lib/airlock/helpers");
    fs::create_dir_all(helpers)?;
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing Rust command peer")?;
    for program in ["qvm-ls", "nix-store"] {
        std::os::unix::fs::symlink(&peer, helpers.join(program))?;
    }
    state::save(
        &helpers.join("replies.json"),
        &json!({"commands": {
            "qvm-ls": [{"args": ["--raw-data", "--fields", "NAME,STATE"],
                "stdout": "sys-net|Running\nsys-firewall|Running\n"}],
            "nix-store": [{"prefix": ["--add-root"], "contains": "--realise", "argc": 4}],
        }}),
    )?;
    fs::write("/etc/airlock/machine-profile", "usb-lab\n")?;
    let manifest_path = fixture.baseline.path.join("release.json");
    let mut baseline_manifest: Value = state::read(&manifest_path)?;
    baseline_manifest
        .as_object_mut()
        .unwrap()
        .remove("stagedGenerations");
    baseline_manifest["profile"] = json!("usb-lab");
    baseline_manifest["revision"] = json!("f".repeat(40));
    state::save(&manifest_path, &baseline_manifest)?;
    state::save(
        &fixture.baseline.path.join("topology.json"),
        &serde_json::to_value(&before)?,
    )?;
    let snapshot = fixture
        .coordinator
        .state
        .join("candidates/previous/topology.json");
    state::directory(snapshot.parent().unwrap())?;
    state::save(&snapshot, &before)?;
    assert!(crate::hermit::matching_generation(
        &fixture.coordinator.state,
        &firewall,
        &before,
        &snapshot
    ));
    assert!(!crate::hermit::matching_generation(
        &fixture.coordinator.state,
        &firewall,
        &after,
        &snapshot
    ));
    let untrusted = fixture.coordinator.state.join("other.json");
    state::save(&untrusted, &before)?;
    assert!(!crate::hermit::matching_generation(
        &fixture.coordinator.state,
        &firewall,
        &before,
        &untrusted
    ));
    let (selected, fingerprint) = fixture.coordinator.review_baseline()?;
    approval.baseline_state = fingerprint;
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let mut request = FirewallSettingsUpdate {
        schema: FirewallSettingsSchema::V1,
        baseline: airlock_nix_core::identity::SourceIdentity {
            revision: selected.manifest.revision.clone(),
            lock_hash: selected.manifest.lock_hash.clone(),
        },
        candidate: airlock_nix_core::identity::SourceIdentity {
            revision: approval.binding.revision.clone(),
            lock_hash: approval.binding.lock_hash.clone(),
        },
        before: change.before.unwrap(),
        after: change.after.unwrap(),
        review_authorization: fixture.request.clone(),
    };
    let path = fixture.coordinator.firewall_settings_candidate(&request)?;
    let candidate = Release::load(path.as_path())?;
    let staged =
        state::read::<BTreeMap<GuestName, GenerationId>>(&candidate.path.join("staged.json"))?;
    assert!(staged.is_empty());
    assert_eq!(staged, candidate.manifest.staged_generations);
    assert_eq!(candidate.manifest.host, selected.manifest.host);
    assert!(candidate.matches_topology(&serde_json::to_value(after)?));
    assert_eq!(
        candidate.topology.domains[&firewall].backend,
        selected.topology.domains[&firewall].backend
    );
    request.before = request.after;
    assert!(
        fixture
            .coordinator
            .firewall_settings_candidate(&request)
            .is_err()
    );
    fs::remove_file("/etc/airlock/machine-profile")?;
    for program in ["qvm-ls", "nix-store"] {
        fs::remove_file(helpers.join(program))?;
    }
    Ok(())
}
