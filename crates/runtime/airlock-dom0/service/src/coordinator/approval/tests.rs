//! Exercise the production handoff with real durable files in an isolated dom0 namespace.
//! Child exits model crashes; injected post-write errors model uncertain publication.

use super::*;
use policy::{check_review, decision};
use std::process::Command;

/// Edit a feature in the fixture's wire document and re-decode the declaration.
fn set_feature(domain: &mut Domain, key: &str, value: Value) -> Result<()> {
    let mut features = serde_json::to_value(&domain.features)?;
    features[key] = value;
    domain.features = serde_json::from_value(features)?;
    Ok(())
}

struct Fixture {
    // The creating process owns cleanup; reopened workers borrow its records.
    _directory: Option<tempfile::TempDir>,
    // Real coordinator using production journal and review persistence.
    coordinator: Coordinator,
    // Candidate whose exact contents are bound into the operation.
    release: Release,
    // Prior machine generation supplying the reviewed baseline.
    baseline: Release,
    // Protected approval request filename identity.
    request: airlock_nix_core::identity::ReviewId,
}

impl Fixture {
    /// Build a minimal reviewed candidate without invoking any VM or storage helper.
    fn new() -> Result<Self> {
        let directory = tempfile::tempdir_in("/var/lib/airlock")?;
        let coordinator = Coordinator::new(directory.path().to_owned());
        let host = state::host()?;
        let manifest = json!({
            "schema": "airlock.machine-release.v1", "profile": "test",
            "host": host, "setup": format!("{host}/bin/setup"),
            "revision": "a".repeat(40), "lockHash": "b".repeat(64),
            "retireDomains": [], "trashRetentionDays": 30,
        });
        let topology = json!({"schema": "airlock.qubes-topology.v1", "kernels": {}, "prefs": {}, "domains": {}});
        for name in ["candidates/new", "baseline"] {
            state::save(&directory.path().join(name).join("release.json"), &manifest)?;
            state::save(
                &directory.path().join(name).join("topology.json"),
                &topology,
            )?;
        }
        let release = Release::load(&directory.path().join("candidates/new"))?;
        let baseline = Release::load(&directory.path().join("baseline"))?;
        let fingerprint = state::digest(&json!({
            "selection": null, "boot_id": state::boot_id()?, "host": host,
            "revision": baseline.manifest.revision, "lock_hash": baseline.manifest.lock_hash,
        }))?;
        let approval: ApprovalRecord = serde_json::from_value(json!({
            "request_id": "c".repeat(64),
            "binding": {"revision": "a".repeat(40), "lock_hash": "b".repeat(64), "family": "machine", "target": null},
            "review_fingerprint": "d".repeat(64), "baseline_state": fingerprint,
            "scope": {"allowed_vms": ["usr-home"], "allow_reboot": true}, "status": "approved",
        }))?;
        let binding = ReleaseBinding {
            request_id: approval.request_id.clone(),
            release: ReleasePath::from_path(&release.path)?,
            revision: release.manifest.revision.clone(),
            lock_hash: release.manifest.lock_hash.clone(),
        };
        let key = format!(
            "{:x}",
            Sha256::digest(release.path.as_os_str().as_encoded_bytes())
        );
        state::save(
            &directory
                .path()
                .join("reviews/bindings")
                .join(format!("{key}.json")),
            &binding,
        )?;
        state::save(&coordinator.review_path(&approval.request_id), &approval)?;
        Ok(Self {
            _directory: Some(directory),
            coordinator,
            release,
            baseline,
            request: approval.request_id,
        })
    }

    /// Reopen files after a worker exits; no in-memory authorization survives.
    fn reopen(path: &Path) -> Result<Self> {
        Ok(Self {
            _directory: None,
            coordinator: Coordinator::new(path.to_owned()),
            release: Release::load(&path.join("candidates/new"))?,
            baseline: Release::load(&path.join("baseline"))?,
            request: "c".repeat(64).parse()?,
        })
    }

    /// Run the real authorization checks and construct the same preflight intent as activation.
    fn intent(
        &self,
        previous: Option<&Record>,
        id: &str,
    ) -> Result<(Record, AuthorizedDeployment)> {
        self.intent_plan(
            previous,
            id,
            Plan {
                configure: self.release.topology.domains.keys().cloned().collect(),
                ..Plan::default()
            },
        )
    }

    /// Bind a supplied planner result through the real checked operation constructor.
    fn intent_plan(
        &self,
        previous: Option<&Record>,
        id: &str,
        plan: Plan,
    ) -> Result<(Record, AuthorizedDeployment)> {
        let authorization = self.coordinator.authorize(
            &self.release,
            &self.baseline,
            &plan,
            previous,
            Access::request(false)?,
        )?;
        let id = TransactionId::try_from(id.to_owned())?;
        let authorization = if let Some(previous) = previous {
            authorization.recover(
                &id,
                self.coordinator
                    .recovery_decision(previous, airlock_deployment_core::recovery::Mode::Resume)?,
            )?
        } else {
            authorization.operation(&id)?
        };
        let operation = authorization.record()?;
        let snapshot = GuestGenerationSnapshot {
            operation: operation.clone(),
            release: ReleasePath::from_path(&self.release.path)?,
            fingerprint: self.release.fingerprint().clone(),
            entries: self
                .release
                .topology
                .domains
                .iter()
                .map(|(domain, declaration)| {
                    if declaration.backend.hermit().is_some() {
                        GuestGenerationEntry::NonNative {
                            domain: domain.clone(),
                        }
                    } else {
                        GuestGenerationEntry::Existing {
                            domain: domain.clone(),
                        }
                    }
                })
                .collect(),
        };
        let record = Record {
            intent: DeploymentIntent {
                id,
                boot_id: state::boot_id()?,
                release: ReleasePath::from_path(&self.release.path)?,
                previous: ReleasePath::from_path(&self.baseline.path)?,
                revision: self.release.manifest.revision.clone(),
                plan,
                native_coordinator: NativeVersion::V3,
                release_fingerprint: self.release.fingerprint().clone(),
                previous_fingerprint: self.baseline.fingerprint().clone(),
                operation,
                guest_generations: vec![snapshot],
                recovery_of: previous.map(|r| r.intent.id.clone()),
                gui_preserved: None,
                administrative: None,
            },
            progress: DeploymentProgress::preflight(),
        };
        Ok((record, authorization))
    }

    /// Read protected status independently of the current transaction journal.
    fn approval(&self) -> Result<ApprovalRecord> {
        state::read(&self.coordinator.review_path(&self.request))
    }
}

/// Run durable I/O in a private root namespace; production ownership checks stay enabled.
#[test]
#[ignore = "requires bubblewrap and make native-test-fixtures-build; CI prepares both"]
fn durable_handoff() -> Result<()> {
    if let Ok(path) = std::env::var("AIRLOCK_DURABLE_TEST_WORKER") {
        return crash_worker(Path::new(&path));
    }
    if std::env::var_os("AIRLOCK_DURABLE_TEST_NAMESPACE").is_some() {
        fs::create_dir_all("/etc/airlock")?;
        fs::write("/etc/airlock/review-required", b"v1")?;
        return scenarios();
    }
    let temporary = tempfile::tempdir()?;
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .expect("test executable")
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("airlock-test-peer")
        });
    ensure!(
        peer.is_file(),
        "run make native-test-fixtures-build NATIVE_BUILD_PROFILE=dev before durable_handoff"
    );
    let store_view = tempfile::tempdir()?;
    let host = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-durable-test-host";
    fs::create_dir(
        store_view
            .path()
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-durable-test-host"),
    )?;
    if Path::new("/nix/store").is_dir() {
        for entry in fs::read_dir("/nix/store")? {
            let name = entry?.file_name();
            std::os::unix::fs::symlink(
                Path::new("/var/reference-store").join(&name),
                store_view.path().join(name),
            )?;
        }
    }
    let mut command = Command::new("bwrap");
    command
        .args([
            "--die-with-parent",
            "--unshare-user",
            "--uid",
            "0",
            "--gid",
            "0",
            "--ro-bind",
            "/",
            "/",
            "--tmpfs",
            "/var",
            "--dir",
            "/var/lib",
            "--bind",
        ])
        .arg(temporary.path())
        .arg("/var/lib/airlock")
        .args([
            "--tmpfs",
            "/etc",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--symlink",
            host,
            "/run/current-system",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]);
    if Path::new("/nix/store").is_dir() {
        command.args(["--ro-bind", "/nix/store", "/var/reference-store"]);
    }
    let output = command
        .args(["--tmpfs", "/nix", "--ro-bind"])
        .arg(store_view.path())
        .arg("/nix/store")
        // Cargo artifacts may live below /run/media, hidden by the private /run.
        .arg("--ro-bind")
        .arg(std::env::current_exe()?)
        .arg(std::env::current_exe()?)
        .arg("--ro-bind")
        .arg(&peer)
        .arg(&peer)
        .arg(std::env::current_exe()?)
        .args([
            "--exact",
            "coordinator::approval::tests::durable_handoff",
            "--ignored",
            "--nocapture",
        ])
        .env("AIRLOCK_DURABLE_TEST_NAMESPACE", "1")
        .env("TMPDIR", "/tmp")
        .env("AIRLOCK_TEST_PEER_BIN", peer)
        .env(
            "AIRLOCK_TEST_REPLIES",
            "/var/lib/airlock/helpers/replies.json",
        )
        .env(
            "PATH",
            format!(
                "/var/lib/airlock/helpers:{path}",
                path = std::env::var("PATH")?
            ),
        )
        .output()?;
    ensure!(
        output.status.success(),
        "namespace tests failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// Include complete checked selections in the same journal writes exercised by crash injection.
fn pin_intent(
    fixture: &Fixture,
    record: &mut Record,
    previous: Option<&Record>,
    authorization: &AuthorizedDeployment,
) -> Result<airlock_deployment_core::storage::staging::persistence::PinnedGenerations> {
    fixture.coordinator.pin_images(
        &fixture.release,
        &mut record.intent,
        previous.map(|r| &r.intent),
        authorization.storage_plan(),
    )
}

/// Exit at a requested real persistence boundary or return an uncertain write error.
fn crash_worker(path: &Path) -> Result<()> {
    let fixture = Fixture::reopen(path)?;
    let (mut record, authorization) = fixture.intent(None, "100")?;
    let pinned = pin_intent(&fixture, &mut record, None, &authorization)?;
    let boundary: usize = std::env::var("AIRLOCK_DURABLE_TEST_BOUNDARY")?.parse()?;
    let uncertain = std::env::var_os("AIRLOCK_DURABLE_TEST_UNCERTAIN").is_some();
    let mut writes = 0;
    let result =
        fixture
            .coordinator
            .publish_intent_with(&record, authorization, &mut |path, value| {
                if writes == boundary && !uncertain {
                    std::process::exit(86);
                }
                state::save(path, &value)?;
                if writes == boundary && uncertain {
                    bail!("injected post-publication I/O error");
                }
                writes += 1;
                Ok(())
            });
    if uncertain {
        ensure!(
            result.is_err(),
            "uncertain publication must not yield execution authority"
        );
        return Ok(());
    }
    let mut durable = result?;
    durable
        .begin(&record)?
        .activate_pinned(&Deployment::new(record.clone())?, pinned)?;
    if boundary == 4 {
        std::process::exit(86);
    }
    // An idempotent simulated external service records the requested target.
    // Its outcome exists independently of the coordinator's completion journal.
    state::save(
        &path.join("external.json"),
        &json!({"selected": record.intent.release}),
    )?;
    std::process::exit(86);
}

/// Cover each distinct handoff boundary, ambiguity, repeated recovery and invalid authority.
fn scenarios() -> Result<()> {
    // The service must still enforce dom0 ownership and permissions before replacement.
    let publication = tempfile::tempdir_in("/var/lib/airlock")?;
    let path = publication.path().join("record.json");
    state::save(&path, &json!("original"))?;
    std::os::unix::fs::symlink(&path, publication.path().join("alias"))?;
    assert!(state::save(&publication.path().join("alias"), &json!("changed")).is_err());
    assert_eq!(state::read::<String>(&path)?, "original");
    let fixture = Fixture::new()?;
    let approval = fixture.approval()?;
    let original = state::digest(&json!({
        "request_id": approval.request_id,
        "binding": approval.binding,
        "review_fingerprint": approval.review_fingerprint,
        "baseline_state": approval.baseline_state,
        "scope": approval.scope,
    }))?;
    assert_eq!(decision(&approval)?.as_str(), original);
    let baseline = &fixture.baseline;
    let manifest: Value = state::read(&baseline.path.join("release.json"))?;
    assert_eq!(
        baseline.fingerprint().as_str(),
        state::digest(&json!({"manifest":manifest,"topology":baseline.topology_document()}))?
    );
    assert_eq!(
        state::release_key(baseline)?,
        state::digest(&json!({
            "host": baseline.manifest.host,
            "setup": baseline.manifest.setup,
            "topology": baseline.topology_document(),
        }))?
    );
    let original = state::digest(&json!({
        "selection": fixture.coordinator.journal().selection()?,
        "boot_id": state::boot_id()?,
        "host": state::host()?,
        "revision": baseline.manifest.revision,
        "lock_hash": baseline.manifest.lock_hash,
    }))?;
    assert_eq!(
        fixture
            .coordinator
            .review_baseline_fingerprint(baseline)?
            .as_str(),
        original,
    );
    let (record, _) = fixture.intent(None, "104")?;
    let original = state::digest(&json!({
        "release": record.intent.release.as_path(),
        "baseline": record.intent.previous.as_path(),
        "fingerprint": record.intent.release_fingerprint,
        "previous_fingerprint": record.intent.previous_fingerprint,
        "revision": record.intent.revision,
        "plan": record.intent.plan,
    }))?;
    assert_eq!(record_plan_binding(&record.intent)?, original);

    preparation_defers_maintenance()?;
    started_without_intent()?;
    reviewed_firewall_change()?;
    verified_adapter()?;
    effect_requests()?;
    configuration_requests()?;
    shutdown_requests()?;
    rollback_before_selection()?;
    for (boundary, uncertain) in [
        (0, false),
        (1, false),
        (2, false),
        (3, false),
        (4, false),
        (5, false),
        (0, true),
        (1, true),
        (2, true),
        (3, true),
    ] {
        let fixture = Fixture::new()?;
        let mut child = Command::new(std::env::current_exe()?);
        child
            .args([
                "--exact",
                "coordinator::approval::tests::durable_handoff",
                "--ignored",
                "--nocapture",
            ])
            .env("AIRLOCK_DURABLE_TEST_WORKER", &fixture.coordinator.state)
            .env("AIRLOCK_DURABLE_TEST_BOUNDARY", boundary.to_string());
        if uncertain {
            child.env("AIRLOCK_DURABLE_TEST_UNCERTAIN", "1");
        }
        let output = child.output()?;
        ensure!(
            output.status.code() == Some(if uncertain { 0 } else { 86 }),
            "worker failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let mut current = fixture.coordinator.journal().current()?;
        assert_eq!(current.is_some(), boundary > 0 || uncertain);
        if current.is_none() {
            assert_eq!(fixture.approval()?.status, ApprovalStatus::Approved);
        }
        let mut operation = current.as_ref().map(|r| r.intent.operation.clone());
        for attempt in ["101", "102", "103"] {
            let (mut record, checked) = fixture.intent(current.as_ref(), attempt)?;
            let pinned = pin_intent(&fixture, &mut record, current.as_ref(), &checked)?;
            let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
            durable
                .begin(&record)?
                .activate_pinned(&Deployment::new(record.clone())?, pinned)?;
            let saved = fixture
                .coordinator
                .journal()
                .current()?
                .context("published intent missing")?;
            assert_eq!(saved.intent.id, record.intent.id);
            assert!(!saved.intent.guest_generations.is_empty());
            if let Some(previous) = &current {
                assert_eq!(
                    serde_json::to_value(&saved.intent.guest_generations)?,
                    serde_json::to_value(&previous.intent.guest_generations)?
                );
            }
            if let Some(expected) = &operation {
                assert_eq!(&saved.intent.operation, expected);
            }
            operation = Some(saved.intent.operation.clone());
            assert_eq!(
                fixture.approval()?.deployment_operation.as_ref(),
                Some(&saved.intent.operation.id)
            );
            // Reconcile an uncertain external result before requesting it again.
            let external = fixture.coordinator.state.join("external.json");
            if let Some(observed) = state::optional::<Value>(&external)? {
                assert_eq!(observed["selected"], json!(record.intent.release));
            } else {
                state::save(&external, &json!({"selected": record.intent.release}))?;
            }
            record.progress.phase = Phase::Failed;
            record.progress.details.error = Some("external outcome requires reconciliation".into());
            durable.operation.advance(Event::Interrupted);
            assert!(durable.check(&record).is_err());
            fixture.coordinator.journal().persist(&record)?;
            current = Some(record);
        }
        let mut complete = current.context("recovered record missing")?;
        complete.progress.phase = Phase::Complete;
        fixture.coordinator.journal().persist(&complete)?;
        assert_eq!(
            fixture
                .coordinator
                .journal()
                .current()?
                .unwrap()
                .progress
                .phase,
            Phase::Complete
        );
    }
    invalid_authority()?;
    let fixture = Fixture::new()?;
    let (mut selecting, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&selecting, checked)?;
    selecting.progress.phase = Phase::HostBootSelection;
    selecting.progress.verified_at = Some(42.0);
    selecting.progress.details.boot_binding = Some("a".repeat(64).parse()?);
    fixture.coordinator.journal().persist(&selecting)?;
    let mut boot = selecting.clone();
    boot.progress.phase = Phase::RebootRequired;
    state::save(&fixture.coordinator.state.join("latest.json"), &boot)?;
    let current = fixture.coordinator.journal().current()?.unwrap();
    state::same_intent(&current, &selecting)?;
    assert_eq!(current.progress.phase, Phase::RebootRequired);
    damaged_records()?;
    recovery_publication()?;
    Ok(())
}

/// Rollback before selection must still account for the attempted candidate's VMs.
fn rollback_before_selection() -> Result<()> {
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

/// Declare a small protected topology for lifecycle dependency and observation scenarios.
fn lifecycle_topology(fixture: &Fixture) -> Result<Topology> {
    let mut topology = fixture.release.topology_document().clone();
    let host = fixture.release.manifest.host.as_str();
    let domain = json!({
        "class": "StandaloneVM", "netvm": null, "template": null,
        "backend": {
            "type": "nix-closure", "system": {"source": host},
            "root": {"source": format!("{host}/root.img")}, "kernel": {"name": "test"},
            "store": {"source": host, "mode": "shared-closure", "mountpoint": "/nix/store",
                "device": "/dev/xvde", "blobDevice": "/dev/xvdf", "viewBackend": "erofs-objectmap"},
        },
    });
    topology["domains"]["usr-home"] = domain.clone();
    topology["domains"]["sys-net"] = domain.clone();
    topology["domains"]["sys-gui"] = domain;
    Ok(serde_json::from_value(topology)?)
}

/// Round-trip a planner-generated native settings change through scope and dom0 authorization.
fn reviewed_firewall_change() -> Result<()> {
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

/// Supply only the preceding acknowledgments for isolated request-boundary tests.
fn reach_stop(dispatch: &mut Dispatch<'_>) {
    for receipt in [
        Evidence::Staged,
        Evidence::BootPrepared,
        Evidence::SelectionSaved,
    ] {
        dispatch.observe(receipt);
    }
    assert_eq!(dispatch.command(), DeploymentCommand::Stop);
}

fn reach_start(dispatch: &mut Dispatch<'_>) {
    reach_stop(dispatch);
    for receipt in [
        Evidence::Stopped,
        Evidence::Retired,
        Evidence::Configured,
        Evidence::Restored,
    ] {
        dispatch.observe(receipt);
    }
    assert_eq!(dispatch.command(), DeploymentCommand::Start);
}

/// Exercise the complete production adapter with a bounded fake Qubes executable.
/// The fake records no VM effects; the real command journal records exact dispatch arguments.
fn effect_requests() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut topology = lifecycle_topology(&fixture)?;
    let home = topology.domains.get_mut(&"usr-home".parse()?).unwrap();
    home.netvm = VmReference::Named("sys-net".parse()?);
    home.prefs.autostart = Some(crate::model::BootFlag::Boolean(true));
    let dependency_plan = planning::plan(&topology, &topology, &BTreeSet::new(), &[], false)?;
    assert_eq!(
        dependency_plan
            .start
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["sys-net", "usr-home"]
    );
    let mut changed = topology.clone();
    set_feature(
        changed.domains.get_mut(&"sys-net".parse()?).unwrap(),
        "test-change",
        json!("1"),
    )?;
    let dependent_stops = planning::plan(
        &topology,
        &changed,
        &BTreeSet::from(["usr-home".parse()?, "sys-net".parse()?]),
        &[],
        false,
    )?;
    assert_eq!(
        dependent_stops
            .stop
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>(),
        ["usr-home", "sys-net"]
    );
    let provider_review = Fixture::new()?;
    let mut approval = serde_json::to_value(provider_review.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-net"]);
    state::save(
        &provider_review
            .coordinator
            .review_path(&provider_review.request),
        &approval,
    )?;
    assert!(provider_review.coordinator.authorize(&provider_review.release, &provider_review.baseline,
        &dependent_stops, None, Access::request(false)?).is_err_and(|error| matches!(
            error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
                if names.iter().any(|name| name.as_str() == "usr-home")
        )));
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &dependency_plan,
                None,
                Access::request(false)?,
            )
            .is_err()
    );
    // A preserved GUI client is an interruption effect, even when it never stops.
    let gui_review = Fixture::new()?;
    let mut gui_baseline = lifecycle_topology(&gui_review)?;
    let home = gui_baseline.domains.get_mut(&"usr-home".parse()?).unwrap();
    home.prefs.references.guivm = VmReference::Named("sys-gui".parse()?).into();
    set_feature(home, "airlock-gui-reconnect", json!("1"))?;
    let mut gui_candidate = gui_baseline.clone();
    set_feature(
        gui_candidate.domains.get_mut(&"sys-gui".parse()?).unwrap(),
        "update",
        json!("1"),
    )?;
    let gui_plan = planning::plan(
        &gui_baseline,
        &gui_candidate,
        &BTreeSet::from(["sys-gui".parse()?, "usr-home".parse()?]),
        &[],
        false,
    )?;
    assert_eq!(
        gui_plan.gui_reconnect[&"sys-gui".parse()?],
        vec!["usr-home".parse::<GuestName>()?]
    );
    assert!(!gui_plan.stop.contains(&"usr-home".parse()?));
    let mut approval = serde_json::to_value(gui_review.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-gui"]);
    state::save(
        &gui_review.coordinator.review_path(&gui_review.request),
        &approval,
    )?;
    assert!(gui_review.coordinator.authorize(&gui_review.release, &gui_review.baseline,
        &gui_plan, None, Access::request(false)?).is_err_and(|error| matches!(
            error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
                if names.iter().any(|name| name.as_str() == "usr-home")
        )));

    // Carry a real planner result through publication, dispatch and recovery below.
    topology
        .domains
        .retain(|name, _| name.as_str() == "usr-home");
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    let mut changed = topology.clone();
    set_feature(
        changed.domains.get_mut(&"usr-home".parse()?).unwrap(),
        "test-change",
        json!("1"),
    )?;
    let plan = planning::plan(
        &topology,
        &changed,
        &BTreeSet::from(["usr-home".parse()?]),
        &[],
        false,
    )?;
    state::save(&fixture.release.path.join("topology.json"), &changed)?;
    fixture.release = Release::load(&fixture.release.path)?;
    let (record, checked) = fixture.intent_plan(None, "200", plan)?;

    // The opaque operation cannot be published under a different ID or expanded plan.
    let mut substituted = record.clone();
    substituted.intent.operation.id = "999".to_owned().try_into()?;
    let mut writes = 0;
    assert!(
        fixture
            .coordinator
            .publish_intent_with(&substituted, checked, &mut |_, _| {
                writes += 1;
                Ok(())
            })
            .is_err()
    );
    assert_eq!(writes, 0);
    let (_, checked) = fixture.intent_plan(None, "200", record.intent.plan.clone())?;
    substituted = record.clone();
    substituted.intent.plan.start.push("sys-net".parse()?);
    assert!(
        fixture
            .coordinator
            .publish_intent(&substituted, checked)
            .is_err()
    );
    assert!(fixture.coordinator.journal().current()?.is_none());

    let (_, checked) = fixture.intent_plan(None, "200", record.intent.plan.clone())?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let active = Deployment::new(record.clone())?;
    let target = "usr-home".parse()?;
    let no_dependents = ShutdownObservation::new("usr-home".into(), vec![]);
    assert!(durable.start(&active, &target).is_err());
    assert!(durable.shutdown(&active, &target, &no_dependents).is_err());
    let mut dispatch = durable.begin(&record)?;
    // A callback for the wrong step must never run.
    assert!(
        dispatch
            .perform(Evidence::Published, |_| -> Result<()> {
                panic!("publication ran before staging");
            })
            .is_err()
    );
    assert_eq!(dispatch.command(), DeploymentCommand::Stage);
    assert!(dispatch.start(&active, &target).is_err());
    assert!(dispatch.shutdown(&active, &target, &no_dependents).is_err());
    reach_start(&mut dispatch);

    assert!(dispatch.start(&active, &"sys-net".parse()?).is_err());
    for field in [
        "id",
        "release",
        "previous",
        "revision",
        "release_fingerprint",
        "previous_fingerprint",
    ] {
        let mut raw = serde_json::to_value(&record)?;
        raw[field] = match field {
            "id" => json!("999"),
            "release" | "previous" => json!("/different/release"),
            "revision" => json!("e".repeat(40)),
            _ => json!("e".repeat(64)),
        };
        let changed = Deployment::new(serde_json::from_value(raw)?)?;
        assert!(
            dispatch.start(&changed, &target).is_err(),
            "accepted changed {field}"
        );
        assert!(
            dispatch
                .durable
                .shutdown(&changed, &target, &no_dependents)
                .is_err(),
            "shutdown accepted changed {field}"
        );
    }
    let mut changed = record.clone();
    changed.intent.operation.id = "999".to_owned().try_into()?;
    let changed = Deployment::new(changed)?;
    assert!(dispatch.start(&changed, &target).is_err());
    assert!(
        dispatch
            .durable
            .shutdown(&changed, &target, &no_dependents)
            .is_err()
    );
    let mut changed = record.clone();
    changed.intent.operation.authority = OperationAuthority::Administrative;
    let changed = Deployment::new(changed)?;
    assert!(dispatch.start(&changed, &target).is_err());
    assert!(
        dispatch
            .durable
            .shutdown(&changed, &target, &no_dependents)
            .is_err()
    );

    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    let runner = &fixture.coordinator.runner;
    assert!(runner.require_local().is_err());
    assert!(
        runner
            .enter_deployment(fixture.coordinator.state.join("other"))
            .is_err()
    );
    assert_eq!(
        runner.configuration_log_directory()?,
        fixture.coordinator.state.join("setup")
    );
    // Even the regular storage client cannot publish or select through a reviewed run.
    assert!(
        fixture
            .coordinator
            .store()
            .publish_host(&fixture.release.manifest.host)
            .is_err()
    );
    assert_eq!(fs::read_dir(&commands)?.count(), 0);

    // Reuse the repository's inert Rust command peer with literal argument matching.
    let helpers = Path::new("/var/lib/airlock/helpers");
    fs::create_dir_all(helpers)?;
    let helper = helpers.join("qvm-start");
    std::os::unix::fs::symlink(
        std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing Rust command peer")?,
        &helper,
    )?;
    for exit in [0, 1] {
        state::save(
            &helpers.join("replies.json"),
            &json!({
                "commands": {"qvm-start": [{"args": ["usr-home"], "exit": exit}]},
            }),
        )?;
        let result = fixture
            .coordinator
            .runner
            .start_deployment(dispatch.start(&active, &target)?);
        assert_eq!(result.is_ok(), exit == 0, "command peer: {result:?}");
    }
    // A self-referential helper fails at exec, before an exit status exists.
    fs::remove_file(&helper)?;
    std::os::unix::fs::symlink(&helper, &helper)?;
    assert!(
        runner
            .start_deployment(dispatch.start(&active, &target)?)
            .is_err()
    );
    let mut statuses = Vec::new();
    for entry in fs::read_dir(&commands)? {
        let command: Value = state::read(&entry?.path())?;
        assert_eq!(command["program"], "qvm-start");
        assert_eq!(command["args"], json!(["usr-home"]));
        assert_eq!(command["status"].is_null(), command["error"].is_string());
        statuses.push(command["status"].as_i64());
    }
    statuses.sort();
    assert_eq!(statuses, [None, Some(0), Some(1)]);
    // A returned error stops the engine even if the caller tries the same command again.
    assert!(
        dispatch
            .perform(Evidence::Started, |_| -> Result<()> {
                anyhow::bail!("lost start response")
            })
            .is_err()
    );
    assert_eq!(dispatch.command(), DeploymentCommand::RecordFailure);
    assert!(
        dispatch
            .perform(Evidence::Started, |_| -> Result<()> {
                panic!("start replayed after a lost response");
            })
            .is_err()
    );
    assert!(dispatch.start(&active, &target).is_err());
    let engine = dispatch.into_engine();
    durable.finish(&engine);
    drop(_session);
    runner.require_local()?;
    assert!(runner.configuration_log_directory().is_err());

    assert!(durable.start(&active, &target).is_err());
    fs::remove_file(helper)?;

    // A fresh recovery gate keeps the operation, requires new publication, and rejects old attempts.
    let (retry, checked) = fixture.intent_plan(Some(&record), "201", record.intent.plan.clone())?;
    let mut recovered = fixture.coordinator.publish_intent(&retry, checked)?;
    let resumed = Deployment::new(retry.clone())?;
    assert!(recovered.start(&resumed, &target).is_err());
    let mut dispatch = recovered.begin(&retry)?;
    reach_start(&mut dispatch);

    assert!(dispatch.start(&active, &target).is_err());
    assert_eq!(dispatch.start(&resumed, &target)?.target(), "usr-home");
    recovered.operation.advance(Event::Verified);
    assert!(recovered.start(&resumed, &target).is_err());
    Ok(())
}

/// Exercise real shutdown argument dispatch and GUI observation without touching live Qubes.
fn shutdown_requests() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut topology = lifecycle_topology(&fixture)?;
    let helpers = Path::new("/var/lib/airlock/helpers");
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing Rust command peer")?;
    for program in ["qvm-shutdown", "qvm-ls", "qvm-prefs", "qrexec-client"] {
        match fs::symlink_metadata(helpers.join(program)) {
            Ok(_) => fs::remove_file(helpers.join(program))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        std::os::unix::fs::symlink(&peer, helpers.join(program))?;
    }
    let mut replies = json!({"commands": {
        "qvm-ls": [{"args": ["--raw-data", "--fields", "NAME,STATE"],
            "stdout": "usr-home|Running\n"}],
        "qvm-shutdown": [{"args": ["--wait", "--timeout", "120", "usr-home"]}],
        "qvm-prefs": [{"args": ["usr-home", "guivm"], "stdout": "sys-gui\n"}],
    }});
    state::save(&helpers.join("replies.json"), &replies)?;
    let normal = Plan {
        stop: vec!["usr-home".parse()?],
        ..Plan::default()
    };
    let (record, checked) = fixture.intent_plan(None, "300", normal)?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut dispatch = durable.begin(&record)?;
    reach_stop(&mut dispatch);

    let mut active = Deployment::new(record)?;
    active.progress_mut().phase = Phase::Stopping;
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    let target = "usr-home".parse()?;
    let observation = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    let request = dispatch.shutdown(&active, &target, &observation)?;
    assert!(!request.forced());
    fixture.coordinator.runner.shutdown_deployment(request)?;
    durable.operation.advance(Event::Verified);
    assert!(durable.shutdown(&active, &target, &observation).is_err());

    // Review scope must include GUI clients even when start/affected lists omit them.
    let fixture = Fixture::new()?;
    let mut approval = serde_json::to_value(fixture.approval()?)?;
    approval["scope"]["allowed_vms"] = json!(["sys-gui"]);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let gui_plan = Plan {
        stop: vec!["sys-gui".parse()?],
        gui_reconnect: BTreeMap::from([("sys-gui".parse()?, vec!["usr-home".parse()?])]),
        ..Plan::default()
    };
    assert!(fixture.intent_plan(None, "310", gui_plan.clone()).is_err_and(|error| matches!(
        error.downcast_ref::<airlock_nix_core::Error>(), Some(airlock_nix_core::Error::ScopeExceeded { names })
            if names.iter().any(|name| name.as_str() == "usr-home")
    )));
    // Simulate a human decision covering both effects; authorization never widens it itself.
    approval["scope"]["allowed_vms"] = json!(["sys-gui", "usr-home"]);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let (record, checked) = fixture.intent_plan(None, "310", gui_plan)?;
    let active = Deployment::new(record.clone())?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut dispatch = durable.begin(&record)?;
    reach_stop(&mut dispatch);

    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Running\n");
    replies["commands"]["qvm-shutdown"][0]["args"] =
        json!(["--force", "--wait", "--timeout", "120", "sys-gui"]);
    state::save(&helpers.join("replies.json"), &replies)?;
    let target = "sys-gui".parse()?;
    let observed = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        observed
            .domains()
            .iter()
            .any(|row| row.name == "usr-home" && row.gui_provider.as_deref() == Some("sys-gui"))
    );
    assert!(observed.domains().iter().all(|row| !row.hard_dependent));
    fixture
        .coordinator
        .runner
        .shutdown_deployment(dispatch.shutdown(&active, &target, &observed)?)?;
    assert!(
        dispatch
            .shutdown(&active, &"usr-home".parse()?, &observed)
            .is_err()
    );

    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Running\n");
    replies["commands"]["qvm-prefs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"args": ["usr-other", "guivm"], "stdout": "sys-gui\n"}));
    state::save(&helpers.join("replies.json"), &replies)?;
    let unexpected = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        unexpected
            .domains()
            .iter()
            .any(|row| row.name == "usr-other" && row.gui_provider.as_deref() == Some("sys-gui"))
    );
    assert!(dispatch.shutdown(&active, &target, &unexpected).is_err());

    // A declared paused peer is still a GUI client, independently of unknown-domain blocking.
    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nsys-net|Paused\n");
    replies["commands"]["qvm-prefs"][1]["args"] = json!(["sys-net", "guivm"]);
    state::save(&helpers.join("replies.json"), &replies)?;
    let paused = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(paused.domains().iter().any(|row| row.name == "sys-net"
        && row.needs_probe("sys-gui")
        && row.declared
        && row.gui_provider.as_deref() == Some("sys-gui")));
    assert!(dispatch.shutdown(&active, &target, &paused).is_err());

    // Pausing an already approved client does not remove its observation or expand authority.
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Paused\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let paused = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(dispatch.shutdown(&active, &target, &paused)?.forced());

    // Unsupported states and failed probes never become permission to dispatch.
    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Unknown\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let uncertain = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(dispatch.shutdown(&active, &target, &uncertain).is_err());
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Paused\n");
    replies["commands"]["qvm-prefs"][0]["exit"] = json!(1);
    state::save(&helpers.join("replies.json"), &replies)?;
    assert!(
        fixture
            .coordinator
            .shutdown_observation(&topology, &target)
            .is_err()
    );
    replies["commands"]["qvm-prefs"][0]["exit"] = json!(0);

    replies["commands"]["qvm-ls"][0]["stdout"] =
        json!("sys-gui|Running\nusr-home|Running\nusr-other|Paused\n");
    replies["commands"]["qvm-prefs"][1]["args"] = json!(["usr-other", "guivm"]);
    // An unknown running VM also blocks force when it is not observed as a GUI client.
    replies["commands"]["qvm-prefs"][1]["stdout"] = json!("none\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    let unclassified = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        unclassified
            .domains()
            .iter()
            .any(|row| row.name == "usr-other" && !row.declared)
    );
    assert!(dispatch.shutdown(&active, &target, &unclassified).is_err());

    replies["commands"]["qvm-ls"][0]["stdout"] = json!("sys-gui|Running\nusr-home|Running\n");
    state::save(&helpers.join("replies.json"), &replies)?;
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Named("sys-gui".parse()?);
    let hard = fixture
        .coordinator
        .shutdown_observation(&topology, &target)?;
    assert!(
        hard.domains()
            .iter()
            .any(|row| row.name == "usr-home" && row.hard_dependent)
    );
    assert!(dispatch.shutdown(&active, &target, &hard).is_err());
    topology
        .domains
        .get_mut(&"usr-home".parse()?)
        .unwrap()
        .netvm = VmReference::Disabled;
    let mut altered = record.clone();
    altered
        .intent
        .plan
        .gui_reconnect
        .get_mut(&target)
        .unwrap()
        .push("sys-net".parse()?);
    assert!(
        dispatch
            .shutdown(&Deployment::new(altered)?, &target, &observed)
            .is_err()
    );

    // Only the admitted GUI target has reached the process adapter so far.
    let dispatched: Vec<Value> = fs::read_dir(&commands)?
        .map(|entry| state::read(&entry?.path()))
        .collect::<Result<_>>()?;
    let shutdowns: Vec<_> = dispatched
        .iter()
        .filter(|v| v["program"] == "qvm-shutdown")
        .collect();
    assert_eq!(shutdowns.len(), 1);
    assert_eq!(
        shutdowns[0]["args"],
        replies["commands"]["qvm-shutdown"][0]["args"]
    );

    replies["commands"]["qvm-shutdown"][0]["exit"] = json!(1);
    state::save(&helpers.join("replies.json"), &replies)?;
    assert!(
        fixture
            .coordinator
            .runner
            .shutdown_deployment(dispatch.shutdown(&active, &target, &observed)?)
            .is_err()
    );
    durable.operation.advance(Event::Interrupted);
    assert!(durable.shutdown(&active, &target, &observed).is_err());

    let (retry, checked) = fixture.intent_plan(Some(&record), "311", record.intent.plan.clone())?;
    assert_eq!(retry.intent.operation, record.intent.operation);
    let mut recovered = fixture.coordinator.publish_intent(&retry, checked)?;
    let resumed = Deployment::new(retry.clone())?;
    assert!(recovered.shutdown(&resumed, &target, &observed).is_err());
    let mut dispatch = recovered.begin(&retry)?;
    reach_stop(&mut dispatch);

    assert!(dispatch.shutdown(&active, &target, &observed).is_err());
    assert!(dispatch.shutdown(&resumed, &target, &observed)?.forced());
    recovered.operation.advance(Event::Verified);
    assert!(recovered.shutdown(&resumed, &target, &observed).is_err());
    let client: GuestName = "usr-home".parse()?;
    let boot: BootId = "11111111-1111-1111-1111-111111111111".parse()?;
    let snapshots = BTreeMap::from([(
        client,
        GuiSnapshot {
            provider: target,
            boot_id: boot.clone(),
        },
    )]);
    let probes = json!({"commands": {
        "qvm-ls": [{"args": ["--raw-data", "--fields", "NAME,XID", "sys-gui"],
            "stdout": "sys-gui|007\n"}],
        "qrexec-client": [
            {"args": ["-d", "usr-home", "user:cat /proc/sys/kernel/random/boot_id"],
             "stdout": boot.as_str()},
            {"args": ["-d", "usr-home", "user:cat /run/qubes/gui-reconnect-status"],
             "stdout": "connected 007"},
        ],
    }});
    state::save(&helpers.join("replies.json"), &probes)?;
    let mut details = DeploymentProgress::preflight().details;
    details.gui_reconnected = Some(fixture.coordinator.gui_verify(&snapshots)?);
    let journal = serde_json::to_value(&details)?;
    assert_eq!(
        journal["gui_reconnected"],
        json!({"usr-home": {
            "provider": "sys-gui", "boot_id": boot, "gui_xid": "007", "status": "connected 007"
        }}),
    );
    details = serde_json::from_value(journal.clone())?;
    assert_eq!(serde_json::to_value(details)?, journal);

    let mut changed = probes;
    changed["commands"]["qrexec-client"][0]["stdout"] =
        json!("22222222-2222-2222-2222-222222222222");
    state::save(&helpers.join("replies.json"), &changed)?;
    let error = fixture.coordinator.gui_verify(&snapshots).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("guest restarted during GUI update")
    );

    for program in ["qvm-shutdown", "qvm-ls", "qvm-prefs", "qrexec-client"] {
        fs::remove_file(helpers.join(program))?;
    }
    Ok(())
}

/// Exercise conversions outside the proof boundary, including every VM effect source.
fn verified_adapter() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let attempt = TransactionId::try_from("101".to_owned())?;
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &record.intent.plan,
                Some(&record),
                Access::request(false)?
            )?
            .operation(&attempt)
            .is_err()
    );
    let checked = fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &record.intent.plan,
        Some(&record),
        Access::request(false)?,
    )?;
    let mut substituted = record.clone();
    substituted.intent.plan.start.push("usr-home".parse()?);
    let decision = fixture.coordinator.recovery_decision(
        &substituted,
        airlock_deployment_core::recovery::Mode::Resume,
    )?;
    assert!(checked.recover(&attempt, decision).is_err());
    for field in [
        "configure",
        "changed",
        "stage",
        "stop",
        "start",
        "affected",
        "retire",
        "restore",
    ] {
        let mut raw = serde_json::to_value(Plan::default())?;
        raw[field] = json!(["sys-net"]);
        let plan = serde_json::from_value(raw)?;
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &plan,
                    Some(&record),
                    Access::request(false)?,
                )
                .is_err_and(|error| matches!(
                    error.downcast_ref::<airlock_nix_core::Error>(),
                    Some(airlock_nix_core::Error::ScopeExceeded { .. })
                )),
            "omitted scope field {field}"
        );
    }
    for (source, target) in [("sys-net", "usr-home"), ("usr-home", "sys-net")] {
        let plan = Plan {
            private_copies: serde_json::from_value(json!([
                {"source": {"domain": source}, "target_name": target}
            ]))?,
            ..Plan::default()
        };
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &plan,
                    Some(&record),
                    Access::request(false)?,
                )
                .is_err(),
            "omitted private-copy endpoint"
        );
    }

    // Device ownership is independent of the lifecycle lists and needs both endpoints.
    for (source, target) in [("sys-net", "usr-home"), ("usr-home", "sys-net")] {
        let plan = Plan {
            pci_handoff: Some(airlock_nix_core::review::PciHandoff {
                from: source.parse()?,
                to: target.parse()?,
            }),
            ..Plan::default()
        };
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &plan,
                    Some(&record),
                    Access::request(false)?
                )
                .is_err()
        );
    }
    let mut unclassified = serde_json::to_value(Plan::default())?;
    unclassified["future_effect"] = json!({"vm": "sys-net"});
    assert!(serde_json::from_value::<Plan>(unclassified).is_err());

    // Explicit policy exemptions retain their meaning for a completely classified plan.
    assert!(Access::request(true).is_err());
    fs::write("/etc/airlock/dev-mode", "enabled")?;
    let exempt = Plan {
        changed: vec!["sys-net".parse()?],
        ..Plan::default()
    };
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &exempt,
        None,
        Access::request(true)?,
    )?;
    fs::remove_file("/etc/airlock/dev-mode")?;
    fs::remove_file("/etc/airlock/review-required")?;
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &exempt,
        None,
        Access::request(false)?,
    )?;
    fs::write("/etc/airlock/review-required", "")?;

    // The approved record cannot be exchanged under an already published token.
    let mut changed = record.clone();
    changed.intent.plan.start.push("sys-net".parse()?);
    assert!(durable.check(&changed).is_err());
    changed = record.clone();
    changed.intent.operation.authority = OperationAuthority::Administrative;
    assert!(durable.check(&changed).is_err());
    durable.begin(&record)?;
    assert!(durable.begin(&record).is_err());
    durable.operation.advance(Event::Verified);
    assert!(durable.check(&record).is_err());

    // Fresh review mapping still requires explicit reboot approval and the same baseline.
    let fixture = Fixture::new()?;
    let mut approval = serde_json::to_value(fixture.approval()?)?;
    approval["scope"]["allow_reboot"] = json!(false);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    let mut plan = Plan {
        host_reboot_required: Some(true),
        ..Plan::default()
    };
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                None,
                Access::request(false)?,
            )
            .is_err_and(|error| matches!(
                error.downcast_ref::<airlock_nix_core::Error>(),
                Some(airlock_nix_core::Error::RebootNotApproved)
            ))
    );
    plan.host_reboot_required = Some(false);
    fixture.coordinator.authorize(
        &fixture.release,
        &fixture.baseline,
        &plan,
        None,
        Access::request(false)?,
    )?;
    approval["baseline_state"] = json!("0".repeat(64));
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                None,
                Access::request(false)?,
            )
            .is_err()
    );
    Ok(())
}

/// An interrupted recovery publication preserves the operation even if its attempt changes.
fn recovery_publication() -> Result<()> {
    for boundary in 0..5 {
        let fixture = Fixture::new()?;
        let (old, checked) = fixture.intent(None, "100")?;
        fixture.coordinator.publish_intent(&old, checked)?;
        let (next, checked) = fixture.intent(Some(&old), "101")?;
        let mut writes = 0;
        let result = fixture
            .coordinator
            .publish_intent_with(&next, checked, &mut |path, value| {
                ensure!(writes != boundary, "interrupted recovery publication");
                state::save(path, &value)?;
                writes += 1;
                Ok(())
            });
        assert!(result.is_err());
        let current = fixture
            .coordinator
            .journal()
            .current()?
            .context("lost recovery intent")?;
        assert_eq!(current.intent.operation, old.intent.operation);
        let (next, checked) = fixture.intent(Some(&current), "102")?;
        fixture.coordinator.publish_intent(&next, checked)?;
        let (collision, checked) = fixture.intent(Some(&next), "100")?;
        assert!(
            fixture
                .coordinator
                .publish_intent(&collision, checked)
                .is_err()
        );
    }
    Ok(())
}

/// Reproduce the old handoff state: direct same-boot retry works, normal checks and a new boot do not.
fn started_without_intent() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut approval = fixture.approval()?;
    approval.status = ApprovalStatus::DeploymentStarted;
    approval.release = Some(ReleasePath::from_path(&fixture.release.path)?);
    state::save(
        &fixture.coordinator.review_path(&fixture.request),
        &approval,
    )?;
    assert!(fixture.coordinator.journal().current()?.is_none());
    assert!(
        fixture
            .coordinator
            .approved_review(
                &fixture.request,
                &fixture.release.manifest.revision,
                &fixture.release.manifest.lock_hash
            )
            .is_err()
    );
    assert!(
        fixture
            .intent(None, "100")
            .err()
            .context("accepted started approval without an operation")?
            .to_string()
            .contains("approval belongs to another durable operation")
    );
    Ok(())
}

/// Recovery never creates approval or widens the original decision's identity and scope.
fn invalid_authority() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&record, checked)?;
    let original = serde_json::to_value(fixture.approval()?)?;
    let path = fixture.coordinator.review_path(&fixture.request);
    for (key, value) in [
        ("status", json!("rejected")),
        ("review_fingerprint", json!("e".repeat(64))),
        ("deployment_operation", json!("999")),
        ("deployment_operation", Value::Null),
        ("release", json!("/different/candidate")),
        (
            "scope",
            json!({"allowed_vms": ["sys-net"], "allow_reboot": true}),
        ),
    ] {
        let mut damaged = original.clone();
        damaged[key] = value;
        state::save(&path, &damaged)?;
        assert!(
            fixture.intent(Some(&record), "101").is_err(),
            "accepted changed {key}"
        );
    }
    state::save(&path, &original)?;
    let mut plan = Plan::default();
    plan.stop.push("sys-net".parse()?);
    assert!(
        fixture
            .coordinator
            .authorize(
                &fixture.release,
                &fixture.baseline,
                &plan,
                Some(&record),
                Access::request(false)?
            )
            .is_err()
    );
    assert!(fixture.intent(None, "101").is_err());
    let mut wrong = record.clone();
    wrong.intent.operation.authority = OperationAuthority::Administrative;
    assert!(fixture.intent(Some(&wrong), "101").is_err());
    let mut manifest: Value = state::read(&fixture.release.path.join("release.json"))?;
    manifest["trashRetentionDays"] = json!(31);
    state::save(&fixture.release.path.join("release.json"), &manifest)?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    Ok(())
}

/// Missing projections are repairable; missing or conflicting authority fails closed.
fn damaged_records() -> Result<()> {
    let fixture = Fixture::new()?;
    let (record, checked) = fixture.intent(None, "100")?;
    fixture.coordinator.publish_intent(&record, checked)?;
    let history = fixture
        .coordinator
        .state
        .join("transactions/100/status.json");
    state::unlink(&history)?;
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .record(&record.intent.id)?
            .intent
            .id,
        record.intent.id
    );
    assert!(
        fixture
            .coordinator
            .release_inventory()?
            .contains_key(record.intent.release.as_str())
    );
    fixture.coordinator.journal().persist(&record)?;
    let mut old = record.clone();
    old.progress.phase = Phase::Failed;
    state::save(&history, &old)?;
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .record(&record.intent.id)?
            .progress
            .phase,
        Phase::Preflight
    );
    old.intent.release = "/different/candidate".parse()?;
    state::save(&history, &old)?;
    assert!(fixture.coordinator.journal().current().is_err());
    fs::write(&history, b"{")?;
    assert!(fixture.coordinator.journal().current().is_err());
    state::save(&history, &record)?;
    let latest = fixture.coordinator.state.join("latest.json");
    state::unlink(&latest)?;
    assert_eq!(
        fixture.coordinator.journal().current()?.unwrap().intent.id,
        record.intent.id
    );
    state::unlink(&fixture.coordinator.journal().intent_path())?;
    assert!(fixture.coordinator.journal().current().is_err());
    fs::write(&latest, b"{")?;
    assert!(fixture.coordinator.journal().current().is_err());
    state::save(&latest, &record)?;
    fs::write(fixture.coordinator.review_path(&fixture.request), b"{")?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    state::unlink(&fixture.coordinator.review_path(&fixture.request))?;
    assert!(fixture.intent(Some(&record), "101").is_err());
    let mut raw = serde_json::to_value(record)?;
    let mut missing = raw.clone();
    missing.as_object_mut().unwrap().remove("operation");
    assert!(serde_json::from_value::<Record>(missing).is_err());
    let mut downgraded = raw.clone();
    downgraded["native_coordinator"] = json!("airlock-dom0-service-v1");
    assert!(serde_json::from_value::<Record>(downgraded).is_err());
    raw["operation"] = Value::Null;
    assert!(serde_json::from_value::<Record>(raw).is_err());
    Ok(())
}

/// Declared configuration passes through protected approval, intent and typed dispatch.
fn configuration_requests() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let mut topology = serde_json::to_value(lifecycle_topology(&fixture)?)?;
    topology["domains"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "usr-home");
    topology["domains"]["usr-home"]["label"] = json!("green");
    topology["domains"]["usr-home"]["prefs"] = json!({"memory":1024});
    topology["domains"]["usr-home"]["features"] = json!({"role":"home"});
    topology["domains"]["usr-home"]["services"] = json!({"qrexec":true});
    state::save(&fixture.release.path.join("topology.json"), &topology)?;
    fixture.release = Release::load(&fixture.release.path)?;
    let plan = Plan {
        changed: vec!["usr-home".parse()?],
        configure: vec!["usr-home".parse()?],
        ..Plan::default()
    };

    // Exemptions bypass review, but still need the complete configuration namespace.
    fs::write("/etc/airlock/dev-mode", "enabled")?;
    for administrative in [true, false] {
        if !administrative {
            fs::remove_file("/etc/airlock/review-required")?;
        }
        assert!(
            fixture
                .coordinator
                .authorize(
                    &fixture.release,
                    &fixture.baseline,
                    &Plan::default(),
                    None,
                    Access::request(administrative)?,
                )
                .is_err_and(|error| error.to_string()
                    == "device definitions differ from checked configuration scope")
        );

        let checked = fixture.coordinator.authorize(
            &fixture.release,
            &fixture.baseline,
            &plan,
            None,
            Access::request(administrative)?,
        )?;

        assert_eq!(
            checked.grant.authority(),
            if administrative {
                OperationAuthority::Administrative
            } else {
                OperationAuthority::ReviewNotRequired
            }
        );
        assert!(checked.grant.into_approval().is_none());
    }
    fs::remove_file("/etc/airlock/dev-mode")?;
    fs::write("/etc/airlock/review-required", "")?;

    let (record, checked) = fixture.intent_plan(None, "310", plan)?;
    let mut lock = MachineLock::acquire(
        &fixture.coordinator.state,
        "Configuration",
        "Test configuration entry",
        MachineOperation::Apply,
    )?;
    let mut durable = fixture.coordinator.publish_intent(&record, checked)?;
    let mut deployment = Deployment::new(record)?;
    let helpers = Path::new("/var/lib/airlock/helpers");
    fs::create_dir_all(helpers)?;
    let peer = std::env::var_os("AIRLOCK_TEST_PEER_BIN").context("missing native command peer")?;
    for program in [
        "qvm-ls",
        "qvm-create",
        "qvm-prefs",
        "qvm-features",
        "qvm-service",
    ] {
        match fs::symlink_metadata(helpers.join(program)) {
            Ok(_) => fs::remove_file(helpers.join(program))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        std::os::unix::fs::symlink(&peer, helpers.join(program))?;
    }
    let mut replies = json!({"commands":{
        "qvm-ls":[{"args":["--raw-data","--fields","NAME,STATE"],"stdout":"usr-home|Halted\n"}],
        "qvm-create":[{"args":["--class","StandaloneVM","--label","green","usr-home"]}],
        "qvm-prefs":[{"args":["usr-home","memory","1024"]}],
        "qvm-features":[{"args":["usr-home","role","home"]}],
        "qvm-service":[{"args":["usr-home","qrexec","on"]}]
    }});
    let replies_path = helpers.join("replies.json");
    state::save(&replies_path, &replies)?;
    assert!(
        durable
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    for phase in [Phase::Complete, Phase::RebootRequired] {
        assert!(
            fixture
                .coordinator
                .publish_phase(&mut deployment, phase, &mut lock)
                .is_err()
        );
        assert_eq!(deployment.record().progress.phase, Phase::Preflight);
    }
    let mut dispatch = durable.begin(deployment.record())?;
    assert!(
        dispatch
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    reach_stop(&mut dispatch);
    dispatch.require_stopped_for_retirement(&fixture.coordinator)?;
    dispatch.observe(Evidence::Stopped);
    dispatch.observe(Evidence::Retired);
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("usr-home|Running\n");
    state::save(&replies_path, &replies)?;
    assert!(
        dispatch
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err_and(|error| error.to_string().contains("shutdown is incomplete"))
    );
    assert_eq!(
        fixture
            .coordinator
            .journal()
            .current()?
            .unwrap()
            .progress
            .phase,
        Phase::Preflight
    );
    replies["commands"]["qvm-ls"][0]["stdout"] = json!("usr-home|Halted\n");
    state::save(&replies_path, &replies)?;
    let permission =
        dispatch.enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)?;
    let published = fixture.coordinator.journal().current()?.unwrap();
    assert_eq!(published.progress.phase, Phase::Configuring);
    assert_eq!(permission.attempt(), &published.intent.id);
    let commands = fixture.coordinator.state.join("commands");
    let _session = fixture
        .coordinator
        .runner
        .enter_deployment(fixture.coordinator.state.clone())?;
    fixture
        .coordinator
        .runner
        .create_deployment(permission.create(0, false)?.unwrap())?;
    for (kind, setting) in [
        (airlock_deployment_core::configuration::Kind::Property, 1),
        (airlock_deployment_core::configuration::Kind::Feature, 0),
        (airlock_deployment_core::configuration::Kind::Service, 0),
    ] {
        let selection = airlock_deployment_core::configuration::Selection {
            domain: 0,
            kind,
            setting,
        };
        let observation = airlock_deployment_core::configuration::SettingObservation {
            name: "usr-home",
            current: None,
            explicit: true,
            power: airlock_deployment_core::inventory::PowerState::classify("Halted"),
        };
        let request = permission.setting(selection, &observation)?.unwrap();
        fixture.coordinator.runner.setting_deployment(request)?;
    }
    assert_eq!(fs::read_dir(commands)?.count(), 4);
    durable.operation.advance(Event::Interrupted);
    assert!(
        durable
            .enter_configuration(&fixture.coordinator, &mut deployment, &mut lock)
            .is_err()
    );
    Ok(())
}

/// Waiting cleanup must leave machine mutation available to the active builder;
/// once that builder exits, cleanup can acquire its exclusive preparation guard.
fn preparation_defers_maintenance() -> Result<()> {
    let fixture = Fixture::new()?;
    let root = fixture.coordinator.state.clone();
    let builder = crate::lock::PreparationLock::acquire(&root, false)?;
    let (acquired, receipt) = std::sync::mpsc::channel();
    std::thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| -> Result<()> {
            let _cleanup = crate::lock::PreparationLock::acquire(&root, true)?;
            acquired
                .send(())
                .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            Ok(())
        });
        let overlapped = receipt.recv_timeout(Duration::from_millis(50)).is_ok();
        let machine = MachineLock::acquire(
            &root,
            "Builder",
            "Continue active preparation",
            MachineOperation::Candidate,
        );
        drop(builder);
        receipt.recv_timeout(Duration::from_secs(3))?;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("cleanup worker panicked"))??;
        drop(machine?);
        ensure!(!overlapped, "cleanup overlapped a live preparation");
        Ok(())
    })
}
