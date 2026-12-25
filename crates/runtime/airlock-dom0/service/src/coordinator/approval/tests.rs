//! Exercise the production handoff with real durable files in an isolated dom0 namespace.
//! Child exits model crashes; injected post-write errors model uncertain publication.

mod lifecycle;

mod effects;

mod shutdown;

mod recovery;

mod configuration;

mod adapter;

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
    let exemption = store_view.path().join("fixture-review-exemption");
    fs::write(&exemption, br#""exempt-v1""#)?;
    fs::set_permissions(
        &exemption,
        std::os::unix::fs::PermissionsExt::from_mode(0o444),
    )?;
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

/// Model an explicit exemption shipped in a root-owned read-only store object.
fn exempt() -> Result<()> {
    std::os::unix::fs::symlink("/nix/store/fixture-review-exemption", policy::REVIEW_POLICY)?;
    Ok(())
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

    configuration::preparation_defers_maintenance()?;
    recovery::started_without_intent()?;
    lifecycle::reviewed_firewall_change()?;
    adapter::verified_adapter()?;
    effects::effect_requests()?;
    configuration::configuration_requests()?;
    shutdown::shutdown_requests()?;
    lifecycle::rollback_before_selection()?;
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
    recovery::invalid_authority()?;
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
    recovery::damaged_records()?;
    recovery::recovery_publication()?;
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
