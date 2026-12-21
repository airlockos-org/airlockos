//! Exercise the real boot decoder, evidence loader and publication loop in a disposable root.

use super::*;
use serde_json::{Value, json};

/// Exercise restoration after host authentication; public entry points require opaque evidence.
fn restore_receipt(root: &Path, receipt: &HostReceipt) -> Result<()> {
    restore_with(root, receipt, |_| Ok(()))
}

/// Exercise candidate snapshot persistence independently of the host-store authentication fixture.
fn save_receipt(
    root: &Path,
    storage: &Path,
    machine: &Path,
    receipt: &HostReceipt,
) -> Result<BootBinding> {
    publish_snapshot(root, storage, machine, receipt, Publication::Pending)?
        .context("candidate snapshot")
}

/// Exercise checkpoint policy after authentication, including interrupted selections.
fn checkpoint_receipt(
    root: &Path,
    storage: &Path,
    machine: &Path,
    receipt: &HostReceipt,
) -> Result<bool> {
    publish_snapshot(root, storage, machine, receipt, Publication::Checkpoint).map(|b| b.is_some())
}

/// Immutable host identity used without invoking live pool or bootloader operations.
const SYSTEM: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-host";

/// One private stage-one filesystem with a valid release and independent transaction.
struct Fixture {
    /// Owns all boot state and is removed without touching deployed data.
    root: tempfile::TempDir,
    /// Authenticated host-loader output supplied to restoration.
    receipt: HostReceipt,
    /// Saved boot binding, before any corruption or interruption.
    binding: Value,
}

impl Fixture {
    /// Create a complete binding for one guest with a positive generation.
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let machine = root.path().join(host::MACHINE.trim_start_matches('/'));
        let candidate = machine.join("candidates/one");
        let logical = format!("{}/candidates/one", host::MACHINE);
        let baseline = format!("{}/candidates/zero", host::MACHINE);
        let topology = json!({"schema":"airlock.qubes-topology.v1","domains":{"usr-home":{
            "class":"StandaloneVM","backend":{"type":"nix-closure",
                "system":{"source":SYSTEM},"root":{"source":format!("{SYSTEM}/root.img")},
                "kernel":{"name":"linux"},"store":{"source":SYSTEM,"mode":"shared-closure",
                    "mountpoint":"/nix/store","device":"/dev/xvde","blobDevice":"/dev/xvdf","viewBackend":"erofs-objectmap"}}
        }}});
        write(&candidate.join("topology.json"), &topology, 0o600)?;
        write(
            &candidate.join("release.json"),
            &json!({"schema":"airlock.machine-release.v1",
            "profile":"test","host":SYSTEM,"setup":format!("{SYSTEM}/bin/setup"),
            "revision":"a".repeat(40),"lockHash":"b".repeat(64),"stagedGenerations":{"usr-home":7}}),
            0o600,
        )?;
        write(
            &candidate.join("staged.json"),
            &json!({"usr-home":7}),
            0o600,
        )?;
        let selection: Selection =
            serde_json::from_value(json!({"release":logical,"previous":baseline,
            "transaction":"1","profile":"test","selection_extension":"retained"}))?;
        let operation = json!({"id":"1","authority":{"kind":"review_not_required"}});
        let fingerprint = state::Release::load(&candidate)?.fingerprint().clone();
        write(
            &machine.join("transactions/1/status.json"),
            &json!({
                "id":"1", "release":logical, "previous":baseline, "phase":"complete",
                "boot_id":"00000000-0000-0000-0000-000000000001",
                "revision":"a".repeat(40), "plan":crate::model::Plan::default(),
                "native_coordinator":"airlock-dom0-service-v3",
                "release_fingerprint":fingerprint, "previous_fingerprint":"c".repeat(64),
                "operation":operation, "guest_generations":[{
                    "operation":operation, "release":logical, "fingerprint":fingerprint,
                    "entries":[{"kind":"existing","domain":"usr-home"}]
                }],
                "diagnostic":{"retained":true}
            }),
            0o600,
        )?;
        let receipt = json!({"schema":"airlock.host-store.v1","system":SYSTEM,"generation":2,
            "manifest":"/pool/manifest.json","closure_hash":"a".repeat(64),
            "registration":"/pool/registration","registration_sha256":"b".repeat(64),
            "metadata_image":"/pool/metadata.erofs","metadata_image_sha256":"c".repeat(64),
            "blob_map":"/pool/map.json","blob_map_sha256":"d".repeat(64)});
        let (loaded, _) = evidence(&machine, Path::new(host::MACHINE), &selection)?;
        let binding = json!({"schema":"airlock.host-machine.v2","system":SYSTEM,"generation":2,
            "host_record":serde_json::from_value::<HostReceipt>(receipt.clone())?.binding()?,
            "selection":selection,"release_fingerprint":loaded.fingerprint,"staged":{"usr-home":7}});
        let fixture = Self {
            root,
            receipt: serde_json::from_value(receipt)?,
            binding,
        };
        fixture.save_binding(&fixture.binding)?;
        Ok(fixture)
    }

    /// Virtual machine state lives below the disposable stage-one root.
    fn machine(&self) -> PathBuf {
        self.root.path().join(host::MACHINE.trim_start_matches('/'))
    }

    /// Host-store state is independent of the machine selection files.
    fn storage(&self) -> PathBuf {
        self.root.path().join(host::HOST.trim_start_matches('/'))
    }

    /// First-party journal after the coordinator acknowledges the candidate's exact guest pins.
    fn arm(&self) -> Result<airlock_nix_core::identity::LockHash> {
        let digest =
            state::digest(&self.binding)?.parse::<airlock_nix_core::identity::LockHash>()?;
        let path = self.machine().join("transactions/1/status.json");
        let mut journal: Value = state::read(&path)?;
        journal["boot_binding"] = json!(digest);
        journal["verified_at"] = json!(42);
        journal["phase"] = json!("host-boot-selection");
        write(&path, &journal, 0o600)?;
        Ok(digest)
    }

    /// Publish a chosen binding to the location selected by the booted receipt.
    fn save_binding(&self, binding: &Value) -> Result<()> {
        write(
            &self.storage().join("generations/2/machine.json"),
            binding,
            0o600,
        )
    }

    /// Refusal must precede any mutation of an existing, inconsistent live selection.
    fn refuses(&self) -> Result<()> {
        write(
            &self.machine().join("selection.json"),
            &json!({"stale":true}),
            0o644,
        )?;
        assert!(restore_receipt(self.root.path(), &self.receipt).is_err());
        assert_eq!(
            state::read::<Value>(&self.machine().join("selection.json"))?,
            json!({"stale":true})
        );
        assert!(!self.storage().join("boot-staged.json").exists());
        assert!(!self.machine().join("controller").is_symlink());
        Ok(())
    }
}

/// Every persistence boundary can be replayed, including success before an interrupted return.
#[test]
fn interrupted_boot_publication_replays_the_complete_bound_snapshot() -> Result<()> {
    use RestoreBoundary::{Completed, ControllerRenamed};

    let target = PathBuf::from(format!("{SYSTEM}/sw/bin/airlock-dom0-service"));
    for interrupted in (0..=4).map(Completed).chain([ControllerRenamed]) {
        let fixture = Fixture::new()?;
        let controller = fixture.machine().join("controller");
        let previous = Path::new("previous-controller");
        std::os::unix::fs::symlink(previous, &controller)?;

        let error = restore_with(fixture.root.path(), &fixture.receipt, |step| {
            ensure!(step != interrupted, "simulated interruption at {step:?}");
            Ok(())
        })
        .unwrap_err();
        assert_eq!(
            error.to_string().contains("durability is unconfirmed"),
            interrupted == ControllerRenamed,
            "{error:#}"
        );
        let visible = match interrupted {
            ControllerRenamed | Completed(4) => target.as_path(),
            _ => previous,
        };
        assert_eq!(fs::read_link(&controller)?, visible);

        for _ in 0..2 {
            restore_receipt(fixture.root.path(), &fixture.receipt)?;
            assert_eq!(
                state::read::<Value>(&fixture.machine().join("selection.json"))?,
                fixture.binding["selection"]
            );
            assert_eq!(
                state::read::<Value>(&fixture.machine().join("latest.json"))?,
                state::read::<Value>(&fixture.machine().join("transactions/1/status.json"))?
            );
            assert_eq!(
                state::read::<Value>(&fixture.storage().join("boot-staged.json"))?,
                fixture.binding["staged"]
            );
            assert_eq!(fs::read_link(&controller)?, target);
        }
    }
    Ok(())
}

/// A legacy unfinished attempt survives every partial restoration of a previous deployment.
#[test]
fn fallback_preserves_legacy_update_at_every_boot_write() -> Result<()> {
    for boundary in 0..=4 {
        let fixture = Fixture::new()?;
        let machine = fixture.machine();
        let previous: Value = state::read(&machine.join("transactions/1/status.json"))?;
        let mut pending = previous.clone();
        pending["id"] = json!("2");
        pending["phase"] = json!("failed");
        pending["previous"] = previous["release"].clone();
        pending["previous_fingerprint"] = previous["release_fingerprint"].clone();
        pending["release"] = json!(format!("{}/candidates/two", host::MACHINE));
        write(&machine.join("latest.json"), &pending, 0o600)?;
        assert!(
            restore_with(fixture.root.path(), &fixture.receipt, |step| {
                ensure!(step != RestoreBoundary::Completed(boundary), "interrupted");
                Ok(())
            })
            .is_err()
        );
        restore_receipt(fixture.root.path(), &fixture.receipt)?;
        restore_receipt(fixture.root.path(), &fixture.receipt)?;
        assert_eq!(
            state::read::<Value>(&machine.join(crate::coordinator::DEPLOYMENT_INTENT))?,
            pending
        );
        assert_eq!(
            state::read::<Value>(&machine.join("latest.json"))?,
            previous
        );
    }
    Ok(())
}

/// Host receipt, full release, journal coordinates and complete guest maps all constrain restore.
#[test]
fn conflicting_boot_evidence_refuses_before_any_publication() -> Result<()> {
    for (file, field, value) in [
        (
            "binding",
            "system",
            json!("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-host"),
        ),
        ("binding", "generation", json!(3)),
        ("binding", "host_record", json!("e".repeat(64))),
        ("binding", "release_fingerprint", json!("e".repeat(64))),
        ("binding", "staged", json!({"usr-home":8})),
        ("status", "id", json!("2")),
        ("status", "previous", json!("/different")),
        ("status", "release", json!("/different")),
        ("status", "phase", json!("host-boot-selection")),
        ("status", "phase", json!("failed")),
        (
            "release",
            "host",
            json!("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-host"),
        ),
        ("release", "profile", json!("different")),
    ] {
        let fixture = Fixture::new()?;
        let path = match file {
            "binding" => fixture.storage().join("generations/2/machine.json"),
            "status" => fixture.machine().join("transactions/1/status.json"),
            _ => fixture.machine().join("candidates/one/release.json"),
        };
        let mut value_before: Value = state::read(&path)?;
        value_before[field] = value;
        write(&path, &value_before, 0o600)?;
        fixture
            .refuses()
            .with_context(|| format!("accepted {file}.{field}"))?;
    }
    Ok(())
}

/// An empty manifest map is an exact constraint and independent staging must agree.
#[test]
fn boot_restore_requires_matching_declared_and_staged_guests() -> Result<()> {
    for empty_manifest in [false, true] {
        let fixture = Fixture::new()?;
        if empty_manifest {
            let path = fixture.machine().join("candidates/one/release.json");
            let mut manifest: Value = state::read(&path)?;
            manifest["stagedGenerations"] = json!({});
            write(&path, &manifest, 0o600)?;
        } else {
            write(
                &fixture.machine().join("candidates/one/staged.json"),
                &json!({"usr-home":8}),
                0o600,
            )?;
        }
        fixture.refuses()?;
    }
    Ok(())
}

/// The current release requires an explicit staging map, including an empty map.
#[test]
fn boot_release_requires_a_staging_map() -> Result<()> {
    let fixture = Fixture::new()?;
    let machine = fixture.machine();
    let candidate = machine.join("candidates/one");
    let selection = serde_json::from_value(fixture.binding["selection"].clone())?;
    write(&candidate.join("staged.json"), &Value::Null, 0o600)?;
    assert!(evidence(&machine, Path::new(host::MACHINE), &selection).is_err());
    fs::remove_file(candidate.join("staged.json"))?;
    assert!(evidence(&machine, Path::new(host::MACHINE), &selection).is_err());
    Ok(())
}

/// Decoding rejects missing nullable fields, unsupported formats and malformed guest identities.
#[test]
fn boot_binding_protocol_is_typed_and_fail_closed() -> Result<()> {
    let fixture = Fixture::new()?;
    for field in [
        "selection",
        "release_fingerprint",
        "staged",
        "generation",
        "host_record",
    ] {
        let mut invalid = fixture.binding.clone();
        invalid.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<BootBinding>(invalid).is_err(),
            "accepted missing {field}"
        );
    }
    for (field, value) in [
        ("schema", json!("unknown")),
        ("schema", json!("airlock.host-machine.v1")),
        ("generation", json!(0)),
        ("staged", json!({"usr-home":0})),
        ("staged", json!({"dom0":7})),
        ("staged", json!({"../escape":7})),
        ("staged", json!({"usr-home":"7"})),
        ("extension", json!(true)),
    ] {
        let mut invalid = fixture.binding.clone();
        invalid[field] = value;
        assert!(
            serde_json::from_value::<BootBinding>(invalid).is_err(),
            "accepted {field}"
        );
    }
    // The verified core checks mathematical entries as well as document equality.
    let decoded: BootBinding = serde_json::from_value(fixture.binding.clone())?;
    let boot = fixture.receipt.observation()?;
    let (observed, _) = evidence(
        &fixture.machine(),
        Path::new(host::MACHINE),
        decoded.selection().unwrap(),
    )?;
    let mut missing_fingerprint = decoded.verified()?;
    missing_fingerprint
        .selection
        .as_mut()
        .unwrap()
        .fingerprint
        .clear();
    assert!(!boot::snapshot(
        &missing_fingerprint,
        &boot,
        Some(&observed)
    ));
    assert!(Restoration::reconcile(&missing_fingerprint, &boot, Some(&observed)).is_none());
    for generation in [0, 7, 8] {
        let mut checked = decoded.verified()?;
        checked.guests.entries.push(boot::Guest {
            domain: "usr-home".into(),
            generation,
        });
        assert!(!boot::snapshot(&checked, &boot, Some(&observed)));
        assert!(Restoration::reconcile(&checked, &boot, Some(&observed)).is_none());
    }
    let path = fixture.storage().join("generations/2/machine.json");
    fs::write(
        &path,
        b"{\"schema\":\"airlock.host-machine.v1\",\"schema\":\"airlock.host-machine.v2\"}",
    )?;
    fixture.refuses()?;
    Ok(())
}

/// A no-selection image snapshot explicitly clears stale transaction metadata on every replay.
#[test]
fn image_binding_and_bootstrap_exception_do_not_invent_a_transaction() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut image = fixture.binding.clone();
    image["selection"] = Value::Null;
    image["release_fingerprint"] = Value::Null;
    fixture.save_binding(&image)?;
    write(
        &fixture.machine().join("selection.json"),
        &json!({"stale":true}),
        0o644,
    )?;
    write(
        &fixture.machine().join("latest.json"),
        &json!({"stale":true}),
        0o644,
    )?;
    assert!(restore_receipt(fixture.root.path(), &fixture.receipt).is_err());
    let mut pending: Value = state::read(&fixture.machine().join("transactions/1/status.json"))?;
    pending["phase"] = json!("failed");
    write(&fixture.machine().join("latest.json"), &pending, 0o600)?;
    for _ in 0..2 {
        restore_receipt(fixture.root.path(), &fixture.receipt)?;
        assert!(!fixture.machine().join("selection.json").exists());
        assert_eq!(
            state::read::<Value>(
                &fixture
                    .machine()
                    .join(crate::coordinator::DEPLOYMENT_INTENT)
            )?,
            pending
        );
        assert!(!fixture.machine().join("latest.json").exists());
    }
    fs::remove_file(fixture.storage().join("generations/2/machine.json"))?;
    assert!(restore_receipt(fixture.root.path(), &fixture.receipt).is_err());
    let mut initial = fixture.receipt.clone();
    initial.generation = 1.try_into()?;
    assert!(restore_receipt(fixture.root.path(), &initial).is_err());
    fs::remove_file(fixture.storage().join("boot-staged.json"))?;
    assert!(restore_receipt(fixture.root.path(), &initial).is_err());
    fs::remove_file(
        fixture
            .machine()
            .join(crate::coordinator::DEPLOYMENT_INTENT),
    )?;
    restore_receipt(fixture.root.path(), &initial)?;
    write(
        &fixture.machine().join("latest.json"),
        &json!({"stale":true}),
        0o644,
    )?;
    assert!(restore_receipt(fixture.root.path(), &initial).is_err());
    Ok(())
}

/// Before the first checkpoint, only the exact running image can release the boot projection.
#[test]
fn first_update_survives_a_cut_before_the_initial_checkpoint() -> Result<()> {
    let fixture = Fixture::new()?;
    let mut initial = fixture.receipt.clone();
    initial.generation = 1.try_into()?;
    let machine = fixture.machine();
    fs::rename(machine.join("candidates/one"), machine.join("baseline"))?;
    let mut pending: Value = state::read(&machine.join("transactions/1/status.json"))?;
    pending["id"] = json!("2");
    pending["previous"] = json!(format!("{}/baseline", host::MACHINE));
    pending["previous_fingerprint"] =
        json!(state::Release::load(&machine.join("baseline"))?.fingerprint());
    pending["phase"] = json!("preflight");
    write(&machine.join("latest.json"), &pending, 0o600)?;
    for _ in 0..2 {
        restore_receipt(fixture.root.path(), &initial)?;
        assert!(!machine.join("latest.json").exists());
        assert_eq!(
            state::read::<Value>(&machine.join(crate::coordinator::DEPLOYMENT_INTENT))?,
            pending
        );
    }
    Ok(())
}

/// Native publication captures a full receipt and content digest, including the precommit phase.
#[test]
fn save_captures_checked_identity_and_refuses_inconsistent_snapshot() -> Result<()> {
    let fixture = Fixture::new()?;
    let machine = fixture.machine();
    let release = machine.join("candidates/one");
    let previous = machine.join("candidates/zero");
    let selection =
        json!({"release":release,"previous":previous,"transaction":"1","profile":"test"});
    write(&machine.join("selection.json"), &selection, 0o644)?;
    let status_path = machine.join("transactions/1/status.json");
    let mut status: Value = state::read(&status_path)?;
    status["release"] = json!(release);
    status["previous"] = json!(previous);
    status["phase"] = json!("host-boot-selection");
    write(&status_path, &status, 0o600)?;
    let saved = save_receipt(
        &fixture.root.path().join("pool"),
        &fixture.storage(),
        &machine,
        &fixture.receipt,
    )?;
    let bound: Value = state::read(&fixture.storage().join("generations/2/machine.pending.json"))?;
    assert_eq!(
        state::read::<Value>(&fixture.storage().join("generations/2/machine.json"))?,
        fixture.binding
    );
    assert_eq!(serde_json::to_value(saved)?, bound);
    assert_eq!(bound["schema"], "airlock.host-machine.v2");
    assert_eq!(bound["host_record"], fixture.binding["host_record"]);
    assert_eq!(
        bound["release_fingerprint"],
        fixture.binding["release_fingerprint"]
    );
    assert_eq!(bound["selection"], selection);
    // Checkpoint must preserve this binding rather than replace it with an unfinished selection.
    assert!(!checkpoint_receipt(
        &fixture.root.path().join("pool"),
        &fixture.storage(),
        &machine,
        &fixture.receipt
    )?);
    status["phase"] = json!("failed");
    write(&status_path, &status, 0o600)?;
    assert!(!checkpoint_receipt(
        &fixture.root.path().join("pool"),
        &fixture.storage(),
        &machine,
        &fixture.receipt
    )?);
    status["phase"] = json!("reboot-required");
    write(&status_path, &status, 0o600)?;
    assert!(checkpoint_receipt(
        &fixture.root.path().join("pool"),
        &fixture.storage(),
        &machine,
        &fixture.receipt
    )?);
    let mut other_host = fixture.receipt.clone();
    other_host.system = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-host".parse()?;
    assert!(!checkpoint_receipt(
        &fixture.root.path().join("pool"),
        &fixture.storage(),
        &machine,
        &other_host
    )?);
    write(&release.join("staged.json"), &json!({}), 0o600)?;
    assert!(
        save_receipt(
            &fixture.root.path().join("pool"),
            &fixture.storage(),
            &machine,
            &fixture.receipt
        )
        .is_err()
    );
    assert_eq!(
        state::read::<Value>(&fixture.storage().join("generations/2/machine.json"))?,
        bound
    );
    Ok(())
}

/// An interruption never permits later recovery to skip fresh journal validation.
#[test]
fn changed_evidence_after_interruption_cannot_finish_the_snapshot() -> Result<()> {
    let fixture = Fixture::new()?;
    assert!(
        restore_with(fixture.root.path(), &fixture.receipt, |step| {
            ensure!(
                step != RestoreBoundary::Completed(1),
                "crash after selection publication"
            );
            Ok(())
        })
        .is_err()
    );
    let status_path = fixture.machine().join("transactions/1/status.json");
    let mut status: Value = state::read(&status_path)?;
    status["phase"] = json!("failed");
    write(&status_path, &status, 0o600)?;
    assert!(restore_receipt(fixture.root.path(), &fixture.receipt).is_err());
    assert!(!fixture.storage().join("boot-staged.json").exists());
    assert!(!fixture.machine().join("controller").is_symlink());
    Ok(())
}

/// Interrupt a real loader-default replacement with distinct dom0 versions and with a reused one.
/// Before promotion, even an acknowledged pending file must leave the previous guest map intact.
#[test]
fn selection_crash_prefixes_boot_the_previous_or_verified_guests() -> Result<()> {
    for same_dom0 in [false, true] {
        for cut in 0..=3 {
            let fixture = Fixture::new()?;
            let mut old = fixture.receipt.clone();
            if !same_dom0 {
                old.generation = 1.try_into()?;
                old.system = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-host".parse()?;
            }
            let mut previous = fixture.binding.clone();
            previous["generation"] = json!(old.generation);
            previous["system"] = json!(old.system);
            previous["host_record"] = json!(old.binding()?);
            previous["selection"] = Value::Null;
            previous["release_fingerprint"] = Value::Null;
            previous["staged"] = json!({"usr-home":3});
            write(&binding_path(&fixture.storage(), &old), &previous, 0o600)?;
            require_baseline(&fixture.storage(), &fixture.machine(), &old)?;
            let pending = binding_path(&fixture.storage(), &fixture.receipt)
                .with_file_name("machine.pending.json");
            write(&pending, &fixture.binding, 0o600)?;
            let esp = fixture.root.path().join("boot");
            mkdir_all(esp.join("loader/entries"))?;
            for name in ["previous.conf", "candidate.conf"] {
                fs::write(esp.join("loader/entries").join(name), "")?;
            }
            fs::write(esp.join("loader/loader.conf"), "default previous.conf\n")?;
            if cut >= 1 {
                let digest = fixture.arm()?;
                if cut >= 2 {
                    promote(
                        &fixture.storage(),
                        &fixture.machine(),
                        &fixture.receipt,
                        &digest,
                    )?;
                }
                if cut == 3 {
                    super::super::boot_artifacts::select_entry(&esp, "candidate.conf", false)?;
                }
            }
            let selected = fs::read_to_string(esp.join("loader/loader.conf"))?;
            let boot = if selected.starts_with("default candidate.conf") {
                &fixture.receipt
            } else {
                &old
            };
            restore_receipt(fixture.root.path(), boot)?;
            let candidate = cut == 3 || same_dom0 && cut >= 2;
            let expected = if candidate {
                &fixture.binding
            } else {
                &previous
            };
            assert_eq!(
                state::read::<Value>(&fixture.storage().join("boot-staged.json"))?,
                expected["staged"]
            );
            let selection = state::optional::<Value>(&fixture.machine().join("selection.json"))?;
            assert_eq!(selection.unwrap_or(Value::Null), expected["selection"]);
        }
    }
    Ok(())
}

/// Losing power during recovery cannot skip the journal repair or certify fresh guest checks.
#[test]
fn armed_selection_replays_after_each_interrupted_recovery_write() -> Result<()> {
    for cut in 0..=6 {
        let fixture = Fixture::new()?;
        fixture.arm()?;
        for interruption in [cut, 1] {
            let failed = restore_with(fixture.root.path(), &fixture.receipt, |step| {
                ensure!(
                    step != RestoreBoundary::Completed(interruption),
                    "interrupted after {interruption} durable writes"
                );
                Ok(())
            });
            assert!(failed.is_err());
        }
        restore_receipt(fixture.root.path(), &fixture.receipt)?;
        let history: Value = state::read(&fixture.machine().join("transactions/1/status.json"))?;
        assert_eq!(
            state::read::<Value>(&fixture.machine().join("latest.json"))?,
            history
        );
        assert_eq!(history["phase"], "reboot-required");
        assert!(history["generation_verified_at"].is_null());
        assert_eq!(history["host_selected"], SYSTEM);
        assert_eq!(history["diagnostic"], json!({"retained":true}));
        assert_eq!(
            state::read::<Value>(&fixture.storage().join("boot-staged.json"))?,
            fixture.binding["staged"]
        );
    }
    Ok(())
}

/// A missing, stale, or superseded acknowledgement never authorizes a partially selected boot.
#[test]
fn selecting_requires_the_exact_unsuperseded_acknowledgement() -> Result<()> {
    for (field, change) in [
        ("boot_binding", json!("e".repeat(64))),
        ("recovered_by", json!("2")),
        ("verified_at", Value::Null),
        ("phase", json!("failed")),
    ] {
        let fixture = Fixture::new()?;
        fixture.arm()?;
        let path = fixture.machine().join("transactions/1/status.json");
        let mut journal: Value = state::read(&path)?;
        journal[field] = change;
        write(&path, &journal, 0o600)?;
        assert!(
            require_baseline(&fixture.storage(), &fixture.machine(), &fixture.receipt).is_err()
        );
        fixture.refuses()?;
    }
    Ok(())
}
