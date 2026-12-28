//! Replay the production session reader from each durable publication boundary.

use super::super::{DECLARATION, needs_reconciliation, offline, stopped};
use super::*;

const HOME: &str = "usr-home-runtime-store";
const WORK: &str = "usr-work-runtime-store";

/// Simulate Qubes pin callbacks without requiring a device mapper.
fn pin(root: &Path, domain: &str, id: u64, volume: &str) -> Result<()> {
    let path = records::running_path(root, domain, id, volume)?;
    std::fs::create_dir_all(path.parent().unwrap())?;
    fs::write(
        &path,
        &serde_json::json!({
            "schema":"airlock.closure-store.running-ref.v1", "status":"running",
            "domain":domain, "generation":id, "volume":volume
        }),
        0o600,
    )
}

/// Replace only the pool pointer. The test controls when the session is written.
fn point(root: &Path, domain: &str, id: u64) -> Result<()> {
    let dir = root.join("domains").join(domain);
    std::fs::create_dir_all(&dir)?;
    airlock_fs::replace_symlink(
        &dir.join("current"),
        Path::new(&format!("generations/{id}")),
        airlock_fs::ParentSymlinks::Reject,
    )?;
    Ok(())
}

/// Crashes before either guest, between guests, and inside a single guest's
/// publication must all permit the forward and reverse approved transitions.
#[test]
fn interrupted_pair_uses_each_actual_boot_and_committed_binding() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    for domain in [HOME, WORK] {
        point(root, domain, 1)?;
        for volume in ["store", "store-data"] {
            pin(root, domain, 1, volume)?;
        }
    }
    let replay = |domain: &str, expected| -> Result<()> {
        for (from, to) in [(1, 2), (2, 1)] {
            let session = Session::for_update(root, domain.into(), from, to)?.unwrap();
            assert_eq!(session.boot, generation(1));
            assert_eq!(session.active.selected, generation(expected));
            assert_eq!(session.active.covering, generation(expected));
            assert!(session.pending.is_none());
        }
        Ok(())
    };
    replay(HOME, 1)?;
    replay(WORK, 1)?;
    let mut home = Session::for_update(root, HOME.into(), 1, 2)?.unwrap();
    assert!(matches!(home.reserve(generation(2)), Some(Slots::New(_))));
    home.save(root)?;
    replay(HOME, 1)?;
    home.pending = Some(Binding {
        selected: generation(2),
        covering: generation(2),
    });
    home.save(root)?;
    replay(HOME, 1)?;
    point(root, HOME, 2)?;
    replay(HOME, 2)?;
    replay(WORK, 1)?;
    point(root, HOME, 3)?;
    assert!(Session::read(root, HOME).is_err());
    records::running(root, WORK, 1, "store", false)?;
    assert!(Session::for_update(root, WORK.into(), 2, 1).is_err());
    Ok(())
}

/// A host need not reboot to finish cleanup after the final callback died.
#[test]
fn interrupted_stop_never_restarts_the_previous_pair() -> Result<()> {
    for (first, last) in [("store", "store-data"), ("store-data", "store")] {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path();
        let mut session = Session::initial(HOME.into(), generation(1))?;
        // A new admission of the boot inventory does not require extra disks.
        session.active.selected = generation(3);
        point(root, HOME, 3)?;
        session.begin_stop(root)?;
        pin(root, HOME, 1, first)?;
        pin(root, HOME, 1, last)?;
        records::running(root, HOME, 1, first, false)?;
        stopped(root, HOME)?;
        let read = || Session::read(root, HOME).map(Option::unwrap);
        assert!(read()?.reconcile_boot(root, Action::Start).is_err());
        read()?.reconcile_boot(root, Action::Stop)?;
        records::running(root, HOME, 1, last, false)?;
        // No stopped() here. A new process must recover from the disk record.
        read()?.reconcile_boot(root, Action::Start)?;
        let resumed = read()?;
        assert_eq!(resumed.boot, generation(3));
        assert_eq!(resumed.active.covering, resumed.boot);
        assert!(!resumed.stopping);
    }
    Ok(())
}

/// Compact fixture generation numbers stay positive.
fn generation(id: u64) -> GenerationId {
    id.try_into().unwrap()
}

/// A crash outside the session lifetime cannot strand a declaration or
/// let halted reconciliation release another volume or VM.
#[test]
fn offline_replays_declaration_retirement() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let home = "usr-home-runtime-store";
    let work = "usr-work-runtime-store";
    for (domain, volume) in [(home, DECLARATION), (work, DECLARATION), (home, "store")] {
        pin(root, domain, 7, volume)?;
    }
    assert!(needs_reconciliation(root, home)?);
    offline(root, home)?;
    offline(root, home)?;
    assert!(!needs_reconciliation(root, home)?);
    assert!(needs_reconciliation(root, work)?);
    assert!(records::running_path(root, home, 7, "store")?.try_exists()?);
    Ok(())
}

/// Keeping the original pair and earlier layers permits a rollback even at capacity.
#[test]
fn repeated_upgrades_are_bounded_and_preserve_old_readers() -> Result<()> {
    let root = tempfile::tempdir()?;
    let domain = "usr-home-runtime-store";
    let mut s = Session::initial(domain.into(), generation(1))?;
    std::fs::create_dir_all(root.path().join("domains").join(domain))?;
    for (i, expected) in APPLICATION_DISKS.into_iter().enumerate() {
        let next = generation(i as u64 + 2);
        assert!(matches!(s.reserve(next), Some(Slots::New(slots)) if slots == expected));
        s.active = Binding {
            selected: next,
            covering: next,
        };
        s.save(root.path())?;
        assert_eq!(Session::read(root.path(), domain)?, Some(s.clone()));
    }
    let full = s.clone();
    assert!(s.reserve(generation(99)).is_none());
    assert!(matches!(s.reserve(s.boot), Some(Slots::Reserved)));
    assert!(matches!(s.reserve(generation(2)), Some(Slots::Reserved)));
    assert_eq!(s, full);
    assert!(s.validate("usr-work-runtime-store").is_err());
    assert!(s.running(root.path()).is_err());
    s.active.selected = generation(99);
    s.active.covering = s.boot;
    s.validate(domain)?;
    s.active.covering = generation(100);
    assert!(s.validate(domain).is_err());
    s.active.selected = s.boot;
    s.active.covering = s.boot;
    s.layers[0] = s.boot;
    assert!(s.validate(domain).is_err());
    Ok(())
}

#[test]
fn eligibility_is_scoped_to_exact_personal_runtime_namespaces() {
    for guest in airlock_machine_core::model::APPLICATION_GUESTS {
        assert!(personal(&crate::runtime_namespace(guest)));
        assert!(!personal(guest));
    }
    for domain in [
        "sys-ctrl-runtime-store",
        "usr-home-runtime-store-extra",
        "shared-build-store",
    ] {
        assert!(!personal(domain));
    }
}

/// Recovery must reject contradictory ownership before consulting the current
/// pointer, including a pending alias that shadows an already attached disk.
#[test]
fn contradictory_session_records_never_resolve() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    point(root, HOME, 1)?;
    let mut session = Session::initial(HOME.into(), generation(1))?;
    session.reserve(generation(2)).unwrap();
    let path = Session::path(root, HOME)?;
    for (stopping, selected, covering) in
        [(true, 2, 2), (false, 1, 1), (false, 2, 1), (false, 3, 4)]
    {
        session.stopping = stopping;
        session.pending = Some(Binding {
            selected: generation(selected),
            covering: generation(covering),
        });
        assert!(session.save(root).is_err());
        fs::write(&path, &session, 0o600)?;
        assert!(Session::read(root, HOME).is_err());
    }
    Ok(())
}
