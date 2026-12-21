//! Faults at the real layout, preparation, creation and activation boundaries.
use super::*;
use crate::fs::ensure_pool;
use airlock_deployment_core::retention::mapping::Device;

const NAME: &str = "airlock-test-view";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Identity,
    Create,
    Readback,
    Table,
    Writable,
}

struct Fixture {
    // Boundary at which the synthetic kernel diverges.
    fault: Fault,
    // Whether an existing mapper must be left untouched.
    existing: bool,
    // Device effects in dispatch order.
    calls: Vec<&'static str>,
}

impl Devices for Fixture {
    fn associate(&mut self, backing: &Backing, create: bool) -> Result<(String, Loop)> {
        assert_ne!(create, self.existing);
        self.calls.push("associate");
        let mut file = backing.file;
        if self.fault == Fault::Identity {
            file.inode ^= 1;
        }
        Ok((
            "/dev/loop9".into(),
            Loop {
                device: Device { major: 7, minor: 9 },
                file,
                read_only: true,
                offset: 0,
                limit: 0,
            },
        ))
    }

    fn create(&mut self, name: &str, table: &str) -> Result<()> {
        assert!(!self.existing);
        assert_eq!(name, NAME);
        assert_eq!(table, "0 1 linear 7:9 1\n1 1 linear 7:9 0\n");
        self.calls.push("create");
        ensure!(self.fault != Fault::Create, "injected create failure");
        Ok(())
    }

    fn readback(&mut self, name: &str, node: &str) -> Result<device::Live> {
        self.calls.push("read");
        assert_eq!(node, format!("/dev/mapper/{NAME}"));
        ensure!(self.fault != Fault::Readback, "injected readback failure");
        let first = Target {
            start: 0,
            length: 1,
            device: Device { major: 7, minor: 9 },
            offset: 1,
        };
        let second = Target {
            start: 1,
            offset: u64::from(self.fault == Fault::Table),
            ..first
        };
        Ok(device::Live {
            name: name.into(),
            live_read_only: self.fault != Fault::Writable,
            targets: vec![first, second],
        })
    }
}

fn layout(root: &Path) -> Result<Resolved> {
    ensure_pool(root)?;
    let path = segments::blob(root, "000001")?;
    fs::write(&path, [0u8; 1024])?;
    let first = MapExtent {
        logical_offset: 0,
        length: 512,
        segment_offset: 512,
        segment_id: "000001".into(),
        segment_blob: path,
        object: "object".into(),
        object_sha256: "a".repeat(64),
    };
    let second = MapExtent {
        logical_offset: 512,
        segment_offset: 0,
        ..first.clone()
    };
    Resolved::check(root, 1024, &[first, second])
}

#[test]
fn new_and_reused_devices_require_the_same_complete_readback() -> Result<()> {
    for existing in [false, true] {
        for fault in [
            Fault::None,
            Fault::Identity,
            Fault::Create,
            Fault::Readback,
            Fault::Table,
            Fault::Writable,
        ] {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let resolved = layout(root)?;
            let names = if existing { vec![NAME.into()] } else { vec![] };
            let observed = Observation::from_inventory(NAME.into(), Some(names));
            let mut io = Fixture {
                fault,
                existing,
                calls: vec![],
            };
            let mut prepared = false;
            let result = resolved.reconcile(&mut io, root, observed, false, |phase| {
                assert!(matches!(phase, Phase::Preparing));
                prepared = true;
                Ok(())
            });
            assert_ne!(prepared, existing);
            let mut calls = vec!["associate"];
            if fault != Fault::Identity {
                if !existing {
                    calls.push("create");
                }
                if existing || fault != Fault::Create {
                    calls.push("read");
                }
            }
            assert_eq!(io.calls, calls);
            if fault == Fault::None || existing && fault == Fault::Create {
                let view = result?;
                assert_eq!(view.segments.len(), 1);
                assert!(matches!(view.phase, Phase::Active));
            } else {
                assert!(result.is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn failed_preparation_uncertainty_and_build_collisions_have_no_device_effects() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let resolved = layout(root)?;
    let mut io = Fixture {
        fault: Fault::None,
        existing: false,
        calls: vec![],
    };
    for names in [None, Some(vec![NAME.to_owned()])] {
        let observed = Observation::from_inventory(NAME.into(), names);
        assert!(
            resolved
                .reconcile(&mut io, root, observed, true, |_| panic!("replaced pin"))
                .is_err()
        );
    }
    let absent = Observation::from_inventory(NAME.into(), Some(vec![]));
    assert!(
        resolved
            .reconcile(&mut io, root, absent, true, |_| anyhow::bail!("failed pin"))
            .is_err()
    );
    assert!(io.calls.is_empty());
    Ok(())
}
