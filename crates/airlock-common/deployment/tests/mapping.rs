//! Production layout and activation checks with synthetic kernel observations.

use airlock_deployment_core::retention::{
    mapping::{Device, Extent, FileId, Layout, Loop, Removal, Setup, Target, removal, setup},
    runtime::{Observation, Phase},
};

const FILE: FileId = FileId {
    device: 1,
    inode: 9,
};

const ROW: Extent = Extent {
    start: 0,
    length: 1024,
    offset: 512,
    capacity: 1536,
    file: FILE,
    slot: 0,
};

const BACKING: Loop = Loop {
    device: Device { major: 7, minor: 2 },
    file: FILE,
    read_only: true,
    offset: 0,
    limit: 0,
};

fn observe(present: bool) -> Observation {
    let names = if present { vec!["view".into()] } else { vec![] };
    Observation::from_inventory("view".into(), Some(names))
}

#[test]
fn requires_full_aligned_coverage_without_wrapping_either_address() {
    let large = u64::MAX - 511;
    let first = Extent {
        length: large,
        offset: 0,
        capacity: large,
        ..ROW
    };
    assert!(Layout::check(large, vec![first]).is_some());
    for (size, rows) in [
        (0, vec![]),
        (0, vec![Extent { length: 0, ..ROW }]),
        (512, vec![ROW]),
        (1536, vec![ROW]),
        (
            1024,
            vec![Extent {
                capacity: 1535,
                ..ROW
            }],
        ),
        (1024, vec![Extent { offset: 1, ..ROW }]),
        (513, vec![Extent { length: 513, ..ROW }]),
        (
            1024,
            vec![Extent {
                offset: large,
                capacity: u64::MAX,
                ..ROW
            }],
        ),
        (
            512,
            vec![
                first,
                Extent {
                    start: large,
                    ..ROW
                },
            ],
        ),
        (1536, vec![ROW, Extent { start: 512, ..ROW }]),
        (2560, vec![ROW, Extent { start: 1536, ..ROW }]),
    ] {
        assert!(Layout::check(size, rows).is_none());
    }
}

#[test]
fn requires_the_admitted_whole_file_on_a_read_only_loop() {
    let layout = Layout::check(1024, vec![ROW]).unwrap();
    for loops in [
        vec![],
        vec![Loop {
            file: FileId { inode: 8, ..FILE },
            ..BACKING
        }],
        vec![Loop {
            file: FileId { device: 2, ..FILE },
            ..BACKING
        }],
        vec![Loop {
            offset: 512,
            ..BACKING
        }],
        vec![Loop {
            limit: 1536,
            ..BACKING
        }],
        vec![Loop {
            read_only: false,
            ..BACKING
        }],
    ] {
        assert!(layout.bind(observe(false), &loops).is_none());
    }
}

#[test]
fn creation_reuse_and_activation_require_independent_evidence() {
    let layout = Layout::check(
        2048,
        vec![
            ROW,
            Extent {
                start: 1024,
                offset: 0,
                ..ROW
            },
        ],
    )
    .unwrap();
    let unknown = Observation::from_inventory("view".into(), None);
    assert!(setup(&unknown, false).is_none());
    assert!(removal(&unknown, Removal::Guest).is_none());
    assert!(layout.bind(unknown, &[BACKING]).is_none());
    assert!(matches!(
        setup(&observe(false), true),
        Some(Setup::Prepare(Phase::Preparing))
    ));
    assert!(matches!(setup(&observe(true), false), Some(Setup::Reuse)));
    assert!(setup(&observe(true), true).is_none());
    assert!(matches!(
        removal(&observe(true), Removal::Guest),
        Some(("view", Phase::Retiring))
    ));
    assert!(matches!(
        removal(&observe(true), Removal::Build(Phase::Active)),
        Some(("view", Phase::Retiring))
    ));
    for phase in [Phase::Preparing, Phase::Retiring] {
        assert!(removal(&observe(true), Removal::Build(phase)).is_none());
    }
    assert!(removal(&observe(false), Removal::Guest).is_none());

    let first = Target {
        start: 0,
        length: 2,
        offset: 1,
        device: BACKING.device,
    };
    let second = Target {
        start: 2,
        offset: 0,
        ..first
    };
    let exact = vec![first, second];
    for present in [false, true] {
        let plan = layout.bind(observe(present), &[BACKING]).unwrap();
        assert_eq!(
            plan.creation(),
            (!present).then_some(("view", exact.as_slice()))
        );
        assert!(matches!(
            plan.activate("view", true, &exact),
            Some(Phase::Active)
        ));
        assert!(plan.activate("other", true, &exact).is_none());
        assert!(plan.activate("view", false, &exact).is_none());
        for wrong in [
            vec![first],
            vec![first, second, second],
            vec![second, first],
            vec![
                first,
                Target {
                    length: 1,
                    ..second
                },
            ],
            vec![first, Target { start: 3, ..second }],
            vec![
                first,
                Target {
                    offset: 1,
                    ..second
                },
            ],
            vec![
                first,
                Target {
                    device: Device { major: 7, minor: 3 },
                    ..second
                },
            ],
        ] {
            assert!(plan.activate("view", true, &wrong).is_none());
        }
    }
}
