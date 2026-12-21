//! Exercise production segment decisions at capacity, crash and corruption boundaries.

use airlock_deployment_core::retention::{
    allocation::{
        Accounting, Destination, Disposition, Inventory, Range, Snapshot, append, place, reserve,
    },
    segments::State,
};

const FIRST: Range = Range {
    offset: 0,
    size: 512,
};

const ACCOUNT: Accounting = Accounting {
    target: 8192,
    used: 512,
    count: 1,
    oversized: false,
    received: false,
};

const OPEN: Snapshot = Snapshot {
    state: State::Open,
    length: Some(512),
    writable: true,
    tail: 0,
    selected: true,
    aborted: false,
    close_requested: false,
};

#[test]
fn reservations_exclude_every_observed_numeric_identity() {
    assert_eq!(reserve(&[], 512), Some(1));
    assert_eq!(reserve(&[10, 1, 10, 4], 512), Some(11));
    assert_eq!(reserve(&[10, u64::MAX, 4], 512), None);
    assert_eq!(reserve(&[], 0), None);
}

#[test]
fn capacity_is_decided_after_alignment_without_wrapping() {
    for invalid in [0, 1, 511, 513, u64::MAX] {
        assert!(place(0, invalid, 8192).is_none());
    }
    assert!(place(0, 512, 511).is_none());
    let exact = place(512, 4096, 8192).unwrap();
    assert_eq!((exact.offset, exact.end), (4096, 8192));
    assert!(exact.seal && !exact.rollover && !exact.oversized);
    for (used, target) in [
        (512, 8191),
        (u64::MAX, u64::MAX),
        (u64::MAX - 4095, u64::MAX),
    ] {
        let next = place(used, 4096, target).unwrap();
        assert!(next.rollover);
        assert_eq!((next.offset, next.end), (0, 4096));
    }
    let huge = place(0, u64::MAX - 511, 512).unwrap();
    assert!(huge.oversized && huge.seal && !huge.rollover);
}

#[test]
fn accounting_checks_every_range_and_allows_only_fixed_received_gaps() {
    let second = Range {
        offset: 4096,
        size: 512,
    };
    let packed = Accounting {
        used: 4608,
        count: 2,
        ..ACCOUNT
    };
    let checked = |a, rows: &[Range]| Inventory::check(a, rows).is_some();
    assert!(checked(packed, &[FIRST, second]));
    for invalid in [
        Accounting { count: 1, ..packed },
        Accounting {
            used: 4096,
            ..packed
        },
        Accounting {
            used: 5120,
            ..packed
        },
        Accounting {
            target: 4096,
            ..packed
        },
        Accounting {
            oversized: true,
            ..packed
        },
    ] {
        assert!(!checked(invalid, &[FIRST, second]));
    }
    let received = Accounting {
        received: true,
        used: 8192,
        ..ACCOUNT
    };
    assert!(checked(received, &[second]));
    assert!(!checked(
        Accounting {
            received: false,
            ..received
        },
        &[second]
    ));
    for bad in [
        FIRST,
        Range {
            offset: 4095,
            ..second
        },
        Range { size: 1, ..second },
        Range { size: 0, ..second },
        Range {
            size: u64::MAX - 511,
            ..second
        },
    ] {
        assert!(!checked(
            Accounting {
                count: 2,
                ..received
            },
            &[FIRST, bad]
        ));
    }
    assert!(checked(
        Accounting {
            target: 512,
            used: 1024,
            oversized: true,
            ..ACCOUNT
        },
        &[Range {
            size: 1024,
            ..FIRST
        }]
    ));
}

#[test]
fn only_a_complete_selected_open_segment_can_receive_an_append() {
    let inv = Inventory::check(ACCOUNT, &[FIRST]).unwrap();
    let plan = |s, size, target| append(Some((&inv, s)), size, target);
    let next = plan(OPEN, 512, 8192).unwrap();
    assert_eq!(next.destination, Destination::Current);
    assert_eq!(
        (next.before, next.count, next.placement.end),
        (512, 2, 4608)
    );
    assert_eq!(
        plan(OPEN, 512, 16384).unwrap().destination,
        Destination::Rotate
    );
    assert_eq!(
        plan(OPEN, 4608, 8192).unwrap().destination,
        Destination::Rotate
    );
    assert_eq!(
        plan(OPEN, 8704, 8192).unwrap().destination,
        Destination::Dedicated
    );
    assert_eq!(
        append(None, 512, 8192).unwrap().destination,
        Destination::Fresh
    );
    for s in [
        Snapshot {
            writable: false,
            ..OPEN
        },
        Snapshot {
            selected: false,
            ..OPEN
        },
        Snapshot {
            close_requested: true,
            ..OPEN
        },
        Snapshot {
            aborted: true,
            ..OPEN
        },
        Snapshot {
            length: Some(513),
            ..OPEN
        },
    ] {
        assert!(plan(s, 512, 8192).is_none());
        assert_eq!(
            inv.reconcile(s),
            Some(Disposition::Seal(s.length.unwrap() - 512))
        );
    }
    for length in [None, Some(511)] {
        assert!(inv.reconcile(Snapshot { length, ..OPEN }).is_none());
    }
    let sealed = Snapshot {
        state: State::Sealed,
        writable: false,
        length: Some(555),
        tail: 43,
        ..OPEN
    };
    assert_eq!(inv.reconcile(sealed), Some(Disposition::Closed));
    assert!(plan(sealed, 512, 8192).is_none());
    assert!(inv.reconcile(Snapshot { tail: 0, ..sealed }).is_none());
    assert!(
        inv.reconcile(Snapshot {
            writable: true,
            ..sealed
        })
        .is_none()
    );
    assert_eq!(
        inv.reconcile(Snapshot {
            length: None,
            ..sealed
        }),
        Some(Disposition::MissingSealed)
    );
    let empty = Inventory::check(
        Accounting {
            used: 0,
            count: 0,
            ..ACCOUNT
        },
        &[],
    )
    .unwrap();
    assert_eq!(
        empty.reconcile(Snapshot {
            length: None,
            ..OPEN
        }),
        Some(Disposition::CreateEmpty)
    );
}
