//! The same durable evidence must lead writers and recovery to compatible actions.

use airlock_deployment_core::storage::generation::{
    Document, Journal, Key, Mode, Plan, Step, decide, selected,
};

#[test]
fn publication_and_recovery_agree_on_the_commit_boundary() {
    for (j, m, writer, recovery) in [
        (
            Journal::Preparing,
            Document::Missing,
            Some(Step::Prepare),
            Some(Step::Abort),
        ),
        (
            Journal::Preparing,
            Document::Prepared,
            Some(Step::Commit),
            Some(Step::Abort),
        ),
        (Journal::Preparing, Document::Committed, None, None),
        (
            Journal::Aborted,
            Document::Missing,
            None,
            Some(Step::Discard),
        ),
        (
            Journal::Aborted,
            Document::Prepared,
            None,
            Some(Step::Discard),
        ),
        (Journal::Aborted, Document::Committed, None, None),
        (Journal::Committed, Document::Missing, None, None),
        (
            Journal::Committed,
            Document::Prepared,
            Some(Step::Finalize),
            Some(Step::Finalize),
        ),
        (
            Journal::Committed,
            Document::Committed,
            Some(Step::Published),
            Some(Step::Published),
        ),
    ] {
        assert_eq!(decide(j, m, Mode::Publish, false, false), writer);
        assert_eq!(decide(j, m, Mode::Recover, false, false), recovery);
        if matches!(recovery, Some(Step::Abort | Step::Discard)) {
            assert!(decide(j, m, Mode::Recover, true, false).is_none());
        }
    }
    assert_eq!(
        decide(
            Journal::Committed,
            Document::Missing,
            Mode::Recover,
            false,
            true
        ),
        Some(Step::Retired)
    );
    assert!(
        decide(
            Journal::Committed,
            Document::Missing,
            Mode::Recover,
            true,
            true
        )
        .is_none()
    );
}

#[test]
fn identity_and_observed_selection_are_independent_of_writer_intent() {
    let key = Key {
        domain: "guest",
        number: 8,
        transaction: "admit",
    };
    assert!(key.matches(key));
    for other in [
        Key {
            domain: "other",
            ..key
        },
        Key { number: 7, ..key },
        Key {
            transaction: "other",
            ..key
        },
    ] {
        assert!(!key.matches(other));
    }
    assert!(Plan::new(8, Some(8), false, true, true).is_none());
    assert!(Plan::new(8, None, true, true, true).is_none());
    assert!(Plan::new(8, None, true, false, false).is_none());
    let transfer = Plan::new(8, Some(4), true, false, true).unwrap();
    assert!(
        transfer
            .selection(Journal::Committed, Document::Committed)
            .is_none()
    );
    assert_eq!(transfer.confirm(Some(4)), Some(false));
    assert!(transfer.confirm(None).is_none());
    assert!(transfer.confirm(Some(8)).is_none());
    let local = Plan::new(8, Some(4), false, true, false).unwrap();
    assert!(
        local
            .selection(Journal::Committed, Document::Prepared)
            .is_none()
    );
    assert_eq!(
        local.selection(Journal::Committed, Document::Committed),
        Some(8)
    );
    assert_eq!(local.confirm(Some(8)), Some(true));
    assert!(local.confirm(Some(4)).is_none());
    assert!(local.confirm(None).is_none());
    assert!(!selected(0, Some(0)));
}
