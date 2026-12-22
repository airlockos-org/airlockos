//! Replay interruption and incorrect replies at every command of a published attempt.

mod support;
use airlock_deployment_core::{
    engine::{
        Command::*,
        Engine,
        Evidence::{self, *},
        Route,
    },
    operation::{DurableOperation, IntentBinding},
    publication::Event,
};

fn published() -> DurableOperation {
    let plan = support::approved(&support::effects(), vec![]).unwrap();
    let mut gate = support::durable(plan, false);
    gate.advance(Event::IntentSaved);
    gate.advance(Event::ApprovalSaved);
    gate
}

fn begin(gate: &mut DurableOperation, route: Route) -> Option<Engine> {
    Engine::begin(
        gate,
        &support::context().attempt,
        &IntentBinding::new("intent".into()),
        route,
    )
}

#[test]
fn publication_and_identity_are_required_once() {
    let route = Route {
        copies: false,
        reconnect: false,
    };
    let plan = support::approved(&support::effects(), vec![]).unwrap();
    let mut unpublished = support::durable(plan, false);
    unpublished.advance(Event::IntentSaved);
    assert!(begin(&mut unpublished, route).is_none());

    let mut wrong = published();
    assert!(
        Engine::begin(
            &mut wrong,
            &support::context().attempt,
            &IntentBinding::new("other".into()),
            route
        )
        .is_none()
    );
    assert!(begin(&mut wrong, route).is_none());

    let mut gate = published();
    assert_eq!(begin(&mut gate, route).unwrap().command(), Stage);
    assert!(begin(&mut gate, route).is_none());
}

#[test]
fn every_prefix_requires_exact_evidence_or_stops_for_recovery() {
    let steps = [
        (Stage, Staged),
        (PrepareBoot, BootPrepared),
        (SaveSelection, SelectionSaved),
        (Stop, Stopped),
        (Retire, Retired),
        (Configure, Configured),
        (CopyPrivate, Copied),
        (Restore, Restored),
        (Start, Started),
        (Verify, Verified),
        (Reconnect, Reconnected),
        (BindBoot, Bound),
        (JournalBinding, BindingJournaled),
        (SelectBoot, BootSelected),
        (Publish, Published),
    ];
    let replies = || steps.iter().map(|&(_, e)| e).chain([Evidence::Interrupted]);
    for copies in [false, true] {
        for reconnect in [false, true] {
            let route = Route { copies, reconnect };
            let mut prefix = Vec::new();
            let mut engine = begin(&mut published(), route).unwrap();
            for (command, expected) in steps {
                if (command == CopyPrivate && !copies) || (command == Reconnect && !reconnect) {
                    continue;
                }
                assert!(engine.expects(expected));
                assert_eq!(engine.command(), command);
                for wrong in replies().filter(|&e| e != expected) {
                    let mut replay = begin(&mut published(), route).unwrap();
                    for &receipt in &prefix {
                        replay.observe(receipt);
                    }
                    assert!(!replay.expects(wrong));
                    assert_eq!(replay.command(), command);
                    replay.observe(wrong);
                    let stopped = match command {
                        JournalBinding | SelectBoot | Publish => PreserveJournal,
                        _ => RecordFailure,
                    };
                    assert_eq!(replay.command(), stopped, "{command:?} received {wrong:?}");
                    for late in replies() {
                        assert!(!replay.expects(late));
                        replay.observe(late);
                        assert_eq!(replay.command(), stopped);
                    }
                }
                engine.observe(expected);
                prefix.push(expected);
            }
            assert_eq!(engine.command(), Done);
            for late in replies() {
                assert!(!engine.expects(late));
                engine.observe(late);
                assert_eq!(engine.command(), PreserveJournal);
            }
        }
    }
}
