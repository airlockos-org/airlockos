//! Explicit trash confirmation, publication and resource identity remain distinct from deployment authority.

use airlock_deployment_core::{
    inventory::PowerState,
    purge::*,
    retirement::{Observation, Receipt, Status},
};

/// A protected original retirement record, not an independently supplied VM name.
fn receipt(status: Status) -> Receipt {
    Receipt {
        id: "42-vm".into(),
        transaction: "42".into(),
        name: "vm".into(),
        uuid: "original-uuid".into(),
        baseline: "/baseline".into(),
        configuration: "configuration-digest".into(),
        resources: "complete-volume-digest".into(),
        system: "/system".into(),
        manifest: "/manifest".into(),
        generation: "7".into(),
        status,
    }
}

/// Full named observations are compared against the protected original identity.
fn observation() -> Observation {
    Observation {
        name: "vm".into(),
        uuid: "original-uuid".into(),
        resources: "complete-volume-digest".into(),
        system: "/system".into(),
        manifest: "/manifest".into(),
        generation: "7".into(),
        power: PowerState::classify("Halted"),
    }
}

#[test]
fn deletion_and_cleanup_keep_the_same_explicitly_confirmed_identity() {
    let confirmed = AuthorizedPurge::select("42-vm", "42-vm", false)
        .unwrap()
        .bind(receipt(Status::Trashed))
        .unwrap();
    let intent = confirmed
        .prepare(&observation(), &["airlock-retired".into()])
        .unwrap();
    let request = intent.published();
    assert_eq!(request.uuid(), "original-uuid");
    let cleanup = request.removed(&[]).unwrap();
    assert_eq!(cleanup.storage(), ("vm", "7"));
    assert_eq!(cleanup.identity(), "42-vm");
    assert!(confirmed.absent(&[]).is_none());
    let interrupted = AuthorizedPurge::select("42-vm", "42-vm", false)
        .unwrap()
        .bind(receipt(Status::Purging))
        .unwrap();
    let registration = |name: &str, uuid: &str| Registration {
        name: name.into(),
        uuid: uuid.into(),
    };
    for row in [
        registration("vm", "replacement"),
        registration("renamed", "original-uuid"),
    ] {
        assert!(interrupted.absent(std::slice::from_ref(&row)).is_none());
        let request = interrupted
            .prepare(&observation(), &["airlock-retired".into()])
            .unwrap()
            .published();
        assert!(request.removed(&[row]).is_none());
    }
    let cleanup = interrupted
        .absent(&[registration("other", "unrelated")])
        .unwrap();
    assert_eq!(cleanup.storage(), ("vm", "7"));
}

#[test]
fn confirmation_canonical_identity_and_lifecycle_cannot_be_substituted() {
    assert!(AuthorizedPurge::select("42-vm", "different", true).is_none());
    let mut other = receipt(Status::Trashed);
    other.name = "other".into();
    assert!(
        AuthorizedPurge::select("42-vm", "42-vm", false)
            .unwrap()
            .bind(other)
            .is_none()
    );
    let mut other = receipt(Status::Trashed);
    other.transaction = "43".into();
    assert!(
        AuthorizedPurge::select("42-vm", "42-vm", false)
            .unwrap()
            .bind(other)
            .is_none()
    );
    for status in [
        Status::Planned,
        Status::Retiring,
        Status::Restored,
        Status::Purged,
    ] {
        assert!(
            AuthorizedPurge::select("42-vm", "42-vm", false)
                .unwrap()
                .bind(receipt(status))
                .is_none()
        );
    }
}

#[test]
fn registered_resource_replacement_active_or_unknown_state_and_missing_tag_refuse_deletion() {
    let confirmed = AuthorizedPurge::select("42-vm", "42-vm", false)
        .unwrap()
        .bind(receipt(Status::Purging))
        .unwrap();
    let tags = ["airlock-retired".into()];
    assert!(confirmed.prepare(&observation(), &[]).is_none());
    for substituted in 0..6 {
        let mut o = observation();
        match substituted {
            0 => o.name = "other".into(),
            1 => o.uuid = "replacement-uuid".into(),
            2 => o.resources = "replacement-volumes".into(),
            3 => o.generation = "8".into(),
            4 => o.system = "/other-system".into(),
            _ => o.manifest = "/other-manifest".into(),
        }
        assert!(confirmed.prepare(&o, &tags).is_none());
    }
    for state in ["Running", "Paused", "Transient", "", "unknown"] {
        let mut o = observation();
        o.power = PowerState::classify(state);
        assert!(confirmed.prepare(&o, &tags).is_none());
    }
}
