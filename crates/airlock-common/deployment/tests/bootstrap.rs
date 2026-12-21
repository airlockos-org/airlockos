//! The destructive phase requires two independent inventories.

use airlock_deployment_core::boot::bootstrap::Cleanup;

#[test]
fn only_exact_recovery_and_staging_observations_allow_removal() {
    let protected = ["kernel".to_string(), "system".to_string()];
    let ordinary = ["old".to_string(), "tools".to_string()];
    let check = |recovered: &[String], staged: &[String]| {
        Cleanup::check(&protected, recovered, ordinary.to_vec(), staged)
    };
    assert!(Cleanup::check(&[], &[], vec![], &[]).is_none());
    assert!(check(&protected[..1], &ordinary).is_none());
    assert!(check(&ordinary, &ordinary).is_none());
    assert!(check(&protected, &protected).is_none());
    assert!(check(&protected, &ordinary[..1]).is_none());
    assert!(check(&protected, &["old".into(), "other".into()]).is_none());
    assert_eq!(check(&protected, &ordinary).unwrap().entries(), ordinary);
    assert!(
        Cleanup::check(&protected, &protected, vec![], &[])
            .unwrap()
            .entries()
            .is_empty()
    );
}
