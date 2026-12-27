//! Admission checks run before starting the private Nix importer.
use super::*;
use serde_json::json;

fn fixture() -> Result<(Candidate, Inventory)> {
    let candidate: Candidate = serde_json::from_value(json!({
        "instance":"11111111-1111-1111-1111-111111111111",
        "job":{
            "profile":"qemu-lab",
            "nonce":"22222222-2222-2222-2222-222222222222",
            "header":{"schema":"airlock.sys-ctrl-guest-request.v1","action":"machine-prepare",
            "revision":"a".repeat(40),"lock_hash":"b".repeat(64),"archive_bytes":42}
        },
        "result":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-release"
    }))?;
    let object = Object {
        nar_hash: format!("sha256-{}", STANDARD.encode(Sha256::digest(b"nar"))),
        nar_size: 3,
        references: BTreeSet::new(),
        deriver: None,
        signatures: None,
    };
    let inventory = BTreeMap::from([(candidate.result.clone(), object)]);
    Ok((candidate, inventory))
}

#[test]
fn require_exact_reachable_closure_and_unique_cache_keys() -> Result<()> {
    let (candidate, mut paths) = fixture()?;
    reachable(&candidate, &paths)?;
    let result = &candidate.result;
    let dependency: StorePath = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-system".parse()?;
    paths.insert(dependency.clone(), paths[result].clone());
    assert!(reachable(&candidate, &paths).is_err());
    paths
        .get_mut(result)
        .unwrap()
        .references
        .insert(dependency.clone());
    let connected = reachable(&candidate, &paths)?;
    check_missing(&connected, std::slice::from_ref(result))?;
    check_missing(&connected, std::slice::from_ref(&dependency))?;
    let alias = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-other".parse::<StorePath>()?;
    paths.insert(alias.clone(), paths[result].clone());
    paths
        .get_mut(result)
        .unwrap()
        .references
        .insert(alias.clone());
    assert!(reachable(&candidate, &paths).is_err());
    paths.remove(&alias);
    assert!(reachable(&candidate, &paths).is_err());
    Ok(())
}

#[test]
fn only_explicit_builds_accept_recipe_roots() -> Result<()> {
    let (mut candidate, mut paths) = fixture()?;
    let recipe: StorePath = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-test.drv".parse()?;
    for action in [
        Action::GuestPrepare,
        Action::GuestApply,
        Action::MachinePrepare,
        Action::MachineApply,
    ] {
        candidate.job.header.action = action;
        reachable(&candidate, &paths)?;
        candidate.recipe = Some(recipe.clone());
        paths.insert(recipe.clone(), paths[&candidate.result].clone());
        assert!(reachable(&candidate, &paths).is_err());
        candidate.recipe = None;
        assert!(reachable(&candidate, &paths).is_err());
        paths.remove(&recipe);
    }
    candidate.job.header.action = Action::MachineBuild;
    assert!(reachable(&candidate, &paths).is_err());
    candidate.recipe = Some(recipe.clone());
    paths.insert(recipe, paths[&candidate.result].clone());
    reachable(&candidate, &paths)?;
    Ok(())
}

#[test]
fn altered_or_truncated_bytes_never_publish_cache_metadata() -> Result<()> {
    let (candidate, paths) = fixture()?;
    let path = &candidate.result;
    for (mut payload, valid) in [(b"na".as_slice(), false), (b"bad", false), (b"nar", true)] {
        let dir = tempfile::tempdir()?;
        assert_eq!(
            stage(dir.path(), path, &paths[path], &mut payload).is_ok(),
            valid
        );
        assert_eq!(
            dir.path()
                .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo")
                .exists(),
            valid
        );
    }
    Ok(())
}

#[test]
fn interrupted_transfer_cleanup_stays_inside_the_operation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let abandoned = tempfile::Builder::new()
        .prefix(STAGING)
        .rand_bytes(16)
        .tempdir_in(root.path())?
        .keep();
    let other = root.path().join("worker-cache-other");
    fs::create_dir(&other)?;
    std::os::unix::fs::symlink(&other, abandoned.join("link"))?;
    reclaim(root.path())?;
    reclaim(root.path())?;
    assert!(other.is_dir());
    assert!(!abandoned.exists());
    Ok(())
}

#[test]
fn guest_reuse_requires_the_same_source_target_profile_and_local_graph() -> Result<()> {
    use super::super::{GuestResult, ReleaseProfile};
    let (candidate, inventory) = fixture()?;
    let mut header = candidate.job.header;
    header.action = Action::GuestPrepare;
    header.target = Some("usr-home".parse()?);
    let result = candidate.result;
    let saved = GuestResult {
        profile: ReleaseProfile::QemuLab,
        target: "usr-home".parse()?,
        source: header.source(),
        retained: None,
        imported: Imported {
            fingerprint: Imported::fingerprint(&result, &inventory)?,
            paths: vec![result.clone()],
            result: result.clone(),
        },
    };
    assert!(saved.matches(&header, ReleaseProfile::QemuLab));
    header.action = Action::GuestApply;
    assert!(saved.matches(&header, ReleaseProfile::QemuLab));
    assert!(!saved.matches(&header, ReleaseProfile::UsbLab));
    let mut changed = header.clone();
    changed.target = Some("usr-assistant".parse()?);
    assert!(!saved.matches(&changed, ReleaseProfile::QemuLab));
    changed = header.clone();
    changed.lock_hash = "c".repeat(64).parse()?;
    assert!(!saved.matches(&changed, ReleaseProfile::QemuLab));
    changed = header;
    changed.revision = "d".repeat(40).parse()?;
    assert!(!saved.matches(&changed, ReleaseProfile::QemuLab));
    let mut modified = inventory.clone();
    modified.get_mut(&result).unwrap().nar_size += 1;
    assert_ne!(
        saved.imported.fingerprint,
        Imported::fingerprint(&result, &modified)?
    );
    Ok(())
}

#[test]
fn signature_claims_cannot_inject_cache_fields() -> Result<()> {
    let (candidate, inventory) = fixture()?;
    let mut object = inventory[&candidate.result].clone();
    let signature = format!("cache.nixos.org-1:{body}==", body = "A".repeat(86));
    for (claim, expected) in [
        (format!("{signature}\nURL: other"), false),
        (signature, true),
    ] {
        let cache = tempfile::tempdir()?;
        object.signatures = Some(vec![claim]);
        stage(cache.path(), &candidate.result, &object, &mut &b"nar"[..])?;
        let info = fs::read_to_string(
            cache
                .path()
                .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"),
        )?;
        assert_eq!(info.contains("Sig: "), expected);
        assert!(!info.contains("other"));
    }
    Ok(())
}
