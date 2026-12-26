//! Exercise storage invariants directly, with all filesystem work in temporary directories.

use super::{Request, execute, filtered_device, normalize};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

/// Stable volume IDs stay distinct even when the consumers pin the same generation.
#[test]
fn builder_namespace_is_bound_to_the_consuming_guest() {
    let config = json!({"name":"builder-data","generation":3,"view_kind":"erofs-blob-map"});
    for owner in airlock_nix_core::builder_store::Role::ALL {
        let domain = owner.name().parse().unwrap();
        let options = config.as_object().unwrap().clone();
        let result = normalize(Some(&domain), options.clone(), false).unwrap();
        assert_eq!(
            result.fields.domain_name.as_deref(),
            Some(owner.attachment())
        );
        let mut persisted = options;
        persisted.insert("vid".into(), json!("existing"));
        persisted.insert("domain_name".into(), json!(owner.attachment()));
        for guest in ["usr-assistant", "sys-ctrl", "usr-home"] {
            assert_eq!(
                normalize(Some(&guest.parse().unwrap()), persisted.clone(), false).is_ok(),
                guest == owner.name()
            );
        }
    }
}

/// Mapper paths belong to an attachment, never the persisted Qubes configuration.
#[test]
fn normalization_preserves_immutable_metadata_without_transient_devices() {
    let domain = "usr-home".parse().unwrap();
    let config = json!({"name":"store-data", "generation":3,
        "view_kind":"erofs-blob-map", "view_path":"/dev/mapper/stale",
        "blob_map_path":"/pool/map.json", "blob_logical_size":"4096"});
    let result = serde_json::to_value(
        normalize(Some(&domain), config.as_object().unwrap().clone(), false).unwrap(),
    )
    .unwrap();
    assert_eq!(
        result["config"]["vid"],
        "domains/usr-home-runtime-store/generations/3/store-data"
    );
    assert_eq!(result["fields"]["domain_name"], "usr-home-runtime-store");
    assert_eq!(result["config"]["save_on_stop"], true);
    assert!(result["fields"]["view_path"].is_null());
    assert!(result["persisted"].get("view_path").is_none());
    assert_eq!(result["persisted"]["generation"], "3");
    assert_eq!(result["persisted"]["blob_logical_size"], 4096);

    for field in ["rw", "snap_on_start"] {
        let mut invalid = config.clone();
        invalid[field] = json!(true);
        assert!(normalize(Some(&domain), invalid.as_object().unwrap().clone(), false).is_err());
    }
    assert!(normalize(Some(&domain), config.as_object().unwrap().clone(), true).is_err());
}

/// Resolve real temporary symlinks to catch mapper aliases of global backing bytes.
#[test]
fn filtered_devices_reject_backing_aliases_and_unfiltered_paths() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::create_dir(root.join("mapper")).unwrap();
    fs::write(root.join("filtered"), "filtered extents").unwrap();
    fs::write(root.join("backing"), "global storage").unwrap();
    symlink("../filtered", root.join("mapper/safe")).unwrap();
    symlink("../backing", root.join("mapper/alias")).unwrap();
    let resolve = |path: &Path| fs::canonicalize(root.join(path.strip_prefix("/dev").unwrap()));
    let backings = [PathBuf::from("/dev/backing")];
    let check = |device: &str| filtered_device(Path::new(device), &backings, resolve);

    assert_eq!(
        check("/dev/mapper/safe").unwrap(),
        Path::new("/dev/mapper/safe")
    );
    assert!(
        check("/dev/mapper/alias")
            .unwrap_err()
            .to_string()
            .contains("backing storage")
    );
    for device in [
        "/dev/backing",
        "/dev/mapper/nested/device",
        "/dev/mapper/../backing",
    ] {
        assert!(check(device).is_err(), "device: {device}");
    }
}

/// An invalid view must fail before attachment or a running generation is recorded.
#[test]
fn failed_start_does_not_pin_a_generation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("pool");
    let request: Request = serde_json::from_value(json!({
        "action":"start", "root":root, "domain":"usr-home", "generation":"1",
        "name":"store-data", "view_kind":"erofs-blob-map",
        "blob_map_path":directory.path().join("missing-map"), "blob_logical_size":4096
    }))
    .unwrap();
    assert!(execute(request).is_err());
    assert!(!root.join("running/usr-home").exists());
    assert!(!root.join("domains/usr-home").exists());
}

/// An existing cached path alone cannot authorize returning a device.
#[test]
fn cached_blob_devices_still_require_a_retained_generation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("pool");
    let cached = directory.path().join("cached");
    let map = directory.path().join("map");
    fs::write(&cached, "old device").unwrap();
    fs::write(&map, "{}").unwrap();
    for action in ["verify", "block-device"] {
        let request: Request = serde_json::from_value(json!({
            "action":action, "root":root, "name":"store-data",
            "view_kind":"erofs-blob-map", "blob_map_path":map,
            "view_path":cached, "blob_logical_size":4096
        }))
        .unwrap();
        let error = execute(request)
            .err()
            .expect("cached device accepted")
            .to_string();
        assert!(error.contains("missing domain/generation"), "{error}");
    }
}
