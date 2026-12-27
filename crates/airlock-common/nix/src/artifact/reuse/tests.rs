//! Exercise the payload gate with real files and the negotiated wire identities.

use super::*;
use crate::artifact::{Manifest, MissingObjects, Schema};
use serde_json::{Value, json};
use std::fs;

#[test]
fn reuse_must_succeed_before_any_build_payload_is_sent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let mut paths = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut info = Vec::new();
    // Put a missing file first and the largest reused file last in wire order.
    for (index, size) in [9, 37, 1, 500, 8192].into_iter().enumerate() {
        let name = format!("00000000000000000000000000000000-file-{index}");
        let path: StorePath = format!("/nix/store/{name}").parse()?;
        fs::write(root.join(&name), vec![0; size])?;
        info.push(json!({"path":path,"narSize":size,"narHash":"fixture","references":[]}));
        if index > 0 {
            hashes.insert(path.clone(), tree_hash(&root.join(name))?.parse()?);
        }
        paths.insert(path, size as u64);
    }
    let missing = paths.first_key_value().unwrap().0;
    let source = Source {
        domain: crate::build_cache::DOMAIN.into(),
        system: missing.to_string(),
        closure_source: missing.to_string(),
        root_source: String::new(),
        kernel_name: String::new(),
        source_revision: "a".repeat(40),
        lock_hash: "b".repeat(64),
        physical_store_root: root.into(),
        nix: String::new(),
        nix_store: None,
        path_info: Some(serde_json::from_value(Value::Array(info))?),
    };

    let send = |bytes: &mut Vec<u8>, build: bool| -> Result<Manifest<'_>> {
        let mut inventory = source.inventory_paths(true, Some(&paths), None)?;
        inventory.identity.build_registration = build.then(|| "fixture".into());
        let request = MissingObjects {
            schema: Schema::Request,
            missing: vec![missing.clone()],
            missing_root: false,
            reused_tree_hashes: hashes.clone(),
        };
        source.payload(bytes, inventory, Some(request))
    };

    let log = root.join("progress");
    let mut bytes = Vec::new();
    let manifest = {
        let _recording = progress::record_to(&log)?;
        send(&mut bytes, true)?
    };
    assert!(!bytes.is_empty());
    assert!(
        manifest
            .objects
            .iter()
            .map(|o| &o.identity.path)
            .eq(paths.keys())
    );
    for object in &manifest.objects {
        let path = &object.identity.path;
        if path == missing {
            assert!(object.fragment_size.is_some());
        } else {
            assert_eq!(object.tree_hash.as_ref(), hashes.get(path));
            assert!(object.fragment_size.is_none() && object.fragment_sha256.is_none());
        }
    }

    let events = fs::read_to_string(log.join("events.jsonl"))?;
    let mut checks = Vec::new();
    for line in events.lines() {
        let event: Value = serde_json::from_str(line)?;
        if event["stage"] == "checking_reused_build_object" && event["state"] == "completed" {
            checks.push(event["metrics"]["object"].as_str().unwrap().to_owned());
        }
    }
    checks.sort();
    assert!(
        checks
            .into_iter()
            .eq(hashes.keys().map(ToString::to_string))
    );

    // Same-size damage to a reused object must abort before the missing file, too.
    bytes.clear();
    let changed = hashes.last_key_value().unwrap().0;
    let physical = source.physical(changed.as_str())?;
    fs::write(&physical, vec![1; 8192])?;
    let error = send(&mut bytes, true)
        .err()
        .context("accepted changed file")?;
    assert!(error.to_string().contains(changed.as_str()));
    assert!(bytes.is_empty());
    fs::remove_file(physical)?;
    assert!(send(&mut bytes, true).is_err());
    assert!(bytes.is_empty());

    // Ordinary guest transfers can still rely on the receiver's retained identity.
    send(&mut bytes, false)?;
    Ok(())
}
