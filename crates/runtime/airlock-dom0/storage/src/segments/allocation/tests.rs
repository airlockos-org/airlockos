//! Real pool records and files exercise allocation, refusal and recovery.

use super::*;
use serde_json::{Value, json};

fn source(root: &Path, size: usize) -> Result<std::path::PathBuf> {
    ensure_pool(root)?;
    let source = root.join("tmp/fragment");
    fs::write(&source, vec![1u8; size])?;
    Ok(source)
}

/// Oversized fragments must not steal the selected ordinary segment. Check
/// physical padding, exact fit and rollover against the bytes actually written.
#[test]
fn placement_and_recorded_inventory_agree_through_rollover() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let small = source(root, 512)?;
    let first = append(root, &small, "one", "tx", 4608)?;
    let large = source(root, 5120)?;
    let huge = append(root, &large, "two", "tx", 4608)?;
    assert_ne!(first.segment_id, huge.segment_id);
    assert_eq!(selected(root)?.as_ref(), Some(&first.segment_id));
    let isolated = SegmentRecord::load(root, &huge.segment_id)?;
    assert!(isolated.header.sealed && isolated.details.oversized == Some(true));
    let small = source(root, 512)?;
    let last = append(root, &small, "three", "tx", 4608)?;
    assert_eq!(first.segment_id, last.segment_id);
    assert_eq!(last.segment_offset, 4096);
    assert!(selected(root)?.is_none());
    let bytes = fs::read(&first.segment_blob)?;
    assert_eq!(bytes.len(), 4608);
    assert_eq!(&bytes[512..4096], &[0; 3584]);
    let record = SegmentRecord::load(root, &first.segment_id)?;
    assert_eq!(accounted_length(&record, false)?, 4608);
    assert!(record.header.sealed);
    assert_eq!(record.details.object_count, Some(2));
    let next = append(root, &small, "four", "tx", 4096)?;
    let rotated = append(root, &small, "five", "tx", 4096)?;
    assert_ne!(rotated.segment_id, next.segment_id);
    assert!(SegmentRecord::load(root, &next.segment_id)?.header.sealed);
    assert_eq!(rotated.segment_offset, 0);
    Ok(())
}

#[test]
fn corrupted_records_and_truncated_backings_never_authorize_writes_or_seals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let source = source(root, 512)?;
    let original = append(root, &source, "one", "tx", 8192)?;
    let id = original.segment_id.as_str();
    let path = metadata(root, id)?;
    let before: Value = read(&path)?;
    let refused = || -> Result<()> {
        let saved = fs::read(&path)?;
        let bytes = fs::read(&original.segment_blob)?;
        assert!(append(root, &source, "two", "tx", 8192).is_err());
        assert!(seal(root, id, "tx", "test").is_err());
        assert!(recover_segments(root, &BTreeSet::new()).is_err());
        assert_eq!(fs::read(&path)?, saved);
        assert_eq!(fs::read(&original.segment_blob)?, bytes);
        assert_eq!(selected(root)?.as_deref(), Some(id));
        Ok(())
    };
    for (pointer, value) in [
        ("/object_count", json!(0)),
        ("/objects/0/offset", json!(4096)),
        ("/objects/0/size", json!(513)),
        ("/used_bytes", json!(1024)),
        ("/target_bytes", json!(0)),
        ("/oversized", json!(true)),
        ("/unpublished_bytes", json!(1)),
    ] {
        let mut changed = before.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        write(&path, &changed, 0o600)?;
        refused()?;
    }
    write(&path, &before, 0o600)?;
    let alias = root.join("tmp/alias");
    fs::hard_link(&original.segment_blob, &alias)?;
    refused()?;
    fs::remove_file(alias)?;
    fs::write(&original.segment_blob, [0; 511])?;
    refused()?;
    fs::remove_file(&original.segment_blob)?;
    assert!(recover_segments(root, &BTreeSet::new()).is_err());
    assert!(!original.segment_blob.exists());
    Ok(())
}

#[test]
fn fixed_publication_checks_the_entire_group_before_moving_any_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    ensure_pool(root)?;
    let record = reserve(root, 8192, "tx", Group::Received)?;
    let member = || record::Member {
        entry: "one".into(),
        offset: 0,
        size: 512,
        sha256: "a".repeat(64).parse().unwrap(),
    };
    assert!(
        publish_group(root, record, 1024, vec![member(), member()], |_| panic!(
            "moved invalid group"
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn aborted_owner_requires_recovery_before_reuse() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let source = source(root, 512)?;
    let first = append(root, &source, "one", "old", 8192)?;
    let mut tx = PoolTransaction::compaction_intent("old", vec![]);
    tx.abort()?;
    write(&root.join("transactions/old.json"), &tx, 0o644)?;
    assert!(append(root, &source, "two", "next", 8192).is_err());
    assert_eq!(fs::metadata(&first.segment_blob)?.len(), 512);
    let report = recover_segments(root, &BTreeSet::from(["old".to_owned()]))?;
    assert_eq!(report.sealed_aborted_segments, [first.segment_id.as_str()]);
    let other = append(root, &source, "two", "next", 8192)?;
    assert_ne!(other.segment_id, first.segment_id);
    Ok(())
}
