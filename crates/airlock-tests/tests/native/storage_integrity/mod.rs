//! Admission and compaction reject damaged data before publishing or reclaiming retained storage.

mod artifacts;

mod pins;

mod compaction;

mod packing;

mod recovery;

use crate::common::read_json as read;
use crate::common::{self, store::Store};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// Snapshot contents and modification times so read-only operations cannot silently rewrite metadata.
pub(super) fn snapshot(root: &Path) -> Result<BTreeMap<PathBuf, (Vec<u8>, u128)>> {
    let mut result = BTreeMap::new();
    if !root.exists() {
        return Ok(result);
    }
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() && !path.is_symlink() {
            for (relative, value) in snapshot(&path)? {
                result.insert(path.strip_prefix(root)?.join(relative), value);
            }
        } else if path.is_file() {
            let changed = path
                .metadata()?
                .modified()?
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            result.insert(
                path.strip_prefix(root)?.to_owned(),
                (fs::read(&path)?, changed),
            );
        }
    }
    Ok(result)
}

/// Collect only committed manifests, keeping expected rejection checks independent of staging layout.
fn manifests(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    Ok(snapshot(root)?
        .into_iter()
        .filter(|(path, _)| path.file_name().is_some_and(|name| name == "manifest.json"))
        .map(|(path, (bytes, _))| (path, bytes))
        .collect())
}

/// Create a partially live segment by retaining one object from an earlier larger generation.
fn fragmented() -> Result<(Store, Value)> {
    let store = Store::new()?;
    let mut additions = Vec::new();
    for letter in ["b", "c", "d"] {
        let name = format!("{hash}-object", hash = letter.repeat(32));
        fs::write(store.physical.join(&name), letter.as_bytes().repeat(8192))?;
        additions.push(format!("/nix/store/{name}"));
    }
    fs::write(
        store.closure.join("store-paths"),
        format!(
            "{system}\n{objects}\n",
            system = store.system,
            objects = additions.join("\n")
        ),
    )?;
    let first = common::json(
        store.admission().args(["--segment-target-bytes", "32768"]),
        None,
    )?;
    fs::write(
        store.closure.join("store-paths"),
        format!(
            "{system}\n{object}\n",
            system = store.system,
            object = additions[0]
        ),
    )?;
    let second = common::json(
        store.admission().args(["--segment-target-bytes", "32768"]),
        None,
    )?;
    store.run(&[
        "pool",
        "gc",
        "--pool-root",
        store.pool_text(),
        "--keep-generations",
        "0",
    ])?;
    assert!(!Path::new(first["manifest"].as_str().unwrap()).exists());
    Ok((store, second))
}

/// Limit each relocation scenario to one small segment without changing production compaction policy.
fn compact(store: &Store) -> Command {
    store.command(&[
        "pool",
        "compact",
        "--pool-root",
        store.pool_text(),
        "--threshold-percent",
        "80",
        "--max-segments",
        "1",
        "--keep-generations",
        "0",
        "--segment-target-bytes",
        "32768",
    ])
}

/// Reconstruct separately retained extents only for an explicitly prepared real EROFS index check.
pub(super) fn extract(store: &Store, receipt: &Value) -> Result<PathBuf> {
    let directory = store.temporary.path().join("extracted");
    let external = store.temporary.path().join("external.tar");
    let mut file = File::create(&external)?;
    for extent in read(receipt["canonical_blob_map"].as_str().unwrap())?["extents"]
        .as_array()
        .unwrap()
    {
        let mut source = File::open(extent["segment_blob"].as_str().unwrap())?;
        source.seek(SeekFrom::Start(extent["segment_offset"].as_u64().unwrap()))?;
        file.seek(SeekFrom::Start(extent["logical_offset"].as_u64().unwrap()))?;
        let length = extent["length"].as_u64().unwrap();
        assert_eq!(std::io::copy(&mut source.take(length), &mut file)?, length);
    }
    common::run(
        Command::new(common::tool("fsck.erofs")?)
            .arg(format!("--device={path}", path = external.display()))
            .arg(format!("--extract={path}", path = directory.display()))
            .arg(receipt["canonical_metadata_image"].as_str().unwrap()),
        None,
    )?
    .checked()?;
    Ok(directory)
}
