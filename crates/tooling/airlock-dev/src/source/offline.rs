//! Resolve archived inputs against the direct edges and relative directories of the lock.

use super::OfflineArchive;
use crate::support;
use airlock_nix_core::{
    configuration::{OfflineInputs, OfflineInputsSchema},
    flake_lock::{ArchivedInput, FlakeArchive, FlakeLock, LockInput},
    runtime::protocol::identity,
    store_path::StoreArtifact,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Component, Path, PathBuf},
};

fn relative(parent: &str, relative: &str) -> Result<String> {
    ensure!(
        relative.starts_with("./"),
        "archived input lacks a store path"
    );
    let root = parent.parse::<StoreArtifact>()?.object();
    let mut path = PathBuf::from(parent);
    for component in Path::new(relative).components() {
        match component {
            Component::Normal(value) => path.push(value),
            Component::CurDir => {}
            Component::ParentDir => {
                ensure!(
                    path != Path::new(root.as_str()) && path.pop(),
                    "local input escapes archived source"
                );
            }
            _ => anyhow::bail!("invalid local input path"),
        }
    }
    ensure!(
        path.starts_with(root.as_str()) && path != Path::new(root.as_str()),
        "local input escapes archived source"
    );
    Ok(path
        .to_str()
        .context("non-UTF-8 archived source")?
        .to_owned())
}

fn collect(
    lock: &FlakeLock,
    archived: &BTreeMap<String, ArchivedInput>,
    parent: &str,
    node_id: &str,
    prefix: &str,
    output: &mut BTreeMap<String, StoreArtifact>,
    depth: usize,
) -> Result<()> {
    ensure!(depth <= 64, "archived input graph exceeds limit");

    let parent_node = lock
        .nodes
        .get(node_id)
        .context("unknown archived flake node")?;
    for (name, input) in &parent_node.inputs {
        if matches!(input, LockInput::Direct(_)) {
            ensure!(
                archived.contains_key(name),
                "archive omits a locked input: {name}"
            );
        }
    }

    for (name, node) in archived {
        ensure!(output.len() < 10000, "archived input graph exceeds limit");
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid archived input: {name}"
        );
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let (id, target) = lock.direct_input(node_id, name)?;
        let locked = target.locked.as_ref();
        let mut path = match &node.path {
            Some(path) => path.to_string(),
            None => relative(
                parent,
                locked
                    .and_then(|input| input.path.as_deref())
                    .context("archived input lacks a store path")?,
            )?,
        };
        if let Some(directory) = locked.and_then(|input| input.dir.as_deref()) {
            ensure!(
                directory.is_empty()
                    || directory
                        .split('/')
                        .all(|s| !matches!(s, "" | "." | "..") && !s.chars().any(char::is_control)),
                "invalid archived flake directory"
            );
            if !directory.is_empty() {
                path.push('/');
                path.push_str(directory);
            }
        }
        output.insert(key.clone(), path.parse()?);
        if !target.inputs.is_empty() || node.inputs.is_some() {
            collect(
                lock,
                node.inputs.as_ref().unwrap_or(&BTreeMap::new()),
                &path,
                id,
                &key,
                output,
                depth + 1,
            )?;
        }
    }
    Ok(())
}

pub(super) fn offline(repo: &Path, destination: &Path) -> Result<OfflineArchive> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    offline_archive(repo, destination, &bytes)
}

/// Bind archived flake inputs to a clean machine source using the normal first-boot manifest.
pub(crate) fn offline_archive(
    repo: &Path,
    destination: &Path,
    bytes: &[u8],
) -> Result<OfflineArchive> {
    let source = identity(repo)?;
    let lock: FlakeLock = support::json(&repo.join("flake.lock"))?;
    ensure!(
        bytes.len() <= 32 * 1024 * 1024,
        "flake archive JSON exceeds limit"
    );
    let archive: FlakeArchive = airlock_nix_core::runtime::decode(bytes)?;

    let mut inputs = BTreeMap::new();
    collect(
        &lock,
        &archive.inputs,
        archive.path.as_str(),
        &lock.root,
        "",
        &mut inputs,
        0,
    )?;
    ensure!(!inputs.is_empty(), "machine flake archive has no inputs");
    ensure!(
        identity(repo)? == source,
        "machine source changed while preparing offline inputs"
    );

    let manifest = OfflineInputs {
        schema: OfflineInputsSchema::V1,
        revision: Some(source.revision),
        lock_hash: source.lock_hash,
        inputs,
        evaluation_seed: None,
    };
    support::record(destination, &manifest)?;
    Ok(OfflineArchive {
        manifest: destination.to_owned(),
        inputs: manifest.inputs.len(),
    })
}

#[test]
fn missing_direct_inputs_are_not_satisfied_by_follows_edges() -> Result<()> {
    let lock: FlakeLock = serde_json::from_str(
        r#"{"root":"root","nodes":{"root":{"inputs":{"apps":"apps","also":["apps"]}},"apps":{"inputs":{"child":"leaf"}},"leaf":{}}}"#,
    )?;
    let mut archive: FlakeArchive = serde_json::from_str(
        r#"{"path":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root","inputs":{"apps":{"path":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-apps"}}}"#,
    )?;
    let collect_all = |archive: &FlakeArchive| {
        collect(
            &lock,
            &archive.inputs,
            archive.path.as_str(),
            &lock.root,
            "",
            &mut BTreeMap::new(),
            0,
        )
    };
    assert!(collect_all(&archive).is_err());
    archive.inputs.get_mut("apps").unwrap().inputs = Some(serde_json::from_str(
        r#"{"child":{"path":"/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-child"}}"#,
    )?);
    collect_all(&archive)
}
