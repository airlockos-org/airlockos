//! Admission recovery and artifact protocols use real services on ordinary temporary files.

mod admission;

mod recovery;

mod reclamation;

mod transport;

mod paths;

use crate::common::read_json as read;

use crate::common::{self, store::Store};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

/// Enumerate committed manifests while keeping assertions independent of directory order.
fn manifests(store: &Store) -> Result<Vec<std::path::PathBuf>> {
    let domains = store.pool.join("domains");
    let mut result = Vec::new();
    if !domains.exists() {
        return Ok(result);
    }
    for domain in fs::read_dir(domains)? {
        let generations = domain?.path().join("generations");
        if !generations.is_dir() {
            continue;
        }
        for entry in fs::read_dir(generations)? {
            let path = entry?.path().join("manifest.json");
            if path.exists() {
                result.push(path);
            }
        }
    }
    Ok(result)
}

/// Mounted temporary, view and root trees remain protected in an isolated user mount namespace.
#[test]
#[ignore = "requires unprivileged user/mount namespaces and mount tools"]
fn cleanup_refuses_bind_mounts() -> Result<()> {
    let store = Store::new()?;
    store.run(&["pool", "status", "--pool-root", store.pool_text()])?;
    let source = store.temporary.path().join("mounted-source");
    fs::create_dir(&source)?;
    fs::write(source.join("sentinel"), b"preserve mounted bytes")?;
    for (target, operation) in [
        ("tmp/interrupted-mount", "recover"),
        ("views/by-closure/mounted-view", "gc"),
        ("root-artifacts/mounted-root", "gc"),
    ] {
        let target = store.pool.join(target);
        fs::create_dir_all(&target)?;
        common::run(
            Command::new("unshare")
                .args([
                    "--user",
                    "--map-root-user",
                    "--mount",
                    "--propagation",
                    "private",
                ])
                .arg(common::peer())
                .arg("recover-mounted")
                .arg(&source)
                .arg(&target)
                .arg(&store.service)
                .arg(&store.pool)
                .arg(operation),
            None,
        )?
        .checked()?;
    }
    assert_eq!(
        fs::read(source.join("sentinel"))?,
        b"preserve mounted bytes"
    );
    Ok(())
}
