//! Verify the immutable registration and decide whether private output may be reused.

use super::{Role, atomic, read};
use airlock_nix_core::{builder_store::Identity, state::read_record};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    path::Path,
};

fn hash(bytes: &[u8]) -> String {
    format!("{digest:x}", digest = Sha256::digest(bytes))
}

pub(super) fn identity(metadata: &Path) -> Result<(Identity, Vec<u8>)> {
    ensure!(
        fs::symlink_metadata(metadata)?.is_dir(),
        "invalid builder metadata directory"
    );
    let identity: Identity = read(&metadata.join("identity.json"))?;
    identity.validate()?;
    let registration = read_record(&metadata.join("registration"), 64 * 1024 * 1024)?;
    ensure!(
        identity.registration_hash() == hash(&registration),
        "invalid pinned builder metadata"
    );
    if let Some(expected) = identity.inputs_hash() {
        ensure!(
            expected
                == hash(&read_record(
                    &metadata.join("flake-inputs.json"),
                    8 * 1024 * 1024
                )?),
            "invalid pinned builder flake inputs"
        );
    }
    Ok((identity, registration))
}

/// The mounted image is common. A clone must never inherit a different role's upper.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateBase {
    // Local role selected by the installed service.
    role: Role,
    // Shared generation admitted before reusing this writable layer.
    identity: Identity,
}

pub(super) fn record_base(state: &Path, role: Role, identity: Identity) -> Result<Identity> {
    let current = PrivateBase { role, identity };
    let path = state.join("base.json");
    if path.try_exists()? {
        let previous: PrivateBase = read(&path)?;
        previous.identity.validate()?;
        if previous.role != role {
            archive_foreign_base(state, previous.role.name())?;
        } else if previous.identity == current.identity {
            return Ok(current.identity);
        } else {
            ensure!(
                current.identity.accepts(&previous.identity),
                "builder base changed; preserve the old base and upper, do not rebase automatically"
            );
        }
    } else {
        for name in ["upper", "merged", "work"] {
            let directory = state.join(name);
            if directory.try_exists()? {
                ensure!(
                    fs::symlink_metadata(&directory)?.is_dir()
                        && fs::read_dir(&directory)?.next().is_none(),
                    "builder state exists without its base identity"
                );
            }
        }
    }
    atomic(&path, &current)?;
    Ok(current.identity)
}

fn archive_foreign_base(state: &Path, domain: &str) -> Result<()> {
    let archive = state.with_file_name(format!(
        "{name}-{domain}",
        name = state
            .file_name()
            .context("state has no name")?
            .to_str()
            .context("invalid state name")?
    ));
    ensure!(
        fs::symlink_metadata(&archive)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "inherited builder archive already exists; preserve both layers"
    );
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        state,
        rustix::fs::CWD,
        &archive,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(state.parent().context("state has no parent")?)?.sync_all()?;
    fs::create_dir(state)?;
    File::open(state)?.sync_all()?;
    File::open(state.parent().context("state has no parent")?)?.sync_all()?;
    Ok(())
}
