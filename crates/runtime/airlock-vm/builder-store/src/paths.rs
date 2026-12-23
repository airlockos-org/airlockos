//! Prepare protected ancestors before using builder state or mount paths.

use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

pub(super) fn directory(path: &Path) -> Result<()> {
    real_directory(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
        "builder state must be a root-owned directory without group or other write access"
    );
    Ok(())
}

fn real_directory(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path != Path::new("/")
            && !path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
        "builder path must be absolute and normalized"
    );
    let text = path.to_str().context("builder path is not UTF-8")?;
    ensure!(
        !text.contains([',', ':', '\n', '\r', '\\']),
        "builder path contains an overlay option delimiter"
    );
    let mut ancestor = PathBuf::new();
    for part in path.components() {
        ancestor.push(part);
        match fs::symlink_metadata(&ancestor) {
            Ok(metadata) => ensure!(
                metadata.is_dir(),
                "symlink or non-directory in builder path: {name}",
                name = ancestor.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&ancestor)?;
                File::open(&ancestor)?.sync_all()?;
                File::open(ancestor.parent().context("directory has no parent")?)?.sync_all()?;
            }
            Err(error) => return Err(error.into()),
        }
        if ancestor != path {
            let metadata = fs::symlink_metadata(&ancestor)?;
            ensure!(
                metadata.uid() == 0
                    && (metadata.mode() & 0o022 == 0 || metadata.mode() & 0o1000 != 0),
                "untrusted builder path ancestor: {name}",
                name = ancestor.display()
            );
        }
    }
    Ok(())
}

/// Leave mount parents under root control and give only the writable layers to the builder.
pub(super) fn prepare_upper(state: &Path, uid: u32, gid: u32) -> Result<()> {
    use rustix::process::{Gid, Uid};
    for (name, writable) in [
        ("merged", false),
        ("merged/nix", false),
        ("merged/nix/store", false),
        ("merged/nix/var", true),
        ("upper", true),
        ("work", true),
    ] {
        let path = state.join(name);
        real_directory(&path)?;
        ensure!(
            [0, uid].contains(&fs::symlink_metadata(&path)?.uid()),
            "unexpected builder directory owner"
        );
        let (owner, group) = if writable {
            (Uid::from_raw(uid), Gid::from_raw(gid))
        } else {
            (Uid::ROOT, Gid::ROOT)
        };
        rustix::fs::chown(&path, Some(owner), Some(group))?;
        if !writable {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
    }
    Ok(())
}
