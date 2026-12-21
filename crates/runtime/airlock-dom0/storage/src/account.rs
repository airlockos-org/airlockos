//! Inspect account declarations in retained guest bytes without mounting a VM filesystem.

use super::{segments, views::VerifiedMap};
use airlock_machine_core::model::{StoreArtifact, StorePath, guest_primary_account};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

pub(super) fn read(root: &Path, view: &VerifiedMap, system: &StorePath) -> Result<String> {
    guest_primary_account(|relative| {
        let mut path = Path::new(system.as_str()).join(relative);
        // Follow store links entirely inside the admitted view. Guest paths are never
        // resolved against dom0's filesystem, even for the legacy chain through /etc.
        for hop in 0..=40 {
            let artifact: StoreArtifact = path
                .to_str()
                .context("non-UTF-8 guest account path")?
                .parse()?;
            let object = artifact.object();
            let name = super::fs::entry(object.as_str())?;
            let extent = view.object(name)?;
            segments::check_extent(
                root,
                &segments::Extent {
                    segment_id: extent.segment_id.clone(),
                    segment_blob: extent.segment_blob.clone(),
                    segment_offset: extent.segment_offset,
                    size: extent.length,
                    sha256: extent.object_sha256.clone(),
                },
                true,
            )?;
            let mut file = File::open(&extent.segment_blob)?;
            file.seek(SeekFrom::Start(extent.segment_offset))?;
            let mut archive = tar::Archive::new(file.take(extent.length));
            let requested = path.strip_prefix("/nix/store")?;
            let mut next = None;
            for member in archive.entries()? {
                let mut member = member?;
                let member_path = member.path()?;
                let Ok(suffix) = requested.strip_prefix(&member_path) else {
                    continue;
                };
                let kind = member.header().entry_type();
                if kind.is_symlink() {
                    let target = member
                        .link_name()?
                        .context("missing guest account link target")?;
                    let parent = member_path.parent().context("invalid guest account link")?;
                    let mut resolved = Path::new("/nix/store").join(parent).join(target);
                    if !suffix.as_os_str().is_empty() {
                        resolved.push(suffix);
                    }
                    next = Some(resolved);
                    break;
                }
                if suffix.as_os_str().is_empty() {
                    ensure!(
                        kind.is_file() && member.size() <= 4096,
                        "invalid guest account file"
                    );
                    let mut text = String::new();
                    member.read_to_string(&mut text)?;
                    return Ok(Some(text));
                }
                ensure!(kind.is_dir(), "invalid guest account path");
            }
            match next {
                Some(target) => path = target,
                None if hop == 0 => return Ok(None),
                None => bail!(
                    "unresolved guest account link in {artifact}",
                    artifact = artifact.as_str()
                ),
            }
        }
        bail!("too many symlinks in guest account declaration")
    })
}
