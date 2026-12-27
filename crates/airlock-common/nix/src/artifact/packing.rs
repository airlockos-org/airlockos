//! Amortize GNU tar startup across small adjacent files without changing the wire format.
//! Each object still goes through the same bounded inspection and gets its own manifest evidence.

use super::{Object, StorePath, fragment, progress};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Seek, Write},
    path::Path,
};

// At most 8 MiB of regular file data per batch, plus tar headers and padding.
const MAX_FILES: usize = 128;
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Pack a nonempty prefix of missing objects. Keep trees, links and large objects
/// standalone so the batch path needs only one logical tar member per file.
pub(super) fn pack(
    root: &Path,
    objects: &[Object],
    missing: &BTreeSet<StorePath>,
    target: &Path,
) -> Result<(File, Vec<u64>)> {
    let mut names = Vec::new();
    for object in objects.iter().take(MAX_FILES) {
        if !missing.contains(&object.identity.path) {
            break;
        }
        let name = OsStr::new(super::entry(object.identity.path.as_str())?);
        let meta = fs::symlink_metadata(root.join(name))?;
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            if names.is_empty() {
                names.push(name);
            }
            break;
        }
        names.push(name);
    }

    airlock_store_packer::create_tar_fragments(root, &names, target)?;
    let mut file = File::open(target)?;
    if names.len() == 1 {
        let size = file.metadata()?.len();
        return Ok((file, vec![size]));
    }
    let sizes = lengths(&mut file, &names)?;
    file.rewind()?;
    Ok((file, sizes))
}

/// Count PAX headers as part of the following file. Derive each extent from
/// the actual tar, including its padding, before sending any part of the batch.
fn lengths(file: &mut File, names: &[&OsStr]) -> Result<Vec<u64>> {
    let size = file.metadata()?.len();
    let mut archive = tar::Archive::new(file);
    let mut entries = archive.entries_with_seek()?;
    let mut lengths = Vec::with_capacity(names.len());
    let mut start = 0;
    for name in names {
        let entry = entries.next().context("missing batched file")??;
        ensure!(
            entry.header().entry_type().is_file()
                && entry.path()?.as_os_str() == *name
                && entry.size() <= MAX_FILE_BYTES,
            "unexpected batched file"
        );
        let end = entry
            .raw_file_position()
            .checked_add(entry.size().div_ceil(512) * 512)
            .context("batched file length overflow")?;
        ensure!(start < end && end <= size, "invalid batched file extent");
        lengths.push(end - start);
        start = end;
    }
    ensure!(start == size, "extra data in batched archive");
    Ok(lengths)
}

pub(super) fn send(
    archive: &mut tar::Builder<impl Write>,
    object: &mut Object,
    file: &mut File,
    length: u64,
) -> Result<()> {
    // Emit the outer header first, then validate and forward the inner
    // fragment in one pass. Fragment sizes are always block aligned, so
    // no padding is required after the directly written payload.
    let mut header = tar::Header::new_gnu();
    let path = &object.identity.path;
    object.fragment_size = Some(length);
    header.set_size(length);
    header.set_mode(0o400);
    header.set_mtime(1);
    header.set_uid(0);
    header.set_gid(0);
    header.set_cksum();
    archive.append_data(&mut header, &object.identity.fragment, std::io::empty())?;
    let mut sending = progress::Span::start("sending_object");
    sending.object(path.as_str());
    let identity = fragment::inspect(
        file.take(length),
        progress::CountingWriter::new(archive.get_mut(), &mut sending, length),
        length,
        &object.identity.entry,
    )?;
    sending.complete();
    object.tree_hash = Some(identity.tree_hash.try_into()?);
    object.fragment_sha256 = Some(identity.sha256);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{ObjectIdentity, create_tar_fragment, tree_hash};
    use std::os::unix::fs::symlink;

    fn object(suffix: &str) -> Result<Object> {
        let entry = format!("00000000000000000000000000000000-{suffix}");
        Ok(Object {
            identity: ObjectIdentity {
                path: format!("/nix/store/{entry}").parse()?,
                fragment: format!("objects/{entry}.tar"),
                entry,
                references: Vec::new(),
                nar_hash: String::new(),
                nar_size: 0,
                signature: None,
                extensions: Default::default(),
            },
            tree_hash: None,
            fragment_size: None,
            fragment_sha256: None,
        })
    }

    #[test]
    fn mixed_objects_preserve_individual_fragments_and_manifest_evidence() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut objects = vec![
            object("empty")?,
            object(&"x".repeat(120))?,
            object("hard")?,
            object("directory")?,
            object("link")?,
            object("large")?,
        ];
        let sources: Vec<_> = objects
            .iter()
            .map(|o| root.join(&o.identity.entry))
            .collect();
        fs::write(&sources[0], [])?;
        fs::write(&sources[1], [7; 513])?;
        fs::hard_link(&sources[1], &sources[2])?;
        fs::create_dir(&sources[3])?;
        fs::write(sources[3].join("child"), "data")?;
        symlink("missing", &sources[4])?;
        fs::write(&sources[5], vec![1; MAX_FILE_BYTES as usize + 1])?;
        let all: BTreeSet<_> = objects.iter().map(|o| o.identity.path.clone()).collect();
        let target = root.join("batch.tar");
        let mut archive = tar::Builder::new(Vec::new());
        let mut remaining = objects.as_mut_slice();
        for count in [3, 1, 1, 1] {
            let (mut file, sizes) = pack(root, remaining, &all, &target)?;
            assert_eq!(sizes.len(), count);
            let (batch, rest) = remaining.split_at_mut(count);
            for (object, size) in batch.iter_mut().zip(sizes) {
                send(&mut archive, object, &mut file, size)?;
            }
            remaining = rest;
        }
        let bytes = archive.into_inner()?;
        let mut archive = tar::Archive::new(bytes.as_slice());
        let mut entries = archive.entries()?;
        for (source, object) in sources.iter().zip(&objects) {
            create_tar_fragment(source, &target)?;
            let expected = fs::read(&target)?;
            let mut member = entries.next().unwrap()?;
            assert_eq!(
                member.path()?.as_ref(),
                Path::new(&object.identity.fragment)
            );
            let mut bytes = Vec::new();
            member.read_to_end(&mut bytes)?;
            assert_eq!(bytes, expected);
            assert_eq!(object.fragment_size, Some(expected.len() as u64));
            assert_eq!(
                object.tree_hash.as_ref().unwrap().as_str(),
                tree_hash(source)?
            );
            assert_eq!(
                object.fragment_sha256.as_ref().unwrap(),
                &airlock_store_packer::tree::hash(&target)?
            );
        }
        assert!(entries.next().is_none());
        Ok(())
    }

    #[test]
    fn limits_bound_small_batches_and_isolate_large_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let target = root.join("batch.tar");
        let objects = (0..=MAX_FILES)
            .map(|index| object(&index.to_string()))
            .collect::<Result<Vec<_>>>()?;
        for o in &objects {
            fs::write(root.join(&o.identity.entry), [])?;
        }
        let all = objects.iter().map(|o| o.identity.path.clone()).collect();
        assert_eq!(pack(root, &objects, &all, &target)?.1.len(), MAX_FILES);

        File::create(root.join(&objects[2].identity.entry))?.set_len(MAX_FILE_BYTES + 1)?;
        assert_eq!(pack(root, &objects, &all, &target)?.1.len(), 2);
        assert_eq!(pack(root, &objects[2..], &all, &target)?.1.len(), 1);
        Ok(())
    }

    #[test]
    fn batching_stops_at_reused_paths_and_rejects_bad_boundaries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let objects = [object("a")?, object("b")?, object("reused")?, object("c")?];
        for o in &objects[..2] {
            fs::write(root.join(&o.identity.entry), b"payload")?;
        }
        let mut missing: BTreeSet<_> = objects.iter().map(|o| o.identity.path.clone()).collect();
        missing.remove(&objects[2].identity.path);
        let target = root.join("batch.tar");
        let (_, sizes) = pack(root, &objects, &missing, &target)?;
        assert_eq!(sizes.len(), 2);

        let a = OsStr::new(&objects[0].identity.entry);
        let b = OsStr::new(&objects[1].identity.entry);
        for expected in [&[a][..], &[b, a], &[a, b, a]] {
            assert!(lengths(&mut File::open(&target)?, expected).is_err());
        }
        File::options()
            .write(true)
            .open(&target)?
            .set_len(sizes.iter().sum::<u64>() - 1)?;
        assert!(lengths(&mut File::open(&target)?, &[a, b]).is_err());
        Ok(())
    }
}
