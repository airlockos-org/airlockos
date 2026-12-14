//! Materialize Nix-built segments once in a fresh image pool. Normal admission checks each
//! package digest and derives file indexes from the installed bytes before publishing a view.

use super::{super::image_cache::CachedFragment, *};
use std::collections::BTreeMap;

/// Copy into a private backing file so sealing and the shared tar trailer cannot mutate Nix data.
pub(in super::super) fn install_image(
    root: &Path,
    source: &Path,
    members: &[String],
    fragments: &mut BTreeMap<String, CachedFragment>,
) -> Result<()> {
    const TRANSACTION: &str = "image-build";
    ensure!(
        image_build() && !members.is_empty(),
        "invalid image segment"
    );
    let metadata = fs::symlink_metadata(source)?;
    let size = metadata.len();
    ensure!(
        metadata.is_file() && (size <= SEGMENT_TARGET || members.len() == 1),
        "invalid cached segment backing"
    );
    let id = create(root, SEGMENT_TARGET, TRANSACTION, size > SEGMENT_TARGET)?;
    let path = blob(root, &id)?;
    let mut backing = OpenOptions::new().read(true).write(true).open(&path)?;
    let copied = std::io::copy(&mut File::open(source)?, &mut backing)?;
    ensure!(copied == size, "cached segment size changed");
    backing.sync_all()?;

    let mut end = 0u64;
    let mut objects = Vec::with_capacity(members.len());
    for logical in members {
        let cached = fragments
            .get_mut(logical)
            .context("missing segment member")?;
        let identity = &cached.identity;
        let offset = end
            .checked_next_multiple_of(ALIGNMENT)
            .context("segment offset overflow")?;
        if offset > end {
            backing.seek(SeekFrom::Start(end))?;
            let mut buffer = [0; ALIGNMENT as usize];
            let padding = &mut buffer[..(offset - end) as usize];
            backing.read_exact(padding)?;
            ensure!(
                padding.iter().all(|&byte| byte == 0),
                "nonzero segment padding"
            );
        }
        end = offset
            .checked_add(identity.size)
            .context("segment size overflow")?;
        ensure!(end <= size, "truncated cached segment");
        objects.push(record::Member {
            entry: entry(logical)?.into(),
            offset,
            size: identity.size,
            sha256: identity.sha256.parse()?,
        });
        cached.placement = Some(Extent {
            segment_id: id.clone(),
            segment_blob: path.clone(),
            segment_offset: offset,
            size: identity.size,
            sha256: identity.sha256.clone(),
        });
    }
    ensure!(end == size, "unexpected trailing segment bytes");

    let mut record = SegmentRecord::load(root, &id)?;
    record.details.used_bytes = Some(size);
    record.details.object_count = Some(objects.len() as u64);
    record.details.objects = Some(objects);
    write_meta(root, &record)?;

    // Reserve the shared trailer in the first segment with room, before sealing it.
    if size <= SEGMENT_TARGET - ALIGNMENT && !object_metadata(root, ".tar-eof")?.try_exists()? {
        eof(root, TRANSACTION, SEGMENT_TARGET)?;
    }
    seal(root, &id, TRANSACTION, "image-seed")
}
