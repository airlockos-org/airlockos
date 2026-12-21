//! Materialize Nix-built segments once in a fresh image pool. Normal admission checks each
//! package digest and derives file indexes from the installed bytes before publishing a view.

use super::{super::image_cache::CachedFragment, *};
use airlock_deployment_core::retention::allocation::place;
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
    let group = if size > SEGMENT_TARGET {
        allocation::Group::Dedicated
    } else {
        allocation::Group::Ordinary
    };
    let record = allocation::reserve(root, SEGMENT_TARGET, TRANSACTION, group)?;
    let id = record.header.id.clone();
    let path = record.header.blob.clone();
    let mut input = File::open(source)?;

    let mut end = 0u64;
    let mut objects = Vec::with_capacity(members.len());
    for logical in members {
        let cached = fragments
            .get_mut(logical)
            .context("missing segment member")?;
        let identity = &cached.identity;
        let placement =
            place(end, identity.size, SEGMENT_TARGET).context("invalid image fragment")?;
        ensure!(!placement.rollover, "cached segment crosses capacity");
        let offset = placement.offset;
        if offset > end {
            input.seek(SeekFrom::Start(end))?;
            let mut buffer = [0; ALIGNMENT as usize];
            let padding = &mut buffer[..(offset - end) as usize];
            input.read_exact(padding)?;
            ensure!(
                padding.iter().all(|&byte| byte == 0),
                "nonzero segment padding"
            );
        }
        end = placement.end;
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

    allocation::publish_group(root, record, size, objects, |destination| {
        input.rewind()?;
        let mut backing = OpenOptions::new().write(true).open(destination)?;
        let copied = std::io::copy(&mut input, &mut backing)?;
        ensure!(copied == size, "cached segment size changed");
        backing.sync_all()?;
        Ok(())
    })?;

    // Reserve the shared trailer only if its aligned range fits this group.
    let trailer =
        place(size, super::TRAILER_BYTES, SEGMENT_TARGET).context("invalid tar trailer")?;
    if !trailer.rollover && !object_metadata(root, ".tar-eof")?.try_exists()? {
        eof(root, TRANSACTION, SEGMENT_TARGET)?;
    }
    seal(root, &id, TRANSACTION, "image-seed")
}
