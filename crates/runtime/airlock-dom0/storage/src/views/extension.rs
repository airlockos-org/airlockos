//! Add packages to a private copy of a verified shared builder index.
//! Never extend a guest view or the builder image containing its registration.
use super::*;

pub(super) const LIMIT: u8 = 8;

pub(super) struct Extension {
    /// Previous stream order, then sorted additions. Only the trailer moves.
    pub(super) order: Vec<String>,
    /// Number of extensions including this one.
    pub(super) depth: u8,
    // Authenticated canonical metadata, independent of consumer overlays.
    metadata: PathBuf,
    // Exact objects previously indexed, without the trailer.
    prefix: Vec<MapExtent>,
}

/// Check the permutation as well as its cardinality. A guest must be in canonical order.
pub(super) fn matches(order: &[String], sorted: &[String], builder: bool) -> bool {
    order == sorted
        || (builder
            && order.len() == sorted.len()
            && order.iter().collect::<BTreeSet<_>>().into_iter().eq(sorted))
}

fn append_order(prefix: &[MapExtent], sorted: &[String]) -> Option<Vec<String>> {
    if prefix.is_empty() || prefix.len() >= sorted.len() {
        return None;
    }
    let mut additions = sorted.iter().cloned().collect::<BTreeSet<_>>();
    let mut order = Vec::with_capacity(sorted.len());
    for row in prefix {
        order.push(additions.take(&row.object)?);
    }
    order.extend(additions);
    Some(order)
}

pub(super) fn plan(request: &ViewRequest<'_>, sorted: &[String]) -> Result<Option<Extension>> {
    let Some(previous) = request.previous.filter(|_| !image_build()) else {
        return Ok(None);
    };
    let map = verified_attachment(request.root, previous)?;
    if !request.builder {
        return Ok(None);
    }
    let identity = map
        .labels
        .closure_hash
        .context("missing predecessor identity")?;
    let files = ViewFiles::canonical(request.root, &identity);
    ensure!(
        previous.canonical_metadata_image.as_ref() == Some(&files.metadata)
            && previous.canonical_blob_map == files.blob_path,
        "unexpected predecessor coordinates"
    );
    pool_path(request.root, &files.view_manifest)?;
    let view: CanonicalView = read(&files.view_manifest)?;
    ensure!(
        view.closure_hash == identity && previous.integrity.as_ref() == Some(&view.integrity),
        "predecessor manifest differs from admitted builder view"
    );
    if view.extensions_since_rebuild >= LIMIT {
        return Ok(None);
    }
    let mut prefix = map.geometry.rows.extents;
    let trailer = prefix.pop().context("missing predecessor trailer")?;
    ensure!(
        trailer.object == ".tar-eof"
            && trailer.length == segments::TRAILER_BYTES
            && trailer.logical_offset.checked_add(trailer.length)
                == Some(map.geometry.logical_size),
        "invalid predecessor trailer"
    );
    Ok(append_order(&prefix, sorted).map(|order| Extension {
        order,
        depth: view.extensions_since_rebuild + 1,
        metadata: files.metadata,
        prefix,
    }))
}

impl Extension {
    /// A moved segment is safe only if the logical bytes are identical.
    pub(super) fn check_prefix(&self, rows: &[MapExtent]) -> Result<()> {
        ensure!(
            rows.len() > self.prefix.len() + 1
                && self
                    .prefix
                    .iter()
                    .zip(rows)
                    .all(|(old, new)| old.object == new.object
                        && old.object_sha256 == new.object_sha256
                        && old.logical_offset == new.logical_offset
                        && old.length == new.length),
            "builder extension changed indexed package bytes or addresses"
        );
        Ok(())
    }

    pub(super) fn extend(
        &self,
        root: &Path,
        map: &BlobMap,
        logical: u64,
        file: &Path,
    ) -> Result<usize> {
        fs::copy(&self.metadata, file)?;
        fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
        let old = self.prefix.len();
        let added = &map.extents[old..self.order.len()];
        let reused = construction::build_live_index(root, added, added.len(), file, logical, true)?;
        check_table(file, logical)?;
        crate::progress::detail(&format!(
            "Extended builder EROFS index by {count} objects",
            count = added.len()
        ));
        Ok(old + reused)
    }
}

/// fsck can accept a truncated device slot if unrelated bytes form a valid entry.
/// Check the Airlock format independently, including the full external length.
fn check_table(file: &Path, logical: u64) -> Result<()> {
    let mut input = File::open(file)?;
    input.seek(SeekFrom::Start(1024))?;
    let mut block = [0; 512];
    input.read_exact(&mut block)?;
    let blocks = u32::from_le_bytes(block[36..40].try_into()?);
    ensure!(
        block[12] == 9
            && block[13] == 0
            && block[86..90] == [1, 0, 9, 0]
            && u64::from(blocks) * 512 == input.metadata()?.len()
            && u64::from(u32::from_le_bytes(block[192..196].try_into()?)) * 512 == logical
            && u32::from_le_bytes(block[196..200].try_into()?) == blocks
            && block[200..204] == [0; 4],
        "inconsistent builder EROFS device table"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> MapExtent {
        MapExtent {
            logical_offset: 0,
            segment_id: "1".into(),
            segment_blob: "segment".into(),
            segment_offset: 0,
            length: 512,
            object: name.into(),
            object_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn only_the_builder_can_permute_a_strict_superset() {
        let sorted = ["a".into(), "b".into(), "c".into()];
        let prefix = [row("b"), row("a")];
        let order = append_order(&prefix, &sorted).unwrap();
        assert_eq!(order, ["b", "a", "c"]);
        assert!(matches(&order, &sorted, true));
        assert!(!matches(&order, &sorted, false));
        assert!(!matches(
            &["a".into(), "b".into(), "b".into()],
            &sorted,
            true
        ));
        assert!(append_order(&prefix, &sorted[..2]).is_none());
        assert!(append_order(&[row("d")], &sorted).is_none());
        assert!(append_order(&[row("a"), row("a")], &sorted).is_none());
    }

    #[test]
    fn reject_changed_content_or_offset_even_when_the_name_matches() -> Result<()> {
        let plan = Extension {
            order: vec!["b".into(), "a".into()],
            depth: 1,
            metadata: "index".into(),
            prefix: vec![row("b")],
        };
        let mut rows = [row("b"), row("a"), row(".tar-eof")];
        rows[0].segment_offset = 512;
        plan.check_prefix(&rows)?;
        rows[0].logical_offset = 512;
        assert!(plan.check_prefix(&rows).is_err());
        rows[0].logical_offset = 0;
        rows[0].object_sha256 = "b".repeat(64);
        assert!(plan.check_prefix(&rows).is_err());
        Ok(())
    }
}
