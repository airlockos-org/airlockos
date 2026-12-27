//! Assemble the tar layout before indexing it. Publish the measured manifest last.

use super::*;

pub(super) fn build_live_index<'a>(
    root: &Path,
    objects: impl IntoIterator<Item = &'a MapExtent>,
    count: usize,
    temporary_metadata: &Path,
    logical: u64,
    append: bool,
) -> Result<usize> {
    let mut reused = 0;
    // Reassemble only file metadata. The external data map contains
    // exactly this closure, including after replacements and removals.
    // Cached headers avoid rereading unchanged package fragments and
    // building temporary loop/device-mapper devices for index input.
    let mut source = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
    {
        let mut archive = tar::Builder::new(std::io::BufWriter::new(source.as_file_mut()));
        let mut indexing =
            airlock_nix_core::runtime::progress::Span::start("assembling_file_index");
        for (completed, item) in objects.into_iter().enumerate() {
            let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
            metrics.objects_completed = Some(completed as u64);
            metrics.objects_total = Some(count as u64);
            metrics.indexes_reused = Some(reused as u64);
            indexing.update(metrics);
            if item.object == ".tar-eof" {
                continue;
            }
            let entries = segments::index(root, &item.object)?;
            reused += 1;
            airlock_nix_core::artifact::fragment::append_index(
                &mut archive,
                &entries,
                &item.object,
                item.logical_offset,
                item.length,
            )?;
        }
        archive.into_inner()?.flush()?;
        let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
        metrics.objects_completed = Some(count as u64);
        metrics.objects_total = Some(count as u64);
        metrics.indexes_reused = Some(reused as u64);
        indexing.update(metrics);
        indexing.complete();
    }
    crate::exec::image::metadata(temporary_metadata, source.path(), logical, append)?;

    Ok(reused)
}

fn build_image_index(
    request: &ViewRequest<'_>,
    placements: &BlobMap,
    logical: u64,
    blob_path: &Path,
    temporary_metadata: &Path,
    key: &str,
) -> Result<()> {
    let ViewRequest {
        root,
        closure,
        transaction,
        ..
    } = *request;
    let source_mode =
        std::env::var("AIRLOCK_CLOSURE_STORE_INDEX_SOURCE").unwrap_or_else(|_| "auto".to_owned());
    ensure!(
        ["auto", "file", "dm"].contains(&source_mode.as_str()),
        "invalid index source mode"
    );

    let build = |source: &str| {
        let uuid = format!(
            "{first}-{second}-{third}-{fourth}-{fifth}",
            first = &key[..8],
            second = &key[8..12],
            third = &key[12..16],
            fourth = &key[16..20],
            fifth = &key[20..32]
        );
        crate::progress::detail("Building EROFS metadata index");
        crate::exec::image::index(&uuid, temporary_metadata, source)?;
        Ok::<_, anyhow::Error>(())
    };

    let resolved = Resolved::check(root, logical, &placements.extents)?;
    if source_mode == "dm" || (source_mode == "auto" && rustix::process::geteuid().is_root()) {
        let name = format!(
            "airlock-build-{prefix}-{attempt}",
            prefix = &closure[..16],
            attempt = &transaction[..8]
        );
        let mut pin = IndexMapping::new(root, &name);
        match pin.attach(
            &resolved,
            blob_path,
            MapLabels {
                closure_hash: placements.details.closure_hash.clone().flatten(),
                segments: placements.segments.clone(),
            },
            &placements.extents,
        ) {
            Ok(view) => {
                let result = build(&view.device);
                let cleanup = pin.release();
                return result.and(cleanup);
            }
            Err(error) if source_mode == "dm" => return Err(error),
            Err(error) => pin
                .release()
                .with_context(|| format!("index mapper setup failed: {error:#}"))?,
        }
    }

    let mut temporary = tempfile::NamedTempFile::new_in(root.join("tmp"))?;
    reconstruct(root, logical, &placements.extents, temporary.path())?;
    temporary.flush()?;
    build(&temporary.path().to_string_lossy())
}

/// The backing segment inventory must include the final trailer append.
fn extents(
    request: &ViewRequest<'_>,
    order: &[String],
) -> Result<(Vec<MapExtent>, Vec<MapSegment>, u64)> {
    let ViewRequest {
        root,
        transaction,
        target,
        trusted,
        ..
    } = *request;
    // Finish the only append before taking per-segment snapshots. The caller
    // holds pool exclusion throughout assembly, so these observations stay valid.
    let eof = segments::eof(root, transaction, target)?;
    let mut items = Vec::with_capacity(order.len() + 1);
    let mut segments = BTreeMap::new();
    let mut logical = 0u64;
    crate::progress::detail("Assembling object map");
    let mut mapping = airlock_nix_core::runtime::progress::Span::start("assembling_object_map");
    for name in order
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(".tar-eof"))
    {
        let fragment;
        let record = if name == ".tar-eof" {
            &eof
        } else {
            fragment = read::<segments::FragmentRecord>(&segments::object_metadata(root, name)?)?;
            &fragment
        };
        let extent = record.extent(root, name, !trusted.contains(&format!("/nix/store/{name}")))?;
        ensure!(
            extent.size % 512 == 0 && extent.segment_offset % 512 == 0,
            "object extent not tar aligned"
        );
        include_segment(
            root,
            &mut segments,
            &extent.segment_id,
            &extent.segment_blob,
        )?;
        items.push(MapExtent {
            logical_offset: logical,
            segment_id: extent.segment_id,
            segment_blob: extent.segment_blob,
            segment_offset: extent.segment_offset,
            length: extent.size,
            object: name.to_owned(),
            object_sha256: extent.sha256,
        });
        logical = logical
            .checked_add(extent.size)
            .context("logical size overflow")?;
        let mut metrics = airlock_nix_core::runtime::progress::Metrics::default();
        metrics.objects_completed = Some(items.len() as u64);
        metrics.objects_total = Some((order.len() + 1) as u64);
        metrics.segments_read = Some(segments.len() as u64);
        mapping.update(metrics);
    }

    mapping.complete();

    Ok((items, segments.into_values().collect(), logical))
}

fn placements(
    request: &ViewRequest<'_>,
    order: &[String],
    identity: &ClosureHash,
    metadata: &Path,
) -> Result<BlobMap> {
    let (items, segments, logical) = extents(request, order)?;
    let data_bytes = stream_bytes(&items, order, logical)?;
    let placements = BlobMap {
        extents: items,
        segment_count: Some(segments.len()),
        segments: Some(segments),
        refreshed_at: None,
        _legacy_blob: (),
        details: MapDetails {
            schema: Some(Some("airlock.closure-store.blob-map.v1".into())),
            closure_hash: Some(Some(identity.clone())),
            filesystem: Some(Some("erofs".into())),
            view_backend: Some(Some(guest_store_layout::BACKEND.into())),
            external_data_format: Some(Some("posix-tar-index".into())),
            metadata_image: Some(Some(metadata.to_owned())),
            logical_size: Some(Some(logical)),
            object_count: Some(Some(order.len())),
            object_data_bytes: Some(Some(data_bytes)),
            objects: Some(Some(order.to_vec())),
        },
        extensions: Default::default(),
    };

    Ok(placements)
}

struct Index {
    // Private EROFS image, removed automatically on any construction failure.
    file: tempfile::TempPath,
    // Cache identity only for reproducible image builds.
    image_key: Option<String>,
    // Diagnostics for this build or reuse.
    preparation: IndexPreparation,
    // Package stream without its tar trailer.
    data_bytes: u64,
    // Independent rewrites are periodically compacted with a full rebuild.
    extensions: u8,
}

fn index(
    request: &ViewRequest<'_>,
    files: &ViewFiles,
    placements: &BlobMap,
    extension: Option<&extension::Extension>,
) -> Result<Index> {
    let logical = placements
        .details
        .logical_size
        .flatten()
        .context("missing stream size")?;
    let data_bytes = placements
        .details
        .object_data_bytes
        .flatten()
        .context("missing object size")?;
    let temporary_metadata = tempfile::NamedTempFile::new_in(&files.directory)?.into_temp_path();
    let paths = request.paths;
    let started = std::time::Instant::now();
    // A VM's system/generation identify its manifest, but do not alter these EROFS bytes.
    let mut extensions = 0;
    let (image_key, reused) = if image_build() {
        let key = cache::layout_hash(&placements.logical_layout()?)?;
        let reused = if crate::image_cache::index(&key, &temporary_metadata)?
            || reuse_image_index(&key, &temporary_metadata)?
        {
            crate::progress::detail("Reusing verified shared EROFS index");
            paths.len()
        } else {
            build_image_index(
                request,
                placements,
                logical,
                &files.blob_path,
                &temporary_metadata,
                &key,
            )?;
            0
        };
        (Some(key), reused)
    } else {
        let mut reused = 0;
        if let Some(plan) = extension {
            plan.check_prefix(&placements.extents)?;
            match plan.extend(request.root, placements, logical, &temporary_metadata) {
                Ok(count) => {
                    reused = count;
                    extensions = plan.depth;
                }
                Err(error) => {
                    crate::progress::detail(&format!(
                        "Rebuilding builder index after failed extension: {error:#}"
                    ));
                    File::create(&temporary_metadata)?;
                }
            }
        }
        if extensions == 0 {
            reused = build_live_index(
                request.root,
                &placements.extents,
                paths.len(),
                &temporary_metadata,
                logical,
                false,
            )?;
        }
        (None, reused)
    };

    let preparation = IndexPreparation {
        index_reused_objects: reused,
        index_new_objects: paths
            .len()
            .checked_sub(reused)
            .context("index reuse exceeds closure")?,
        index_build_seconds: started.elapsed().as_secs_f64(),
    };

    Ok(Index {
        file: temporary_metadata,
        extensions,
        image_key,
        preparation,
        data_bytes,
    })
}

pub(super) fn build(
    request: &ViewRequest<'_>,
    identity: &ClosureHash,
    files: &ViewFiles,
    order: &[String],
) -> Result<IndexPreparation> {
    let extension = extension::plan(request, order)?;
    let order = extension
        .as_ref()
        .map_or(order, |plan| plan.order.as_slice());
    let ViewFiles {
        directory,
        metadata,
        blob_path,
        object_refs,
        view_manifest,
    } = files;
    let placements = placements(request, order, identity, metadata)?;
    let index = index(request, files, &placements, extension.as_ref())?;
    let integrity = measure_view_integrity(&index.file, &placements)?;
    // Host receipt digests depend on the canonical sorted encoding.
    let map = serde_json::to_value(&placements)?;
    failpoint("view-after-metadata-build")?;
    airlock_fs::replace_prepared(
        metadata,
        airlock_fs::ParentSymlinks::Reject,
        fs::Permissions::from_mode(0o444),
        index.file,
        || failpoint("view-before-metadata-directory-sync").map_err(std::io::Error::other),
    )?;

    write(blob_path, &map, 0o444)?;
    atomic(object_refs, references(order).as_bytes(), 0o444)?;
    failpoint("view-after-metadata-publish")?;
    write(
        view_manifest,
        &CanonicalView {
            schema: ViewSchema::V2,
            integrity,
            closure_hash: identity.clone(),
            filesystem: "erofs".into(),
            view_backend: guest_store_layout::BACKEND.into(),
            external_data_format: "posix-tar-index".into(),
            metadata_image: metadata.clone(),
            blob_map: blob_path.clone(),
            object_refs: object_refs.clone(),
            object_count: order.len(),
            object_data_bytes: index.data_bytes,
            read_only: true,
            image_contains_materialized_store_copy: false,
            index_depth: 0,
            extensions_since_rebuild: index.extensions,
        },
        0o644,
    )?;
    sync_dir(directory)?;
    if let Some(key) = index.image_key {
        remember_image_index(key, metadata)?;
    }

    Ok(index.preparation)
}
