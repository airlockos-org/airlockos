//! Reuse requires a committed, retained generation with live backing evidence.

use super::*;

pub(super) struct Retained {
    /// Verified receipt returned directly for a successful source probe.
    pub(super) receipt: AdmissionReceipt,
    // Exact object identities observed under the admission lock.
    trees: Vec<(StorePath, TreeHash)>,
}

impl Retained {
    /// A payload carries stronger evidence than a source probe. Match each tree and registration.
    pub(super) fn matches(
        &self,
        manifest: &Manifest<'_>,
        objects: &BTreeMap<String, &Object>,
    ) -> Result<bool> {
        if self.receipt.root_artifact != manifest.identity.root_artifact
            || self.trees.len() != objects.len()
            || !self
                .trees
                .iter()
                .zip(objects)
                .all(|((saved, hash), (path, object))| {
                    saved.as_str() == path && object.tree_hash.as_ref() == Some(hash)
                })
        {
            return Ok(false);
        }
        let Some(incoming) = manifest.identity.build_registration.as_deref() else {
            return Ok(true);
        };
        let directory = self
            .receipt
            .manifest
            .parent()
            .context("missing generation directory")?;
        match fs::read_to_string(directory.join("registration")) {
            Ok(saved) => Ok(saved == incoming),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

fn eligible(
    manifest: &GenerationManifest,
    namespace: &str,
    probe: &OfferedSource<'_>,
    approved_by: &str,
) -> bool {
    let details = &manifest.details;
    manifest.domain == namespace
        && manifest.system == probe.system
        && manifest.store.source.as_deref() == Some(probe.closure_source.as_ref())
        && details.root_source() == Some(probe.root_source.as_ref())
        && details.kernel_name() == Some(probe.kernel_name.as_ref())
        && details.provenance.as_ref().is_some_and(|provenance| {
            provenance.source_revision.as_str() == probe.source_revision.as_ref()
                && provenance.lock_hash == probe.lock_hash
        })
        && details.approval.as_ref().is_some_and(|approval| {
            approval.approved_by == approved_by
                && approval.source == probe.closure_source
                && matches!(approval.transport, Some(AdmissionTransport::Qrexec))
                && approval.diagnostics.is_empty()
        })
        && details
            .verification
            .as_ref()
            .is_some_and(|result| result.status == CheckOutcome::Passed)
        && manifest
            .retention
            .as_ref()
            .is_some_and(|retention| retention.retain)
}

pub(super) fn reuse(
    root: &Path,
    probe: &OfferedSource<'_>,
    domain: &str,
    approved_by: &str,
) -> Result<Option<Retained>> {
    let namespace = crate::runtime_namespace(domain);
    let mut paths = records::manifests(root)?;
    paths.sort_by_key(|p| {
        p.parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    });
    for path in paths.into_iter().rev() {
        let manifest: GenerationManifest = read(&path)?;
        let details = &manifest.details;
        if !records::checked_commit(root, &manifest)?
            || !eligible(&manifest, &namespace, probe, approved_by)
        {
            continue;
        }
        let generation = manifest.generation;
        ensure!(
            path == records::manifest_path(root, &namespace, generation.get())?,
            "retained manifest names a different generation"
        );
        views::verified_attachment(root, &manifest.store.binding)?;
        let paths = manifest
            .store
            .paths
            .context("retained closure paths are missing")?;
        let mut trees = Vec::with_capacity(paths.len());
        for path in paths {
            let saved = segments::reusable(root, path.as_str())?
                .context("retained guest object missing")?;
            trees.push((path, saved.tree_hash().clone()));
        }
        let image = records::verified_root_image(root, details.root.as_ref())?;
        let root_artifact = manifest
            .details
            .root
            .and_then(|root| root.artifact.flatten());
        let traffic = ArtifactTraffic {
            objects_total: Some(trees.len()),
            objects_reused: Some(trees.len()),
            objects_admitted: Some(0),
            objects_transferred: Some(0),
            payload_bytes_transferred: Some(0),
            root_reused: Some(image.is_some()),
            root_payload_bytes_transferred: Some(0),
            root_logical_bytes: Some(root_artifact.as_ref().map(root::Descriptor::logical_bytes)),
            root_allocated_bytes: image
                .map(fs::metadata)
                .transpose()?
                .map(|metadata| metadata.blocks() * 512),
        };
        return Ok(Some(Retained {
            receipt: AdmissionReceipt {
                schema: GenerationReceiptSchema::Admission,
                status: CheckStatus::Passed,
                transport: AdmissionTransport::Qrexec,
                domain: probe.domain.clone(),
                generation,
                current_generation: records::current(root, &namespace)?
                    .map(GenerationId::try_from)
                    .transpose()?,
                previous_generation: Some(manifest.details.previous_generation.flatten()),
                activated: false,
                retained: true,
                manifest: path,
                system: probe.system.clone(),
                root_source: probe.root_source.as_ref().into(),
                root_artifact,
                kernel_name: probe.kernel_name.to_string(),
                closure_hash: manifest
                    .store
                    .closure_hash
                    .context("missing closure hash")?,
                source_revision: probe.source_revision.as_ref().parse()?,
                lock_hash: probe.lock_hash.clone(),
                generation_reused: Some(true),
                traffic,
                timings: None,
                diagnostics: Default::default(),
            },
            trees,
        }));
    }
    Ok(None)
}
