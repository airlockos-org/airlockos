//! Validate the entire payload before installing roots or publishing generation records.

use super::*;

/// Verify that received bytes and pinned objects together supply exactly the final manifest.
fn validate_payload<'a>(
    manifest: &'a Manifest<'_>,
    fragments: &BTreeMap<String, Fragment>,
    domain: &str,
    reused: &BTreeMap<StorePath, TreeHash>,
    root_reused: bool,
) -> Result<BTreeMap<String, &'a Object>> {
    let objects = objects(manifest, domain, false)?;
    let mut expected = BTreeSet::new();
    for object in objects.values() {
        if let Some(old) = reused.get(&object.identity.path) {
            ensure!(
                object.fragment_size.is_none() && object.fragment_sha256.is_none(),
                "pinned artifact carries transfer evidence"
            );
            ensure!(
                object.tree_hash.as_ref() == Some(old),
                "existing object hash mismatch"
            );
            continue;
        }
        let member = &object.identity.fragment;
        expected.insert(member.as_str());
        let fragment = fragments.get(member).context("artifact fragment missing")?;
        ensure!(
            object.fragment_size == Some(fragment.size)
                && object.fragment_sha256.as_deref() == Some(fragment.sha256.as_str()),
            "artifact fragment checksum mismatch"
        );
        let received = fragment
            .identity
            .as_ref()
            .context("missing validated tree")?;
        ensure!(
            object.tree_hash.as_ref().map(TreeHash::as_str) == Some(received.tree_hash.as_str()),
            "artifact tree checksum mismatch"
        );
    }
    if let Some(descriptor) = manifest
        .identity
        .root_artifact
        .as_ref()
        .filter(|_| !root_reused)
    {
        expected.insert("root.sparse");
        let fragment = fragments
            .get("root.sparse")
            .context("missing root payload")?;
        ensure!(
            descriptor.payload_bytes() == fragment.size && descriptor.sha256 == fragment.sha256,
            "root payload checksum mismatch"
        );
    }
    ensure!(
        expected == fragments.keys().map(String::as_str).collect(),
        "artifact has unlisted fragments"
    );
    Ok(objects)
}

/// Only a complete manifest with matching staged and pinned identities reaches publication.
pub(super) struct Checked<'a> {
    // Header and objects bound to the requested guest.
    manifest: &'a Manifest<'static>,
    // Received fragments still held in the private staging directory.
    fragments: &'a BTreeMap<String, Fragment>,
    // Objects indexed by canonical path, with complete closure and checked evidence.
    objects: BTreeMap<String, &'a Object>,
    // Identities already present when the sender was asked for missing bytes.
    pins: &'a Pins,
    // Revision parsed before any installation.
    revision: GitRevision,
}

impl<'a> Checked<'a> {
    pub(super) fn validate(
        manifest: &'a Manifest<'static>,
        fragments: &'a BTreeMap<String, Fragment>,
        domain: &str,
        pins: &'a Pins,
    ) -> Result<Self> {
        let objects = validate_payload(manifest, fragments, domain, &pins.objects, pins.root)?;
        let revision = manifest.identity.source.source_revision.as_ref().parse()?;
        Ok(Self {
            manifest,
            fragments,
            objects,
            pins,
            revision,
        })
    }

    pub(super) fn admit(self, root: &Path, approved_by: &str) -> Result<AdmissionReceipt> {
        let source = &self.manifest.identity.source;
        let domain = source.domain.as_str();
        let mut receipt = match reuse(root, source, domain, approved_by)? {
            Some(saved) if saved.matches(self.manifest, &self.objects)? => saved.receipt,
            _ => self.publish(root, domain, approved_by)?,
        };
        let packages = self
            .fragments
            .iter()
            .filter(|(name, _)| name.as_str() != "root.sparse");
        receipt.traffic.objects_transferred = Some(packages.clone().count());
        receipt.traffic.payload_bytes_transferred = Some(packages.map(|(_, f)| f.size).sum());
        receipt.traffic.root_reused = Some(self.pins.root);
        receipt.traffic.root_payload_bytes_transferred =
            Some(self.fragments.get("root.sparse").map_or(0, |f| f.size));
        Ok(receipt)
    }

    fn install_root(&self, root: &Path) -> Result<Option<PathBuf>> {
        let Some(descriptor) = &self.manifest.identity.root_artifact else {
            return Ok(None);
        };
        if self.pins.root {
            return root::reusable(root, descriptor)?
                .context("negotiated root missing")
                .map(Some);
        }
        let fragment = self
            .fragments
            .get("root.sparse")
            .context("missing root fragment")?;
        root::install(root, &fragment.path, descriptor).map(Some)
    }

    fn origin(&self, root: &Path, approved_by: &str) -> Result<crate::admission::Origin<'_>> {
        let objects = &self.objects;
        let reused = &self.pins.objects;
        let fragments = self.fragments;
        let mut groups: BTreeMap<&Path, Vec<segments::ReceivedFragment<'_>>> = BTreeMap::new();
        let mut existing = BTreeSet::new();
        for (path, object) in objects {
            if let Some(saved) = segments::reusable(root, path)? {
                ensure!(
                    object.tree_hash.as_ref() == Some(saved.tree_hash()),
                    "existing object hash mismatch"
                );
                existing.insert(path.clone());
                continue;
            }
            ensure!(
                !reused.contains_key(&object.identity.path),
                "missing pinned object"
            );
            let fragment = fragments
                .get(&object.identity.fragment)
                .context("missing requested object")?;
            groups
                .entry(&fragment.path)
                .or_default()
                .push(segments::ReceivedFragment {
                    logical: path,
                    offset: fragment.offset,
                    size: fragment.size,
                    identity: fragment
                        .identity
                        .as_ref()
                        .context("missing validated fragment")?,
                });
        }

        let header = &self.manifest.identity;
        Ok(crate::admission::Origin::Transfer {
            binaries: if approved_by == "sys-ctrl"
                && crate::applications::personal(&crate::runtime_namespace(
                    header.source.domain.as_str(),
                )) {
                crate::worker::binaries::candidates(objects, &existing)
            } else {
                Vec::new()
            },
            groups,
            existing,
            provenance: GenerationProvenance {
                source_revision: self.revision.clone(),
                lock_hash: header.source.lock_hash.clone(),
                artifact_schema: Some(Some(header.schema)),
                diagnostics: Default::default(),
            },
        })
    }

    fn publish(&self, root: &Path, domain: &str, approved_by: &str) -> Result<AdmissionReceipt> {
        let origin = self.origin(root, approved_by)?;
        let root_image = self.install_root(root)?;
        let namespace = crate::runtime_namespace(domain);
        let objects = &self.objects;
        let header = &self.manifest.identity;
        let source = &header.source;
        let descriptor = &header.root_artifact;
        let total = objects.len();
        let published = crate::admission::Validated {
            domain: &namespace,
            system: source.system.clone(),
            paths: objects.keys().cloned().collect(),
            root_source: &source.root_source,
            artifact: descriptor.clone(),
            kernel: &source.kernel_name,
            source: source.closure_source.as_ref(),
            approval: GenerationApproval {
                approved_by: approved_by.to_owned(),
                source: source.closure_source.to_string(),
                transport: Some(AdmissionTransport::Qrexec),
                diagnostics: Default::default(),
            },
            verification: VerificationReport {
                status: CheckOutcome::Passed,
                evidence: VerificationEvidence {
                    mode: Some(Some("transferred-artifact".into())),
                    verified_objects: Some(Some(total)),
                    ..VerificationEvidence::default()
                },
                diagnostics: Default::default(),
            },
            target: pool_cli::target(None)?,
            previous_index: None,
            device: guest_store_layout::DEVICE,
            blob_device: guest_store_layout::BLOB_DEVICE,
            mountpoint: guest_store_layout::MOUNTPOINT,
            registration: header.build_registration.as_deref(),
            origin,
        }
        .publish(root)?;
        let traffic = ArtifactTraffic {
            objects_total: Some(total),
            objects_admitted: Some(published.added),
            objects_reused: Some(total - published.added),
            root_logical_bytes: Some(descriptor.as_ref().map(root::Descriptor::logical_bytes)),
            root_allocated_bytes: root_image
                .as_ref()
                .map(fs::metadata)
                .transpose()?
                .map(|metadata| metadata.blocks() * 512),
            ..Default::default()
        };
        Ok(AdmissionReceipt {
            schema: GenerationReceiptSchema::Admission,
            status: CheckStatus::Passed,
            transport: AdmissionTransport::Qrexec,
            domain: source.domain.clone(),
            generation: published.manifest.generation,
            current_generation: published.current,
            previous_generation: Some(published.previous),
            activated: published.activated,
            retained: true,
            manifest: published.path,
            system: source.system.clone(),
            root_source: source.root_source.as_ref().into(),
            root_artifact: descriptor.clone(),
            kernel_name: source.kernel_name.to_string(),
            closure_hash: published.closure.try_into()?,
            source_revision: self.revision.clone(),
            lock_hash: source.lock_hash.clone(),
            generation_reused: None,
            traffic,
            timings: None,
            diagnostics: Default::default(),
        })
    }
}
