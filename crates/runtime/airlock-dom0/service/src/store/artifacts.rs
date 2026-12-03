//! Receive artifacts over a policy-controlled channel and publish inactive retained generations.
//! Negotiation pins reused extents until the validated manifest and its transaction commit.

use super::records::manifest::{
    GenerationDetails, GenerationKernel, GenerationManifest, GenerationRoot, Retention,
    Status as ManifestStatus, StoreView,
};
use super::{
    builder,
    fs::*,
    pool_cli, records,
    records::transaction::{PoolTransaction, Status},
    root, segments, views,
};
use airlock_machine_core::model::{GenerationApproval, GenerationProvenance, VerificationReport};
use airlock_nix_core::artifact::{
    self, MAX_MESSAGE,
    protocol::{
        Failure, Header, Manifest, MissingObjects, Object, OfferedSource, Probe, ProbeMiss, Schema,
    },
    read_message, write_message,
};
use airlock_nix_core::runtime::progress;
use airlock_nix_core::{
    admission::{
        AdmissionReceipt, AdmissionTransport, CheckStatus, ExpectedAdmission,
        GenerationReceiptSchema,
    },
    configuration::CheckOutcome,
    identity::{GenerationId, GitRevision, TreeHash},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead, Read, Seek, SeekFrom, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Incoming bytes already arranged as immutable segments, unpublished until validation completes.
struct Fragment {
    // Locally chosen path; no archive pathname is extracted to disk.
    path: PathBuf,
    // Byte offset in its staged segment; root payloads always start at zero.
    offset: u64,
    // Exact stream length checked against the tar header and manifest.
    size: u64,
    // SHA-256 of the bytes actually received.
    sha256: String,
    // Tree and index metadata computed while receiving package bytes; absent for roots.
    identity: Option<artifact::fragment::Identity>,
}

/// Check scope, path derivations and closure completeness before using any offered object.
fn objects<'a>(
    manifest: &'a Manifest<'_>,
    domain: &str,
    inventory: bool,
) -> Result<BTreeMap<String, &'a Object>> {
    let identity = &manifest.identity;
    let source = &identity.source;
    ensure!(
        matches!(identity.schema, Schema::Full | Schema::Incremental),
        "unsupported artifact schema"
    );
    ensure!(source.domain.as_str() == domain, "artifact target mismatch");
    artifact::validate_provenance(&source.source_revision, source.lock_hash.as_str())?;
    if let Some(descriptor) = &identity.root_artifact {
        descriptor.validate()?;
    }
    ensure!(
        identity.root_artifact.is_some() != source.root_source.is_empty(),
        "artifact root source and descriptor disagree"
    );
    ensure!(
        identity.object_count == manifest.objects.len() as u64,
        "artifact object count mismatch"
    );
    let mut objects = BTreeMap::new();
    for object in &manifest.objects {
        let identity = &object.identity;
        let path = identity.path.as_str();
        let name = entry(path)?;
        ensure!(
            identity.entry == name && identity.fragment == format!("objects/{name}.tar"),
            "artifact object identity mismatch"
        );
        ensure!(
            object.tree_hash.is_some()
                || (inventory && manifest.identity.schema == Schema::Incremental),
            "missing object tree hash"
        );
        ensure!(!identity.nar_hash.is_empty(), "missing NAR hash");
        ensure!(
            objects.insert(path.to_owned(), object).is_none(),
            "duplicate artifact object"
        );
    }
    ensure!(
        objects.contains_key(source.system.as_str()),
        "artifact lacks its system"
    );
    for object in objects.values() {
        ensure!(
            object
                .identity
                .references
                .iter()
                .all(|reference| objects.contains_key(reference.as_str())),
            "artifact closure is incomplete"
        );
    }
    Ok(objects)
}

fn receive_members(
    input: &mut dyn BufRead,
    staging: &Path,
    allowed: Option<&BTreeSet<String>>,
    descriptor: Option<&root::Descriptor>,
    payload_limit: Option<u64>,
) -> Result<(Manifest<'static>, BTreeMap<String, Fragment>)> {
    // A pipe read can return just one byte. Preserve the signature while sniffing
    // compression instead of assuming fill_buf supplies a complete magic number.
    let mut signature = [0; 2];
    input.read_exact(&mut signature)?;
    let reader = std::io::Cursor::new(signature).chain(input);
    let compressed = signature == [0x1f, 0x8b];
    let reader: Box<dyn Read + '_> = if compressed {
        Box::new(flate2::read::GzDecoder::new(reader))
    } else {
        Box::new(reader)
    };
    let mut archive = tar::Archive::new(reader);
    let mut manifest = None;
    let mut fragments = BTreeMap::new();
    let segment_target = pool_cli::target(None)?;
    let mut remaining = payload_limit.unwrap_or(u64::MAX);
    let mut segment_number = 0;
    let mut segment_size = 0u64;
    for member in archive.entries()? {
        let mut member = member?;
        ensure!(
            member.header().entry_type().is_file(),
            "artifact member is not a regular file"
        );
        let name = member
            .path()?
            .to_str()
            .context("non-UTF8 artifact path")?
            .to_owned();
        let size = member.size();
        remaining = remaining
            .checked_sub(size)
            .context("artifact exceeds publication byte budget")?;
        if name == "manifest.json" {
            ensure!(
                manifest.is_none() && size <= MAX_MESSAGE as u64,
                "invalid or duplicate manifest"
            );
            let mut bytes = Vec::new();
            member.read_to_end(&mut bytes)?;
            manifest = Some(airlock_nix_core::state::parse_json(
                &bytes,
                Path::new("artifact manifest"),
            )?);
            continue;
        }
        let basename = if name == "root.sparse" {
            ensure!(
                size <= descriptor
                    .map(root::Descriptor::payload_bytes)
                    .unwrap_or(64 * 1024u64.pow(3)),
                "root exceeds negotiated payload size"
            );
            "root.sparse".to_owned()
        } else {
            let name = name
                .strip_prefix("objects/")
                .and_then(|s| s.strip_suffix(".tar"))
                .context("unexpected artifact member")?;
            component(name)?;
            artifact::validate_store_path(&format!("/nix/store/{name}"))?;
            format!("{name}.tar")
        };
        ensure!(
            !fragments.contains_key(&name) && allowed.is_none_or(|a| a.contains(&name)),
            "duplicate or unrequested artifact fragment"
        );
        let is_root = name == "root.sparse";
        let offset = if is_root {
            0
        } else {
            segment_size.div_ceil(ALIGNMENT) * ALIGNMENT
        };
        let (target, offset) = if is_root {
            (staging.join(&basename), offset)
        } else {
            if segment_size > 0
                && offset
                    .checked_add(size)
                    .is_none_or(|end| end > segment_target)
            {
                segment_number += 1;
                segment_size = 0;
            }
            let offset = segment_size.div_ceil(ALIGNMENT) * ALIGNMENT;
            (staging.join(format!("segment-{segment_number}")), offset)
        };
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&target)?;
        output.seek(SeekFrom::Start(offset))?;
        let available = rustix::fs::statvfs(staging)?;
        ensure!(
            size.checked_add(if payload_limit.is_some() {
                2 * 1024u64.pow(3)
            } else {
                64 * 1024 * 1024
            })
            .is_some_and(
                |required| required <= available.f_bavail.saturating_mul(available.f_frsize)
            ),
            "insufficient pool space for fragment"
        );
        let (sha256, identity) = if is_root {
            let mut digest = Sha256::new();
            let mut received = 0;
            let mut buffer = [0; 1024 * 1024];
            loop {
                let count = member.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                digest.update(&buffer[..count]);
                output.write_all(&buffer[..count])?;
                received += count as u64;
            }
            ensure!(received == size, "truncated root payload");
            (hex(&digest.finalize()), None)
        } else {
            let entry = basename
                .strip_suffix(".tar")
                .context("missing fragment suffix")?;
            let mut buffered = std::io::BufWriter::new(&mut output);
            let mut receiving = progress::Span::start("receiving_object");
            receiving.update(json!({"object":entry}));
            let identity = artifact::fragment::inspect(
                &mut member,
                progress::CountingWriter::new(&mut buffered, &mut receiving, size),
                size,
                entry,
            )?;
            buffered.flush()?;
            receiving.complete();
            segment_size = offset
                .checked_add(size)
                .context("staged segment overflow")?;
            (identity.sha256.clone(), Some(identity))
        };
        // Staging is disposable. Durability is established once, when validated
        // segments are published; flushing every incoming member adds no recovery guarantee.
        fragments.insert(
            name,
            Fragment {
                path: target,
                offset,
                size,
                sha256,
                identity,
            },
        );
    }
    if compressed {
        // Tar stops at its first zero block, potentially before gzip checks its
        // CRC and trailer. Finish only the compressed member: plain duplex tar
        // intentionally leaves the sender's pipe open while awaiting our reply.
        let mut padding = Vec::new();
        archive.into_inner().take(32769).read_to_end(&mut padding)?;
        ensure!(
            padding.len() <= 32768 && padding.iter().all(|byte| *byte == 0),
            "unexpected compressed artifact trailer"
        );
    }
    Ok((manifest.context("artifact lacks manifest.json")?, fragments))
}

/// Verify that received bytes and pinned objects together supply exactly the final manifest.
fn validate_payload<'a>(
    manifest: &'a Manifest<'_>,
    fragments: &BTreeMap<String, Fragment>,
    domain: &str,
    reused: &BTreeMap<String, TreeHash>,
    root_reused: bool,
) -> Result<BTreeMap<String, &'a Object>> {
    let objects = objects(manifest, domain, false)?;
    let mut expected = BTreeSet::new();
    for (path, object) in &objects {
        if let Some(old) = reused.get(path) {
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

/// Bind the ordinary missing-object protocol to one protected build preparation.
fn build_candidate(
    inventory: &Manifest<'_>,
    expected: &airlock_nix_core::build_cache::Request,
    objects: &BTreeMap<String, &Object>,
) -> Result<()> {
    use airlock_nix_core::build_cache::DOMAIN;
    let header = &inventory.identity;
    let offer = &header.source;
    ensure!(
        header.schema == Schema::Incremental
            && offer.domain.as_str() == DOMAIN
            && offer.system == expected.derivation
            && offer.closure_source.as_ref() == expected.derivation.as_str()
            && offer.root_source.is_empty()
            && header.root_artifact.is_none()
            && offer.kernel_name.is_empty()
            && offer.source_revision.as_ref() == expected.revision.as_str()
            && offer.lock_hash == expected.lock_hash,
        "artifact differs from prepared build publication"
    );
    ensure!(
        objects.len() == expected.paths.len(),
        "build object inventory changed"
    );
    for object in objects.values() {
        let identity = &object.identity;
        ensure!(
            expected.paths.get(&identity.path) == Some(&identity.nar_size),
            "build object metadata changed"
        );
    }
    let registration = header
        .build_registration
        .as_deref()
        .context("missing build registration")?;
    expected.check_registration(registration)?;
    builder::verify_registration(registration, objects)?;
    Ok(())
}

/// Match the typed probe to protected candidate coordinates before consulting retained generations.
fn check_probe(
    probe: &OfferedSource<'_>,
    expected: Option<&ExpectedAdmission>,
    domain: &str,
) -> Result<()> {
    ensure!(probe.domain.as_str() == domain, "artifact target mismatch");
    artifact::validate_provenance(&probe.source_revision, probe.lock_hash.as_str())?;
    if let Some(expected) = expected {
        expected.root_artifact.validate()?;
        ensure!(
            probe.domain == expected.domain
                && probe.system == expected.system
                && probe.closure_source == expected.closure_source.as_str()
                && probe.root_source == expected.root_source.as_str()
                && probe.kernel_name == expected.kernel_name
                && probe.source_revision == expected.source_revision.as_str()
                && probe.lock_hash == expected.lock_hash,
            "artifact probe differs from prepared candidate"
        );
    }
    Ok(())
}

/// Require the final offer to bind the root descriptor as well as the source coordinates.
fn check_offer(
    manifest: &Manifest<'_>,
    expected: Option<&ExpectedAdmission>,
    domain: &str,
) -> Result<()> {
    let identity = &manifest.identity;
    check_probe(&identity.source, expected, domain)?;
    if let Some(expected) = expected {
        ensure!(
            identity.root_artifact.as_ref() == Some(&expected.root_artifact),
            "artifact root differs from prepared candidate"
        );
    }
    Ok(())
}

/// Decode the tree identity returned by the retained-object storage adapter.
fn saved_tree(record: &Value) -> Result<TreeHash> {
    Ok(text(record, "tree_hash")?.try_into()?)
}

fn reuse(
    root: &Path,
    probe: &OfferedSource<'_>,
    domain: &str,
    approved_by: &str,
) -> Result<Option<(AdmissionReceipt, Vec<StorePath>)>> {
    let namespace = super::runtime_namespace(domain);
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
            || manifest.domain != namespace
            || manifest.system != probe.system
            || manifest.store.source.as_deref() != Some(probe.closure_source.as_ref())
            || details.root_source() != Some(probe.root_source.as_ref())
            || details.kernel_name() != Some(probe.kernel_name.as_ref())
            || !details.provenance.as_ref().is_some_and(|provenance| {
                provenance.source_revision.as_str() == probe.source_revision.as_ref()
                    && provenance.lock_hash == probe.lock_hash
            })
            || !details.approval.as_ref().is_some_and(|approval| {
                approval.approved_by == approved_by
                    && approval.source == probe.closure_source
                    && matches!(approval.transport, Some(AdmissionTransport::Qrexec))
                    && approval.diagnostics.is_empty()
            })
            || !details
                .verification
                .as_ref()
                .is_some_and(|result| result.status == CheckOutcome::Passed)
            || !manifest
                .retention
                .as_ref()
                .is_some_and(|retention| retention.retain)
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
        for path in &paths {
            ensure!(
                segments::reusable(root, path.as_str())?.is_some(),
                "retained guest object missing"
            );
        }
        let image = records::verified_root_image(root, details.root.as_ref())?;
        let root_artifact = manifest.details.root.and_then(|root| root.artifact);
        let mut diagnostics = BTreeMap::from([
            (
                "previous_generation".into(),
                json!(manifest.details.previous_generation.flatten()),
            ),
            ("objects_total".into(), json!(paths.len())),
            ("objects_reused".into(), json!(paths.len())),
            ("objects_admitted".into(), json!(0)),
            ("objects_transferred".into(), json!(0)),
            ("payload_bytes_transferred".into(), json!(0)),
            ("root_reused".into(), json!(image.is_some())),
            ("root_payload_bytes_transferred".into(), json!(0)),
            (
                "root_logical_bytes".into(),
                json!(root_artifact.as_ref().map(root::Descriptor::logical_bytes)),
            ),
        ]);
        if let Some(image) = image {
            diagnostics.insert(
                "root_allocated_bytes".into(),
                json!(fs::metadata(image)?.blocks() * 512),
            );
        }
        return Ok(Some((
            AdmissionReceipt {
                schema: GenerationReceiptSchema::Admission,
                status: CheckStatus::Passed,
                transport: AdmissionTransport::Qrexec,
                domain: probe.domain.clone(),
                generation,
                current_generation: records::current(root, &namespace)?
                    .map(GenerationId::try_from)
                    .transpose()?,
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
                diagnostics,
            },
            paths,
        )));
    }
    Ok(None)
}

fn admit(
    root: &Path,
    manifest: &Manifest<'_>,
    fragments: &BTreeMap<String, Fragment>,
    domain: &str,
    approved_by: &str,
    reused: &BTreeMap<String, TreeHash>,
    root_reused: bool,
) -> Result<(AdmissionReceipt, Option<f64>)> {
    let validation_start = std::time::Instant::now();
    let objects = progress::phase("validating_manifest", || {
        validate_payload(manifest, fragments, domain, reused, root_reused)
    })?;
    let validation_seconds = validation_start.elapsed().as_secs_f64();
    let header = &manifest.identity;
    let source = &header.source;
    // The receipt requires the Git revision before any root or object is installed.
    let revision: GitRevision = source.source_revision.as_ref().parse()?;
    let descriptor = &header.root_artifact;
    let root_image = if let Some(descriptor) = descriptor {
        Some(if root_reused {
            root::reusable(root, descriptor)?.context("negotiated root missing")?
        } else {
            root::install(
                root,
                &fragments
                    .get("root.sparse")
                    .context("missing root fragment")?
                    .path,
                descriptor,
            )?
        })
    } else {
        None
    };
    if let Some((mut receipt, old_paths)) = reuse(root, source, domain, approved_by)? {
        let paths = objects.keys().map(String::as_str);
        let matching_objects = objects.iter().all(|(path, object)| {
            segments::reusable(root, path).is_ok_and(|saved| {
                saved.is_some_and(|saved| {
                    saved_tree(&saved).is_ok_and(|hash| object.tree_hash.as_ref() == Some(&hash))
                })
            })
        });
        let matching_registration = header.build_registration.as_deref().is_none_or(|incoming| {
            receipt.manifest.parent().is_some_and(|directory| {
                fs::read_to_string(directory.join("registration"))
                    .is_ok_and(|saved| saved == incoming)
            })
        });
        if matching_registration
            && receipt.root_artifact == *descriptor
            && old_paths.iter().map(StorePath::as_str).eq(paths)
            && matching_objects
        {
            let package_fragments = fragments
                .iter()
                .filter(|(name, _)| name.as_str() != "root.sparse");
            receipt.diagnostics.extend([
                (
                    "objects_transferred".into(),
                    json!(package_fragments.clone().count()),
                ),
                (
                    "payload_bytes_transferred".into(),
                    json!(
                        package_fragments
                            .map(|(_, fragment)| fragment.size)
                            .sum::<u64>()
                    ),
                ),
                ("root_reused".into(), json!(root_reused)),
                (
                    "root_payload_bytes_transferred".into(),
                    json!(
                        fragments
                            .get("root.sparse")
                            .map_or(0, |fragment| fragment.size)
                    ),
                ),
            ]);
            return Ok((receipt, None));
        }
    }
    let namespace = super::runtime_namespace(domain);
    let generation = records::next(root, &namespace)?;
    let previous = records::current(root, &namespace)?;
    let system = &source.system;
    let tx = transaction(&format!("artifact:{domain}:{generation}:{system}"))?;
    let tx_path = root.join("transactions").join(format!("{tx}.json"));
    let path = records::manifest_path(root, &namespace, generation)?;
    let directory = path.parent().context("missing generation directory")?;
    mkdir_all(
        directory
            .parent()
            .context("missing generations directory")?,
    )?;
    mkdir(directory)?;
    let mut journal = PoolTransaction::generation_intent(&tx, &namespace, generation, true)?;
    write(&tx_path, &journal, 0o644)?;
    let publish = (|| -> Result<(AdmissionReceipt, Option<f64>)> {
        let target = pool_cli::target(None)?;
        // All objects and the final manifest have passed validation. Move each
        // staged segment into the pool once; no package bytes are copied or rehashed.
        let mut received = BTreeMap::new();
        let mut groups: BTreeMap<&Path, Vec<segments::ReceivedFragment<'_>>> = BTreeMap::new();
        for (path, object) in &objects {
            if reused.contains_key(path) || segments::reusable(root, path)?.is_some() {
                continue;
            }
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
        for (path, fragments) in groups {
            received.extend(progress::phase("publishing_segment", || {
                segments::publish_received(root, path, &fragments, &tx, target)
            })?);
        }
        let mut admitted = 0;
        let mut reused_count = 0;
        for (path, object) in &objects {
            if received.contains_key(path) {
                admitted += 1;
            } else {
                let existing = segments::reusable(root, path)?
                    .context("validated object was not published")?;
                ensure!(
                    object.tree_hash.as_ref() == Some(&saved_tree(&existing)?),
                    "existing object hash mismatch"
                );
                reused_count += 1;
            }
            failpoint("artifact-after-object-import")?;
        }
        let paths: Vec<_> = objects.keys().cloned().collect();
        let closure = closure_hash(
            &paths,
            system.as_str(),
            &source.root_source,
            &source.kernel_name,
        );
        let mut store = progress::phase("indexing_closure", || {
            views::materialize(views::ViewRequest {
                root,
                generation_dir: directory,
                paths: &paths,
                closure: &closure,
                transaction: &tx,
                target,
                trusted: &paths.iter().cloned().collect(),
                previous: None,
            })
        })?;
        for (key, value) in json!({
            "mode": "shared-closure",
            "closure_hash": closure,
            "mountpoint": "/nix/store",
            "device": "/dev/xvde",
            "blob_device": "/dev/xvdf",
            "read_only": true,
            "paths": paths,
            "object_count": paths.len(),
            "segment_target_bytes": target,
        })
        .as_object()
        .context("invalid storage identity")?
        {
            store[key] = value.clone();
        }
        let mut view: StoreView = serde_json::from_value(store)?;
        view.source = Some(source.closure_source.to_string());
        let details = GenerationDetails {
            root: Some(GenerationRoot {
                source: Some(source.root_source.to_string()),
                artifact: descriptor.clone(),
                diagnostics: Default::default(),
            }),
            kernel: Some(GenerationKernel {
                name: source.kernel_name.to_string(),
                diagnostics: Default::default(),
            }),
            approval: Some(GenerationApproval {
                approved_by: approved_by.to_owned(),
                source: source.closure_source.to_string(),
                transport: Some(AdmissionTransport::Qrexec),
                diagnostics: Default::default(),
            }),
            provenance: Some(GenerationProvenance {
                source_revision: revision.clone(),
                lock_hash: source.lock_hash.clone(),
                diagnostics: [("artifact_schema".into(), json!(header.schema))].into(),
            }),
            verification: Some(VerificationReport {
                status: CheckOutcome::Passed,
                diagnostics: [
                    ("mode".into(), json!("transferred-artifact")),
                    ("verified_objects".into(), json!(paths.len())),
                ]
                .into(),
            }),
            builder: None,
            build_seed: None,
            previous_generation: Some(previous.map(GenerationId::try_from).transpose()?),
            diagnostics: [("created_at".into(), json!(now()))].into(),
        };
        let mut generation_manifest = GenerationManifest::prepared(
            &namespace,
            generation,
            &tx,
            system.clone(),
            view,
            Retention::new(true),
            details,
        )?;
        if let Some(registration) = header.build_registration.as_deref() {
            atomic(
                &directory.join("registration"),
                registration.as_bytes(),
                0o444,
            )?;
        }
        failpoint("artifact-before-generation-commit")?;
        write(&path, &generation_manifest, 0o644)?;
        journal.commit_generation(&path, false)?;
        write(&tx_path, &journal, 0o644)?;
        generation_manifest.status = ManifestStatus::Committed;
        write(&path, &generation_manifest, 0o644)?;
        let package_fragments = fragments
            .iter()
            .filter(|(name, _)| name.as_str() != "root.sparse");
        let mut diagnostics = BTreeMap::from([
            ("previous_generation".into(), json!(previous)),
            ("objects_total".into(), json!(paths.len())),
            ("objects_admitted".into(), json!(admitted)),
            ("objects_reused".into(), json!(reused_count)),
            (
                "objects_transferred".into(),
                json!(package_fragments.clone().count()),
            ),
            (
                "payload_bytes_transferred".into(),
                json!(package_fragments.map(|(_, f)| f.size).sum::<u64>()),
            ),
            ("root_reused".into(), json!(root_reused)),
            (
                "root_payload_bytes_transferred".into(),
                json!(
                    fragments
                        .get("root.sparse")
                        .map_or(0, |fragment| fragment.size)
                ),
            ),
            (
                "root_logical_bytes".into(),
                json!(descriptor.as_ref().map(root::Descriptor::logical_bytes)),
            ),
        ]);
        if let Some(image) = &root_image {
            diagnostics.insert(
                "root_allocated_bytes".into(),
                json!(fs::metadata(image)?.blocks() * 512),
            );
        }
        Ok((
            AdmissionReceipt {
                schema: GenerationReceiptSchema::Admission,
                status: CheckStatus::Passed,
                transport: AdmissionTransport::Qrexec,
                domain: source.domain.clone(),
                generation: generation.try_into()?,
                current_generation: previous.map(GenerationId::try_from).transpose()?,
                activated: false,
                retained: true,
                manifest: path.clone(),
                system: source.system.clone(),
                root_source: source.root_source.as_ref().into(),
                root_artifact: descriptor.clone(),
                kernel_name: source.kernel_name.to_string(),
                closure_hash: closure.try_into()?,
                source_revision: revision,
                lock_hash: source.lock_hash.clone(),
                generation_reused: None,
                diagnostics,
            },
            Some(validation_seconds),
        ))
    })();
    if publish.is_err() {
        // Committed transactions remain recoverable if only the final manifest write failed.
        let mut saved = PoolTransaction::read(root, &tx_path)?;
        saved.check_generation(&tx, &namespace, generation)?;
        if saved.status != Status::Committed {
            saved.abort()?;
            write(&tx_path, &saved, 0o644)?;
            remove(directory)?;
        }
    }
    publish
}

/// Exactly one protected admission scope; ordinary guest transfers may omit a candidate binding.
pub(super) enum Expectation<'a> {
    /// Existing guest admission, optionally bound to a prepared machine candidate.
    Guest(
        /// Protected candidate identity when this guest belongs to a reviewed machine release.
        Option<&'a ExpectedAdmission>,
    ),
    /// Compilation inputs bound to a protected source review and exact inventory.
    Build(
        /// Request already authenticated against dom0-owned review and preparation records.
        &'a airlock_nix_core::build_cache::Request,
    ),
}

pub(super) fn receive(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    pool: &Path,
    domain: &str,
    approved_by: &str,
    incremental: bool,
    expectation: Expectation<'_>,
) -> Result<AdmissionReceipt> {
    let (identity, build) = match expectation {
        Expectation::Guest(identity) => (identity, None),
        Expectation::Build(request) => (None, Some(request)),
    };
    component(domain)?;
    ensure_pool(pool)?;
    let _lock = PoolLock::acquire(&pool.join("admission.lock"))?;
    let mut message: Option<Value> = if incremental {
        Some(read_message(input)?)
    } else {
        None
    };
    ensure!(
        build.is_none() || message.is_some(),
        "build publication requires negotiation"
    );
    if message
        .as_ref()
        .map(Header::deserialize)
        .transpose()?
        .is_some_and(|header| header.schema == Schema::Probe)
    {
        ensure!(
            build.is_none(),
            "build publication cannot probe guest generations"
        );
        let wire = message.take().context("missing probe")?;
        ensure!(
            wire.get("build_registration").is_none(),
            "build registration requires protected build admission"
        );
        let probe = Probe::deserialize(wire)?;
        check_probe(&probe.source, identity, domain)?;
        if let Some((receipt, _)) = reuse(pool, &probe.source, domain, approved_by)? {
            if let Some(identity) = identity {
                ensure!(
                    receipt.root_artifact.as_ref() == Some(&identity.root_artifact),
                    "reused root differs from candidate"
                );
            }
            return Ok(receipt);
        }
        write_message(
            output,
            &ProbeMiss {
                schema: Schema::Probe,
                reuse: false,
            },
        )?;
        message = Some(read_message(input)?);
    }
    let inventory = message.map(Manifest::deserialize).transpose()?;
    let mut reused = BTreeMap::new();
    let mut allowed = None;
    let mut root_reused = false;
    if let Some(inventory) = &inventory {
        let header = &inventory.identity;
        ensure!(
            header.schema == Schema::Incremental,
            "unsupported incremental inventory"
        );
        ensure!(
            build.is_some() || header.build_registration.is_none(),
            "build registration requires protected build admission"
        );
        check_offer(inventory, identity, domain)?;
        let objects = objects(inventory, domain, true)?;
        if let Some(expected) = build {
            build_candidate(inventory, expected, &objects)?;
        }

        let mut requested = BTreeSet::new();
        let mut missing = Vec::new();
        let mut reused_tree_hashes = BTreeMap::new();
        for (path, object) in objects {
            ensure!(
                object.fragment_size.is_none() && object.fragment_sha256.is_none(),
                "inventory contains transfer evidence"
            );
            if let Some(existing) = segments::reusable(pool, &path)? {
                let hash = saved_tree(&existing)?;
                ensure!(
                    object
                        .tree_hash
                        .as_ref()
                        .is_none_or(|offered| offered == &hash),
                    "existing object hash mismatch"
                );
                reused.insert(path, hash.clone());
                reused_tree_hashes.insert(object.identity.path.clone(), hash);
            } else {
                requested.insert(object.identity.fragment.clone());
                missing.push(object.identity.path.clone());
            }
        }
        if let Some(descriptor) = &header.root_artifact {
            root_reused = root::reusable(pool, descriptor)?.is_some();
            if !root_reused {
                let available = rustix::fs::statvfs(pool)?;
                let needed = descriptor
                    .payload_bytes()
                    .checked_mul(2)
                    .and_then(|bytes| bytes.checked_add(64 * 1024 * 1024))
                    .context("root admission space overflow")?;
                ensure!(
                    available.f_bavail.saturating_mul(available.f_frsize) >= needed,
                    "insufficient pool space for root artifact admission"
                );
                requested.insert("root.sparse".into());
            }
        }
        write_message(
            output,
            &MissingObjects {
                schema: Schema::Request,
                missing,
                missing_root: header.root_artifact.is_some() && !root_reused,
                reused_tree_hashes,
            },
        )?;
        allowed = Some(requested);
    }
    let temporary = tempfile::tempdir_in(pool.join("tmp"))?;
    let descriptor = inventory
        .as_ref()
        .and_then(|inventory| inventory.identity.root_artifact.as_ref());
    let receive_start = std::time::Instant::now();
    let (manifest, fragments) = progress::phase("receiving_payload", || {
        receive_members(
            input,
            temporary.path(),
            allowed.as_ref(),
            descriptor,
            build.map(|_| airlock_nix_core::build_cache::MAX_BYTES),
        )
    })?;
    let receive_seconds = receive_start.elapsed().as_secs_f64();
    if let Some(inventory) = &inventory {
        ensure!(
            manifest.matches_inventory(inventory),
            "artifact differs from negotiated inventory"
        );
    } else {
        ensure!(
            manifest.identity.schema == Schema::Full,
            "incremental artifacts require negotiation"
        );
        check_offer(&manifest, identity, domain)?;
    }
    ensure!(
        build.is_some() || manifest.identity.build_registration.is_none(),
        "build registration requires protected build admission"
    );
    let admission_start = std::time::Instant::now();
    let (mut receipt, validation_seconds) = progress::phase("admitting_artifacts", || {
        admit(
            pool,
            &manifest,
            &fragments,
            domain,
            approved_by,
            &reused,
            root_reused,
        )
    })?;
    let mut timings = BTreeMap::from([
        ("receive_seconds", receive_seconds),
        ("admission_seconds", admission_start.elapsed().as_secs_f64()),
    ]);
    if let Some(seconds) = validation_seconds {
        timings.insert("manifest_validation_seconds", seconds);
    }
    receipt.diagnostics.insert("timings".into(), json!(timings));
    Ok(receipt)
}

pub(super) fn report_error(output: &mut dyn Write, error: &anyhow::Error) {
    let message = format!("{error:#}");
    let end = message
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index <= 4096)
        .last()
        .unwrap_or(0);
    let error = if message.len() <= 4096 {
        message.as_str()
    } else {
        &message[..end]
    };
    let _ = write_message(
        output,
        &Failure {
            schema: Schema::Error,
            error: error.into(),
        },
    );
}
