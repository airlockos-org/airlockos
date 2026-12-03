//! Receive artifacts over a policy-controlled channel and publish inactive retained generations.
//! Negotiation pins reused extents until the validated manifest and its transaction commit.

use super::records::manifest::{GenerationManifest, Retention, Status as ManifestStatus};
use super::{
    builder,
    fs::*,
    pool_cli, records,
    records::transaction::{PoolTransaction, Status},
    root, segments, views,
};
use airlock_nix_core::artifact::{
    self, FULL_SCHEMA, INCREMENTAL_SCHEMA, MAX_MESSAGE,
    protocol::{Failure, Header, MissingObjects, OfferedSource, Probe, ProbeMiss, Schema},
    read_message, write_message,
};
use airlock_nix_core::runtime::progress;
use airlock_nix_core::{
    admission::ExpectedAdmission,
    identity::{GitRevision, GuestName, LockHash},
    store_path::{StoreArtifact, StoreFile, StorePath},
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

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    value[key]
        .as_array()
        .with_context(|| format!("missing array {key}"))
}

fn objects(manifest: &Value, domain: &str, inventory: bool) -> Result<BTreeMap<String, Value>> {
    ensure!(
        manifest["schema"] == FULL_SCHEMA || manifest["schema"] == INCREMENTAL_SCHEMA,
        "unsupported artifact schema"
    );
    ensure!(manifest["domain"] == domain, "artifact target mismatch");
    component(domain)?;
    artifact::validate_store_path(&text(manifest, "system")?)?;
    artifact::validate_provenance(
        &text(manifest, "source_revision")?,
        &text(manifest, "lock_hash")?,
    )?;
    let descriptor: Option<root::Descriptor> =
        serde_json::from_value(manifest["root_artifact"].clone())?;
    if let Some(descriptor) = &descriptor {
        descriptor.validate()?;
        ensure!(
            !text(manifest, "root_source")?.is_empty(),
            "root artifact has no source"
        );
    } else {
        ensure!(
            text(manifest, "root_source")?.is_empty(),
            "root source lacks artifact descriptor"
        );
    }
    let raw = array(manifest, "objects")?;
    ensure!(
        number(manifest, "object_count")? == raw.len() as u64,
        "artifact object count mismatch"
    );
    let mut objects = BTreeMap::new();
    for object in raw {
        let path = text(object, "path")?;
        artifact::validate_store_path(&path)?;
        let name = entry(&path)?;
        ensure!(
            object["entry"] == name && object["fragment"] == format!("objects/{name}.tar"),
            "artifact object identity mismatch"
        );
        if !(inventory
            && manifest["schema"] == INCREMENTAL_SCHEMA
            && object.get("tree_hash").is_none())
        {
            let hash = text(object, "tree_hash")?;
            ensure!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid object tree hash"
            );
        }
        ensure!(!text(object, "nar_hash")?.is_empty(), "missing NAR hash");
        number(object, "nar_size")?;
        for reference in array(object, "references")? {
            artifact::validate_store_path(reference.as_str().context("invalid reference")?)?;
        }
        ensure!(
            objects.insert(path, object.clone()).is_none(),
            "duplicate artifact object"
        );
    }
    ensure!(
        objects.contains_key(&text(manifest, "system")?),
        "artifact lacks its system"
    );
    for object in objects.values() {
        ensure!(
            array(object, "references")?
                .iter()
                .all(|r| r.as_str().is_some_and(|r| objects.contains_key(r))),
            "artifact closure is incomplete"
        );
    }
    Ok(objects)
}

fn receive_members(
    input: &mut dyn BufRead,
    staging: &Path,
    allowed: Option<&BTreeSet<String>>,
    descriptor: Option<&Value>,
    payload_limit: Option<u64>,
) -> Result<(Value, BTreeMap<String, Fragment>)> {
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
            manifest = Some(serde_json::from_slice(&bytes)?);
            continue;
        }
        let basename = if name == "root.sparse" {
            ensure!(
                size <= descriptor
                    .map(|v| number(v, "payload_bytes"))
                    .transpose()?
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

fn validate_payload(
    manifest: &Value,
    fragments: &BTreeMap<String, Fragment>,
    domain: &str,
    reused: &BTreeMap<String, Value>,
    root_reused: bool,
) -> Result<BTreeMap<String, Value>> {
    let objects = objects(manifest, domain, false)?;
    let mut expected = BTreeSet::new();
    for (path, object) in &objects {
        if let Some(old) = reused.get(path) {
            ensure!(
                old["tree_hash"] == object["tree_hash"],
                "existing object hash mismatch"
            );
            continue;
        }
        let member = text(object, "fragment")?;
        expected.insert(member.clone());
        let fragment = fragments
            .get(&member)
            .context("artifact fragment missing")?;
        ensure!(
            object["fragment_size"] == fragment.size
                && object["fragment_sha256"] == fragment.sha256,
            "artifact fragment checksum mismatch"
        );
        ensure!(
            fragment
                .identity
                .as_ref()
                .context("missing validated tree")?
                .tree_hash
                == text(object, "tree_hash")?,
            "artifact tree checksum mismatch"
        );
    }
    if !manifest["root_artifact"].is_null() && !root_reused {
        expected.insert("root.sparse".into());
        let fragment = fragments
            .get("root.sparse")
            .context("missing root payload")?;
        ensure!(
            manifest["root_artifact"]["payload_bytes"] == fragment.size
                && manifest["root_artifact"]["sha256"] == fragment.sha256,
            "root payload checksum mismatch"
        );
    }
    ensure!(
        expected == fragments.keys().cloned().collect(),
        "artifact has unlisted fragments"
    );
    Ok(objects)
}

/// Required candidate coordinates from a probe or full inventory; transfer metrics remain separate.
#[derive(Deserialize)]
struct CandidateOffer {
    // Exact consuming guest from the incoming protocol message.
    domain: GuestName,
    // Exact built guest system.
    system: StorePath,
    // Original closure descriptor, including valid prepared child paths.
    closure_source: StoreArtifact,
    // Original root image source.
    root_source: StoreFile,
    // Paired boot kernel.
    kernel_name: String,
    // Submitted current source revision, independent of retained-generation provenance.
    source_revision: GitRevision,
    // Submitted dependency identity.
    lock_hash: LockHash,
    // A probe omits the root descriptor; full inventory must match it.
    #[serde(default)]
    root_artifact: Option<root::Descriptor>,
}

fn candidate(inventory: &Value, identity: Option<&ExpectedAdmission>) -> Result<()> {
    if let Some(expected) = identity {
        let offer: CandidateOffer = serde_json::from_value(inventory.clone())?;
        expected.root_artifact.validate()?;
        ensure!(
            offer.domain == expected.domain
                && offer.system == expected.system
                && offer.closure_source == expected.closure_source
                && offer.root_source == expected.root_source
                && offer.kernel_name == expected.kernel_name
                && offer.source_revision == expected.source_revision
                && offer.lock_hash == expected.lock_hash
                && offer.root_artifact.as_ref() == Some(&expected.root_artifact),
            "artifact differs from prepared candidate"
        );
    }
    Ok(())
}

/// Bind the ordinary missing-object protocol to one protected build preparation.
fn build_candidate(
    inventory: &Value,
    expected: &airlock_nix_core::build_cache::Request,
) -> Result<()> {
    use airlock_nix_core::build_cache::DOMAIN;
    ensure!(
        inventory["schema"] == INCREMENTAL_SCHEMA
            && inventory["domain"] == DOMAIN
            && inventory["system"] == expected.derivation.as_str()
            && inventory["closure_source"] == expected.derivation.as_str()
            && inventory["root_source"] == ""
            && inventory["root_artifact"].is_null()
            && inventory["kernel_name"] == ""
            && inventory["source_revision"] == expected.revision.as_str()
            && inventory["lock_hash"] == expected.lock_hash.as_str(),
        "artifact differs from prepared build publication"
    );
    let objects = objects(inventory, DOMAIN, true)?;
    ensure!(
        objects.len() == expected.paths.len(),
        "build object inventory changed"
    );
    for (path, object) in &objects {
        let path: StorePath = path.parse()?;
        ensure!(
            expected.paths.get(&path) == Some(&number(object, "nar_size")?),
            "build object metadata changed"
        );
    }
    let registration = inventory["build_registration"]
        .as_str()
        .context("missing build registration")?;
    expected.check_registration(registration)?;
    builder::verify_registration(registration, &objects)?;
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

fn reuse(
    root: &Path,
    probe: &OfferedSource<'_>,
    domain: &str,
    approved_by: &str,
) -> Result<Option<Value>> {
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
        let manifest: Value = read(&path)?;
        if !records::committed(root, &manifest)?
            || manifest["domain"] != namespace
            || manifest["system"] != probe.system.as_str()
            || manifest["store"]["source"] != probe.closure_source.as_ref()
            || manifest["root"]["source"] != probe.root_source.as_ref()
            || manifest["kernel"]["name"] != probe.kernel_name.as_ref()
            || manifest["provenance"]["source_revision"] != probe.source_revision.as_ref()
            || manifest["provenance"]["lock_hash"] != probe.lock_hash.as_str()
            || manifest["approval"]
                != json!({"approved_by":approved_by,"source":probe.closure_source,"transport":"qrexec"})
            || manifest["verification"]["status"] != "passed"
            || manifest["retention"]["retain"] != true
        {
            continue;
        }
        views::attachment_map(root, &manifest["store"])?;
        let paths: Vec<String> = serde_json::from_value(manifest["store"]["paths"].clone())?;
        for path in &paths {
            ensure!(
                segments::reusable(root, path)?.is_some(),
                "retained guest object missing"
            );
        }
        let image = records::root_image(root, &manifest)?;
        let mut result = json!({
            "schema": "airlock.closure-store.admission.v1",
            "status": "passed",
            "transport": "qrexec",
            "domain": domain,
            "generation": manifest["generation"],
            "previous_generation": manifest["previous_generation"],
            "current_generation": records::current(root,&namespace)?,
            "activated": false,
            "retained": true,
            "manifest": path,
            "system": manifest["system"],
            "root_source": probe.root_source,
            "kernel_name": probe.kernel_name,
            "closure_hash": manifest["store"]["closure_hash"],
            "objects_total": paths.len(),
            "objects_reused": paths.len(),
            "objects_admitted": 0,
            "objects_transferred": 0,
            "payload_bytes_transferred": 0,
            "root_artifact": manifest["root"]["artifact"],
            "root_reused": image.is_some(),
            "root_payload_bytes_transferred": 0,
            "root_logical_bytes": manifest["root"]["artifact"]["logical_bytes"],
            "source_revision": manifest["provenance"]["source_revision"],
            "lock_hash": manifest["provenance"]["lock_hash"],
            "generation_reused": true,
        });
        if let Some(image) = image {
            result["root_allocated_bytes"] = json!(fs::metadata(image)?.blocks() * 512);
        }
        return Ok(Some(result));
    }
    Ok(None)
}

fn admit(
    root: &Path,
    manifest: &Value,
    fragments: &BTreeMap<String, Fragment>,
    domain: &str,
    approved_by: &str,
    reused: &BTreeMap<String, Value>,
    root_reused: bool,
) -> Result<Value> {
    let validation_start = std::time::Instant::now();
    let objects = progress::phase("validating_manifest", || {
        validate_payload(manifest, fragments, domain, reused, root_reused)
    })?;
    let validation_seconds = validation_start.elapsed().as_secs_f64();
    let descriptor: Option<root::Descriptor> =
        serde_json::from_value(manifest["root_artifact"].clone())?;
    let root_image = if let Some(descriptor) = &descriptor {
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
    let source = OfferedSource::deserialize(manifest)?;
    if let Some(mut receipt) = reuse(root, &source, domain, approved_by)? {
        let old: Value = read(Path::new(&text(&receipt, "manifest")?))?;
        let paths: Vec<_> = objects.keys().cloned().collect();
        let matching_objects = objects.iter().all(|(path, object)| {
            segments::reusable(root, path).is_ok_and(|saved| {
                saved.is_some_and(|saved| saved["tree_hash"] == object["tree_hash"])
            })
        });
        let matching_registration = manifest
            .get("build_registration")
            .and_then(Value::as_str)
            .is_none_or(|incoming| {
                Path::new(receipt["manifest"].as_str().unwrap_or(""))
                    .parent()
                    .is_some_and(|directory| {
                        fs::read_to_string(directory.join("registration"))
                            .is_ok_and(|saved| saved == incoming)
                    })
            });
        if matching_registration
            && receipt["source_revision"] == manifest["source_revision"]
            && receipt["lock_hash"] == manifest["lock_hash"]
            && receipt["root_artifact"] == manifest["root_artifact"]
            && old["store"]["paths"] == json!(paths)
            && matching_objects
        {
            receipt["objects_transferred"] = json!(
                fragments
                    .keys()
                    .filter(|name| name.as_str() != "root.sparse")
                    .count()
            );
            receipt["payload_bytes_transferred"] = json!(
                fragments
                    .iter()
                    .filter(|(name, _)| name.as_str() != "root.sparse")
                    .map(|(_, fragment)| fragment.size)
                    .sum::<u64>()
            );
            receipt["root_reused"] = json!(root_reused);
            receipt["root_payload_bytes_transferred"] = json!(
                fragments
                    .get("root.sparse")
                    .map_or(0, |fragment| fragment.size)
            );
            receipt["timings"] = json!({});
            return Ok(receipt);
        }
    }
    let namespace = super::runtime_namespace(domain);
    let generation = records::next(root, &namespace)?;
    let previous = records::current(root, &namespace)?;
    let system = text(manifest, "system")?;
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
    let publish = (|| -> Result<Value> {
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
                .get(&text(object, "fragment")?)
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
                    existing["tree_hash"] == object["tree_hash"],
                    "existing object hash mismatch"
                );
                reused_count += 1;
            }
            failpoint("artifact-after-object-import")?;
        }
        let paths: Vec<_> = objects.keys().cloned().collect();
        let closure = closure_hash(
            &paths,
            &system,
            &text(manifest, "root_source")?,
            &text(manifest, "kernel_name")?,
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
            "source": manifest["closure_source"],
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
        let details = json!({
            "previous_generation": previous,
            "created_at": now(),
            "approval": {"approved_by":approved_by,"source":manifest["closure_source"],"transport":"qrexec"},
            "provenance": {"source_revision":manifest["source_revision"],"lock_hash":manifest["lock_hash"],"artifact_schema":manifest["schema"]},
            "root": {"source":manifest["root_source"],"artifact":descriptor},
            "kernel": {"name":manifest["kernel_name"]},
            "verification": {"mode":"transferred-artifact","status":"passed","verified_objects":paths.len()},
        });
        let mut generation_manifest = GenerationManifest::prepared(
            &namespace,
            generation,
            &tx,
            system.parse()?,
            serde_json::from_value(store)?,
            Retention::new(true),
            serde_json::from_value(details)?,
        )?;
        if let Some(registration) = manifest.get("build_registration").and_then(Value::as_str) {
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
        let package_fragments: Vec<_> = fragments
            .iter()
            .filter(|(name, _)| name.as_str() != "root.sparse")
            .collect();
        let mut result = json!({
            "schema": "airlock.closure-store.admission.v1",
            "status": "passed",
            "transport": "qrexec",
            "domain": domain,
            "generation": generation,
            "previous_generation": previous,
            "current_generation": previous,
            "activated": false,
            "retained": true,
            "manifest": path,
            "system": system,
            "root_source": manifest["root_source"],
            "kernel_name": manifest["kernel_name"],
            "closure_hash": closure,
            "objects_total": paths.len(),
            "objects_admitted": admitted,
            "objects_reused": reused_count,
            "objects_transferred": package_fragments.len(),
            "payload_bytes_transferred": package_fragments.iter().map(|(_,f)|f.size).sum::<u64>(),
            "root_artifact": descriptor,
            "root_reused": root_reused,
            "root_payload_bytes_transferred": fragments.get("root.sparse").map_or(0,|f|f.size),
            "root_logical_bytes": manifest["root_artifact"]["logical_bytes"],
            "timings": {"manifest_validation_seconds":validation_seconds},
            "source_revision": manifest["source_revision"],
            "lock_hash": manifest["lock_hash"],
        });
        if let Some(image) = &root_image {
            result["root_allocated_bytes"] = json!(fs::metadata(image)?.blocks() * 512);
        }
        Ok(result)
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
) -> Result<Value> {
    let (identity, build) = match expectation {
        Expectation::Guest(identity) => (identity, None),
        Expectation::Build(request) => (None, Some(request)),
    };
    component(domain)?;
    ensure_pool(pool)?;
    let _lock = PoolLock::acquire(&pool.join("admission.lock"))?;
    let mut inventory: Option<Value> = if incremental {
        Some(read_message(input)?)
    } else {
        None
    };
    if let Some(expected) = build {
        build_candidate(
            inventory
                .as_ref()
                .context("build publication requires negotiation")?,
            expected,
        )?;
    } else {
        ensure!(
            inventory
                .as_ref()
                .is_none_or(|value| value.get("build_registration").is_none()),
            "build registration requires protected build admission"
        );
    }
    if inventory
        .as_ref()
        .map(Header::deserialize)
        .transpose()?
        .is_some_and(|header| header.schema == Schema::Probe)
    {
        let probe = Probe::deserialize(inventory.take().context("missing probe")?)?;
        check_probe(&probe.source, identity, domain)?;
        if let Some(receipt) = reuse(pool, &probe.source, domain, approved_by)? {
            if let Some(identity) = identity {
                ensure!(
                    serde_json::from_value::<Option<root::Descriptor>>(
                        receipt["root_artifact"].clone()
                    )?
                    .as_ref()
                        == Some(&identity.root_artifact),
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
        inventory = Some(read_message(input)?);
    }
    let mut reused = BTreeMap::new();
    let mut allowed = None;
    let mut root_reused = false;
    if let Some(inventory) = &inventory {
        ensure!(
            inventory["schema"] == INCREMENTAL_SCHEMA,
            "unsupported incremental inventory"
        );
        candidate(inventory, identity)?;
        let objects = objects(inventory, domain, true)?;
        for (path, object) in &objects {
            if let Some(existing) = segments::reusable(pool, path)? {
                if let Some(hash) = object.get("tree_hash") {
                    ensure!(
                        existing["tree_hash"] == *hash,
                        "existing object hash mismatch"
                    );
                }
                reused.insert(path.clone(), existing);
            }
        }
        let descriptor: Option<root::Descriptor> =
            serde_json::from_value(inventory["root_artifact"].clone())?;
        if let Some(descriptor) = &descriptor {
            root_reused = root::reusable(pool, descriptor)?.is_some();
        }
        let mut requested: BTreeSet<String> = objects
            .iter()
            .filter(|(path, _)| !reused.contains_key(*path))
            .map(|(_, object)| text(object, "fragment"))
            .collect::<Result<_>>()?;
        if descriptor.is_some() && !root_reused {
            let bytes = number(&inventory["root_artifact"], "payload_bytes")?;
            let available = rustix::fs::statvfs(pool)?;
            let needed = bytes
                .checked_mul(2)
                .and_then(|bytes| bytes.checked_add(64 * 1024 * 1024))
                .context("root admission space overflow")?;
            ensure!(
                available.f_bavail.saturating_mul(available.f_frsize) >= needed,
                "insufficient pool space for root artifact admission"
            );
            requested.insert("root.sparse".into());
        }
        let missing = objects
            .keys()
            .filter(|path| !reused.contains_key(*path))
            .map(|path| Ok(path.parse()?))
            .collect::<Result<_>>()?;
        let reused_tree_hashes = reused
            .iter()
            .map(|(path, value)| Ok((path.parse()?, text(value, "tree_hash")?.parse()?)))
            .collect::<Result<_>>()?;
        write_message(
            output,
            &MissingObjects {
                schema: Schema::Request,
                missing,
                missing_root: descriptor.is_some() && !root_reused,
                reused_tree_hashes,
            },
        )?;
        allowed = Some(requested);
    }
    let temporary = tempfile::tempdir_in(pool.join("tmp"))?;
    let descriptor = inventory
        .as_ref()
        .map(|i| &i["root_artifact"])
        .filter(|v| !v.is_null());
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
        let mut comparable = manifest.clone();
        let old = objects(inventory, domain, true)?;
        for object in comparable["objects"]
            .as_array_mut()
            .context("missing objects")?
        {
            let path = text(object, "path")?;
            let fields = object.as_object_mut().context("invalid object")?;
            fields.remove("fragment_size");
            fields.remove("fragment_sha256");
            if old
                .get(&path)
                .is_none_or(|value| value.get("tree_hash").is_none())
            {
                fields.remove("tree_hash");
            }
        }
        ensure!(
            comparable == *inventory,
            "artifact differs from negotiated inventory"
        );
    } else {
        ensure!(
            manifest["schema"] == FULL_SCHEMA,
            "incremental artifacts require negotiation"
        );
    }
    // The exact negotiated inventory (including registration) was checked above;
    // only validated fragment hashes/sizes may be added to the final manifest.
    ensure!(
        build.is_some() || manifest.get("build_registration").is_none(),
        "build registration requires protected build admission"
    );
    let admission_start = std::time::Instant::now();
    let mut receipt = progress::phase("admitting_artifacts", || {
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
    receipt["timings"]["receive_seconds"] = json!(receive_seconds);
    receipt["timings"]["admission_seconds"] = json!(admission_start.elapsed().as_secs_f64());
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
