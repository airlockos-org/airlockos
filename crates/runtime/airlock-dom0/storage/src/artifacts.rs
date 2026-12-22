//! Receive artifacts over a policy-controlled channel and publish inactive retained generations.
//! Negotiation pins reused extents until the validated manifest and its transaction commit.

use super::records::manifest::GenerationManifest;
use super::{builder, fs::*, pool_cli, records, root, segments, views};
use airlock_machine_core::model::{
    GenerationApproval, GenerationProvenance, VerificationEvidence, VerificationReport,
    guest_store_layout,
};
use airlock_nix_core::artifact::{
    self, MAX_MESSAGE,
    protocol::{
        Failure, Manifest, MissingObjects, Object, OfferedSource, ProbeMiss, Schema, SenderOffer,
    },
    read_message, write_message,
};
use airlock_nix_core::runtime::progress;
use airlock_nix_core::{
    admission::{
        AdmissionReceipt, AdmissionTransport, ArtifactTimings, ArtifactTraffic, CheckStatus,
        ExpectedAdmission, GenerationReceiptSchema,
    },
    configuration::CheckOutcome,
    identity::{GenerationId, GitRevision, TreeHash},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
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

/// Identities pinned by negotiation for as long as the admission lock is held.
#[derive(Default)]
struct Pins {
    // Exact object trees that must not be sent again.
    objects: BTreeMap<StorePath, TreeHash>,
    // The existing root was checked against the descriptor.
    root: bool,
}

mod negotiation;
mod publication;
mod retained;
mod staging;

use negotiation::Offer;
use retained::reuse;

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
    component(domain)?;
    ensure_pool(pool)?;
    let _lock = PoolLock::acquire(&pool.join("admission.lock"))?;
    let negotiated = match negotiation::negotiate(
        input,
        output,
        pool,
        domain,
        approved_by,
        incremental,
        &expectation,
    )? {
        Offer::Reuse(receipt) => return Ok(*receipt),
        Offer::Incremental(request) => Some(request),
        Offer::Full => None,
    };
    let temporary = tempfile::tempdir_in(pool.join("tmp"))?;
    let descriptor = negotiated
        .as_ref()
        .and_then(|request| request.inventory.identity.root_artifact.as_ref());
    let receive_start = std::time::Instant::now();
    let (manifest, fragments) = progress::phase("receiving_payload", || {
        staging::receive_members(
            input,
            temporary.path(),
            negotiated.as_ref().map(|request| &request.requested),
            descriptor,
            matches!(expectation, Expectation::Build(_))
                .then_some(airlock_nix_core::build_cache::MAX_BYTES),
        )
    })?;
    let receive_seconds = receive_start.elapsed().as_secs_f64();
    let pins = if let Some(request) = negotiated {
        ensure!(
            manifest.matches_inventory(&request.inventory),
            "artifact differs from negotiated inventory"
        );
        request.pins
    } else {
        ensure!(
            manifest.identity.schema == Schema::Full,
            "incremental artifacts require negotiation"
        );
        let Expectation::Guest(identity) = expectation else {
            anyhow::bail!("build publication requires negotiation")
        };
        negotiation::check_offer(&manifest, identity, domain)?;
        ensure!(
            manifest.identity.build_registration.is_none(),
            "build registration requires protected build admission"
        );
        Pins::default()
    };
    let admission_start = std::time::Instant::now();
    let (mut receipt, validation_seconds) =
        progress::phase("admitting_artifacts", || -> Result<_> {
            let validation_start = std::time::Instant::now();
            let checked = progress::phase("validating_manifest", || {
                publication::Checked::validate(&manifest, &fragments, domain, &pins)
            })?;
            let elapsed = validation_start.elapsed().as_secs_f64();
            let receipt = checked.admit(pool, approved_by)?;
            let validation = (receipt.generation_reused != Some(true)).then_some(elapsed);
            Ok((receipt, validation))
        })?;
    receipt.timings = Some(Some(ArtifactTimings {
        receive_seconds: Some(receive_seconds),
        admission_seconds: Some(admission_start.elapsed().as_secs_f64()),
        manifest_validation_seconds: validation_seconds,
        extensions: Default::default(),
    }));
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
