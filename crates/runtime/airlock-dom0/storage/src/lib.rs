//! A storage generation is a read-only view of a host or guest's Nix store files.
//! Running and retained generations keep shared data alive until it can be reclaimed.
//! The coordinator supplies deployment decisions; this boundary owns storage
//! operations, image preparation and early boot through one native implementation.
//! Loaded generations, guest installation receipts and resolved roots cross internal
//! boundaries as distinct records. JSON is decoded at ingress and encoded at CLI
//! egress; diagnostic extensions do not supply identity or daemon-restoration decisions.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

use airlock_deployment_core::retention::{Candidate, Pin};
use airlock_dom0_state as state;
use airlock_machine_core::model::{self, GenerationId};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use std::path::{Path, PathBuf};

pub mod storage_plugin;

pub mod applications;

pub mod worker;
pub mod xen;

mod hermit;

pub use hermit::verify as verify_hermit;

mod account;

mod cli;

mod response;

mod host_receipt;

pub use airlock_machine_core::host_store::HostReceipt;
pub use host_receipt::HostReceiptExt;

pub use host::ValidatedHost;

pub use response::{
    AdmissionReceipt, GenerationMatch, GenerationMatchOutcome, GenerationMatchSchema, ResolvedRoot,
};

mod domain;

mod qubes_inspect;

mod qubes_volume;

mod domain_cli;

mod admission;

mod artifacts;

mod artifact_cli;

mod pool_cli;

mod builder;

mod build_cache;

pub use build_cache::{
    ReleasedBuildCache, completed as completed_build_cache, release as release_build_cache,
};

mod builder_cli;

mod database;

mod host;

mod host_cli;

mod host_boot;

mod boot_artifacts;

pub mod boot_cache;

mod presentation;

mod host_machine;
pub use host_machine::PublishedHostBinding;

mod host_install;

mod prepared;

mod image_evidence;

pub use image_evidence::{VerifiedImageReport, VerifiedImageSeed};

mod progress;

mod image_cli;

mod image_cache;

pub mod handoff;

mod exec;

mod fs;
pub use fs::{copy_record, mkdir_all, replace_record};

mod generations;

mod maintenance;
pub use maintenance::CollectionReport;

mod protection;

mod tracing;

mod physical;

mod relocation;

mod segment_retirement;

mod logical_retirement;

mod runtime;

mod mounts;

mod root;

mod segments;

mod records;

mod views;

#[cfg(feature = "live-store-lab")]
pub use views::increment;

pub use airlock_deployment_core::attachment::runtime_namespace;

pub use cli::{Command, DaemonAction, DaemonCommand, execute};

/// Completed storage step reported to the build publication journal.
pub enum BuildPublicationObservation<'a> {
    /// Reviewed build artifact was admitted to the pool.
    Admission(&'a AdmissionReceipt),
    /// Controller builder successor was published.
    Controller(&'a airlock_nix_core::build_cache::BuilderDescriptor),
    /// Assistant builder successor was published.
    Assistant(&'a airlock_nix_core::build_cache::BuilderDescriptor),
}

/// Receive only missing canonical pool objects, then reuse the existing additive builder publisher.
/// The checked gate is borrowed throughout receipt and publication, never reconstructed from JSON.
/// Open the deadline-bound input only after checking the durable authorization.
pub fn receive_build_cache<R: std::io::BufRead>(
    input: impl FnOnce() -> Result<R>,
    request: &airlock_nix_core::build_cache::Request,
    gate: &airlock_deployment_core::publication::Publication,
    attempt: &str,
    binding: &str,
    mut saved: impl FnMut(BuildPublicationObservation<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<(
    AdmissionReceipt,
    airlock_nix_core::build_cache::BuilderViews,
)> {
    let root = std::path::Path::new(host::POOL);
    ensure!(
        gate.executing(attempt, binding),
        "build admission lacks durable authorization"
    );
    let admission = artifacts::receive(
        &mut input()?,
        &mut std::io::stdout().lock(),
        root,
        airlock_nix_core::build_cache::DOMAIN,
        "sys-ctrl",
        true,
        artifacts::Expectation::Build(request),
    )?;
    saved(BuildPublicationObservation::Admission(&admission))?;
    let manifest = &admission.manifest;
    fs::pool_path(root, manifest)?;
    let registration = std::fs::read_to_string(
        manifest
            .parent()
            .context("missing admission directory")?
            .join("registration"),
    )?;
    request.check_registration(&registration)?;
    let views = publish_build_cache(&registration, gate, attempt, binding, saved)?;
    Ok((admission, views))
}

/// Emit the same bounded duplex error used by ordinary artifact admission.
pub fn report_build_error(error: &anyhow::Error) {
    artifacts::report_error(&mut std::io::stdout().lock(), error);
}

/// Publish independently complete builder successors; existing attachments retain their old pins.
/// The caller holds machine exclusion and an acknowledged, source-bound execution gate.
fn publish_build_cache(
    registration: &str,
    gate: &airlock_deployment_core::publication::Publication,
    attempt: &str,
    binding: &str,
    mut saved: impl FnMut(BuildPublicationObservation<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<airlock_nix_core::build_cache::BuilderViews> {
    let root = std::path::Path::new(host::POOL);
    fs::ensure_pool(root)?;
    let _lock = fs::PoolLock::acquire(&root.join("admission.lock"))?;
    ensure!(
        gate.executing(attempt, binding),
        "build publication lacks its durable execution gate"
    );
    let publish = |role, seed| {
        ensure!(
            gate.executing(attempt, binding),
            "build publication binding changed"
        );
        let view = builder::refresh(root, role, registration, true, seed, None)?;
        // Each descriptor points only to an already committed, pinned, reference-complete
        // generation. A second-role failure leaves the first valid and retryable.
        anyhow::Ok(view)
    };
    let controller = publish("sys-ctrl", None)?;
    saved(BuildPublicationObservation::Controller(&controller))?;
    let assistant = publish("usr-assistant", Some("sys-ctrl"))?;
    saved(BuildPublicationObservation::Assistant(&assistant))?;
    Ok(airlock_nix_core::build_cache::BuilderViews {
        controller,
        assistant,
    })
}

/// Read optional retained metadata for deciding whether to release a generation.
/// A missing record means storage has already reclaimed that generation.
pub fn retention_candidate(
    domain: &GuestName,
    generation: GenerationId,
) -> Result<Option<(Candidate, Pin)>> {
    let pool = Path::new("/var/lib/airlock/closure-store");
    let namespace = runtime_namespace(domain.as_str());
    let path = records::manifest_path(pool, &namespace, generation.get())?;
    let manifest: Option<records::manifest::GenerationManifest> = crate::state::optional(&path)?;
    let Some(manifest) = manifest else {
        return Ok(None);
    };
    ensure!(
        manifest.domain == namespace && manifest.generation == generation,
        "retention generation record identity differs"
    );
    Ok(Some(manifest.retention_candidate()?))
}

/// Locate retained root bytes and their descriptor for a generation's boot-cache check.
/// Builder-only generations have no root artifact and return an empty list.
pub fn retained_root_files(manifest: &Path, pool_root: Option<&str>) -> Result<Vec<PathBuf>> {
    let manifest: records::manifest::GenerationManifest = crate::state::read(manifest)?;
    let Some(artifact) = manifest
        .details
        .root
        .and_then(|root| root.artifact.flatten())
    else {
        return Ok(Vec::new());
    };
    artifact.validate()?;

    let directory = Path::new(pool_root.context("missing closure pool root")?)
        .join("root-artifacts")
        .join(artifact.sha256);
    Ok(["root.img", "artifact.json"]
        .iter()
        .map(|name| directory.join(name))
        .collect())
}

/// A duplex helper has already owned the response stream and exited unsuccessfully.
/// Its protocol error must not be followed by a second coordinator JSON reply.
#[derive(Debug)]
pub struct ProtocolFailed;

impl std::fmt::Display for ProtocolFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("artifact protocol helper failed")
    }
}

impl std::error::Error for ProtocolFailed {}

/// Execute a storage plugin operation using the same validation and engine as the CLI.
pub fn storage_request(request: &[u8]) -> Result<String> {
    qubes_inspect::execute(request)
}

/// Decode the isolated worker's serialized storage declarations without granting installation permission.
#[cfg(feature = "qubes")]
pub fn storage_objects_request(request: &[u8]) -> Result<airlock_qubes::storage::Request> {
    domain::objects_request(request)
}

/// Supply the installed locked-observation and post-installation checks to upstream Qubes adapters.
#[cfg(feature = "qubes")]
pub fn storage_objects_policy() -> impl airlock_qubes::storage::Policy {
    domain::ObjectsPolicy
}
