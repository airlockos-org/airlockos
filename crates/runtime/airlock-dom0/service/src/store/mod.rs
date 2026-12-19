//! A storage generation is a read-only view of a host or guest's Nix store files.
//! Running and retained generations keep shared data alive until it can be reclaimed.
//! The coordinator supplies deployment decisions; this boundary owns storage
//! operations, image preparation and early boot through one native implementation.
//! Loaded generations, guest installation receipts and resolved roots cross internal
//! boundaries as distinct records. JSON is decoded at ingress and encoded at CLI
//! egress; diagnostic extensions do not supply identity or daemon-restoration decisions.

mod account;

mod cli;

mod response;

mod host_receipt;

pub(crate) use airlock_machine_core::host_store::HostReceipt;
pub(crate) use host_receipt::HostReceiptExt;

pub use host::ValidatedHost;

pub(crate) use response::{
    AdmissionReceipt, GenerationMatch, GenerationMatchOutcome, GenerationMatchSchema, ResolvedRoot,
};

mod domain;

pub(crate) mod qubes_inspect;

pub(crate) mod qubes_volume;

mod domain_cli;

mod artifacts;

mod artifact_cli;

mod pool_cli;

mod builder;

mod build_cache;

pub(crate) use build_cache::{
    ReleasedBuildCache, completed as completed_build_cache, release as release_build_cache,
};

mod builder_cli;

mod database;

mod host;

mod host_cli;

mod host_boot;

mod boot_artifacts;

pub(crate) mod boot_cache;

mod presentation;

mod host_machine;
pub(crate) use host_machine::PublishedHostBinding;

mod host_install;

mod prepared;

mod image_evidence;

pub use image_evidence::{VerifiedImageReport, VerifiedImageSeed};

mod progress;

mod image_cli;

mod image_cache;

pub(crate) mod handoff;

mod fs;
pub(crate) use fs::{copy_record, mkdir_all, replace_record};

mod generations;

mod maintenance;
pub(crate) use maintenance::CollectionReport;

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

pub(crate) use airlock_deployment_core::attachment::runtime_namespace;

pub(crate) use cli::{Command, execute};

/// Completed storage step reported to the build publication journal.
pub(crate) enum BuildPublicationObservation<'a> {
    /// Reviewed build artifact was admitted to the pool.
    Admission(&'a AdmissionReceipt),
    /// Controller builder successor was published.
    Controller(&'a airlock_nix_core::build_cache::BuilderDescriptor),
    /// Assistant builder successor was published.
    Assistant(&'a airlock_nix_core::build_cache::BuilderDescriptor),
}

/// Receive only missing canonical pool objects, then reuse the existing additive builder publisher.
/// The checked gate is borrowed throughout receipt and publication, never reconstructed from JSON.
pub(crate) fn receive_build_cache(
    request: &airlock_nix_core::build_cache::Request,
    gate: &airlock_deployment_core::publication::Publication,
    attempt: &str,
    binding: &str,
    mut saved: impl FnMut(BuildPublicationObservation<'_>) -> anyhow::Result<()>,
) -> anyhow::Result<(
    AdmissionReceipt,
    airlock_nix_core::build_cache::BuilderViews,
)> {
    use anyhow::{Context, ensure};
    let root = std::path::Path::new(host::POOL);
    ensure!(
        gate.executing(attempt, binding),
        "build admission lacks durable authorization"
    );
    let admission = artifacts::receive(
        &mut crate::rpc::publication_input()?,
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
pub(crate) fn report_build_error(error: &anyhow::Error) {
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
    use anyhow::ensure;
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
        let view = host::refresh_builder(root, role, registration, true, seed, None)?;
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

use crate::{
    model::{Backend, GenerationId, StorePath},
    process::Runner,
};
use airlock_deployment_core::retention::{Candidate, Pin};
use airlock_nix_core::identity::GuestName;
use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    time::Duration,
};

/// Encode every immutable reference for the private, locked storage receiver.
fn protection_arguments(
    references: &[airlock_deployment_core::retention::Protection],
) -> Vec<String> {
    use airlock_deployment_core::retention::Protection;
    let mut args = Vec::new();
    for reference in references {
        match reference {
            Protection::Exact(g) => {
                args.push("--protect-generation".into());
                args.push(format!(
                    "{domain}:{number}",
                    domain = g.domain,
                    number = g.number
                ));
            }
            Protection::System { domain, system } => {
                args.push("--protect-system".into());
                args.push(format!("{domain}:{system}"));
            }
        }
    }
    args
}

/// Cold host publication can materialize both the host closure and retained builder views.
pub(crate) const HOST_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(1800);

/// Storage operations using the coordinator's existing bounded process runner.
/// This shares transaction logging and process cleanup without another service.
pub(crate) struct Store<'a> {
    // The current transaction's runner retains command evidence and owns children.
    runner: &'a Runner,
}

impl<'a> Store<'a> {
    /// Borrow a runner without opening the storage pool or changing state.
    pub(crate) fn new(runner: &'a Runner) -> Self {
        Self { runner }
    }

    fn pool<T: DeserializeOwned>(&self, args: &[&str]) -> Result<T> {
        self.json("pool", args, Duration::from_secs(60))
    }

    fn service(&self) -> Result<String> {
        match std::env::var("AIRLOCK_DOM0_SERVICE") {
            Ok(service) => Ok(service),
            Err(_) => Ok(std::env::current_exe()?
                .to_str()
                .context("invalid service path")?
                .to_owned()),
        }
    }

    fn call(&self, subsystem: &str, args: &[&str], timeout: Duration) -> Result<String> {
        if subsystem == "host" && args.first() != Some(&"validate") {
            self.runner.require_separate_host_policy()?;
        }
        let args = ["storage", subsystem]
            .into_iter()
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
        self.runner.run(&self.service()?, &args, timeout, &[])
    }

    fn json<T: DeserializeOwned>(
        &self,
        subsystem: &str,
        args: &[&str],
        timeout: Duration,
    ) -> Result<T> {
        let output = self.call(subsystem, args, timeout)?;
        Ok(airlock_nix_core::state::parse_json(
            output.as_bytes(),
            Path::new("<storage-response>"),
        )?)
    }

    /// Read optional retained metadata for deciding whether to release a generation.
    /// A missing record means storage has already reclaimed that generation.
    pub(crate) fn retention_candidate(
        &self,
        domain: &GuestName,
        generation: GenerationId,
    ) -> Result<Option<(Candidate, Pin)>> {
        let pool = Path::new("/var/lib/airlock/closure-store");
        let namespace = runtime_namespace(domain.as_str());
        let path = records::manifest_path(pool, &namespace, generation.get())?;
        let manifest: Option<records::manifest::GenerationManifest> =
            crate::state::optional(&path)?;
        let Some(manifest) = manifest else {
            return Ok(None);
        };
        ensure!(
            manifest.domain == namespace && manifest.generation == generation,
            "retention generation record identity differs"
        );
        Ok(Some(manifest.retention_candidate()?))
    }

    /// Locate the image's boot generation map when no deployment has selected one.
    pub(crate) fn image_staged(&self) -> Result<Option<PathBuf>> {
        let path = PathBuf::from("/var/lib/airlock/host-store/boot-staged.json");
        Ok(if path.try_exists()? { Some(path) } else { None })
    }

    /// Locate retained root bytes and their descriptor for a generation's boot-cache check.
    /// Builder-only generations have no root artifact and return an empty list.
    pub(crate) fn retained_root_files(
        &self,
        manifest: &Path,
        pool_root: Option<&str>,
    ) -> Result<Vec<PathBuf>> {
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

    /// Describe an exact committed guest generation without selecting it.
    pub(crate) fn describe(
        &self,
        domain: &GuestName,
        generation: GenerationId,
    ) -> Result<crate::model::GenerationInfo> {
        self.pool(&[
            "describe-generation",
            "--domain",
            &runtime_namespace(domain.as_str()),
            "--generation",
            &generation.to_string(),
        ])
    }

    /// Read the primary account from the admitted guest system while its pool placement is locked.
    pub(crate) fn guest_account(
        &self,
        domain: &GuestName,
        generation: GenerationId,
        system: &StorePath,
    ) -> Result<String> {
        self.pool(&[
            "guest-account",
            "--domain",
            &runtime_namespace(domain.as_str()),
            "--generation",
            &generation.to_string(),
            "--system",
            system.as_str(),
        ])
    }

    /// Find a retained generation matching every supplied guest artifact identity.
    pub(crate) fn find(
        &self,
        domain: &GuestName,
        backend: &Backend,
        approved_by: &str,
    ) -> Result<GenerationMatch> {
        self.pool(&[
            "find-generation",
            "--domain",
            &runtime_namespace(domain.as_str()),
            "--system",
            backend.system.source.as_str(),
            "--closure-source",
            backend.nixos()?.store.source.as_str(),
            "--root-source",
            backend.nixos()?.root.source.as_str(),
            "--kernel-name",
            &backend.nixos()?.kernel.name,
            "--view-backend",
            &backend.nixos()?.store.view_backend,
            "--approved-by",
            approved_by,
        ])
    }

    /// Retire a guest generation after storage checks its running references.
    pub(crate) fn retire_generation(
        &self,
        domain: &GuestName,
        generation: GenerationId,
    ) -> Result<()> {
        self.call(
            "pool",
            &[
                "retire-generation",
                "--domain",
                &runtime_namespace(domain.as_str()),
                "--generation",
                &generation.to_string(),
            ],
            Duration::from_secs(60),
        )?;
        Ok(())
    }

    /// Release only the exact automatic pin accepted by the complete protection decision.
    pub(crate) fn release_retention(
        &self,
        request: &airlock_deployment_core::retention::ReleaseRequest<'_>,
    ) -> Result<()> {
        let mut args = vec![
            "release-automatic".to_owned(),
            "--pool-root".into(),
            "/var/lib/airlock/closure-store".into(),
            "--domain".into(),
            request.domain().into(),
            "--generation".into(),
            request.generation().to_string(),
        ];
        args.extend(protection_arguments(request.references()));
        self.call(
            "pool",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            Duration::from_secs(60),
        )?;
        Ok(())
    }

    /// Transport every protection to the receiver, which rechecks its own live references under lock.
    pub(crate) fn collect_protected(
        &self,
        protected: &airlock_deployment_core::retention::inventory::ProtectionInventory,
    ) -> Result<CollectionReport> {
        let mut args = vec![
            "gc".to_owned(),
            "--pool-root".into(),
            "/var/lib/airlock/closure-store".into(),
            "--keep-generations".into(),
            "2".into(),
        ];
        args.extend(protection_arguments(protected.references()));
        self.json(
            "pool",
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            Duration::from_secs(3600),
        )
    }

    /// Publish and validate the host software view without selecting its boot entry.
    pub(crate) fn publish_host(&self, system: &StorePath) -> Result<HostReceipt> {
        self.json(
            "host",
            &["publish", system.as_str()],
            HOST_PUBLICATION_TIMEOUT,
        )
    }

    /// Verify the already published host view and return its recorded identity.
    pub(crate) fn validate_host(&self, system: &StorePath) -> Result<HostReceipt> {
        self.json(
            "host",
            &["validate", system.as_str()],
            Duration::from_secs(60),
        )
    }

    /// Install boot artifacts in the existing isolated host installation path.
    pub(crate) fn install_host_boot(&self, system: &StorePath) -> Result<()> {
        self.call(
            "host",
            &["install-boot", system.as_str()],
            Duration::from_secs(600),
        )?;
        Ok(())
    }

    /// Authenticate retained boot artifacts, optionally preserving the default entry.
    pub(crate) fn seal_host_boot(&self, keep_default: bool) -> Result<()> {
        let args: &[&str] = if keep_default {
            &["seal-boot", "--keep-default"]
        } else {
            &["seal-boot"]
        };
        self.call("host", args, Duration::from_secs(60))?;
        Ok(())
    }

    /// Retire a host view after storage verifies its remaining references.
    pub(crate) fn retire_host(&self, system: &StorePath) -> Result<()> {
        self.call(
            "host",
            &["retire", system.as_str()],
            Duration::from_secs(60),
        )?;
        Ok(())
    }

    /// Receive an inactive artifact constrained by an already authorized identity.
    /// The duplex protocol owns stdin/stdout, including its failure responses.
    pub(crate) fn receive(
        &self,
        domain: &GuestName,
        approved_by: &str,
        identity: &Path,
    ) -> Result<()> {
        self.runner.stream(
            &self.service()?,
            &[
                "storage".into(),
                "artifact".into(),
                "receive-incremental".into(),
                "--expected-domain".into(),
                domain.as_str().into(),
                "--approved-by".into(),
                approved_by.into(),
                "--expected-identity".into(),
                identity.as_os_str().into(),
            ],
            Duration::from_secs(3600),
        )
    }
}

/// Dispatch storage requests shared with the native Qubes extension module.
pub(crate) fn qubes_request(request: &[u8]) -> anyhow::Result<String> {
    qubes_inspect::execute(request)
}

/// Decode declarations at the isolated Qubes worker's input boundary.
#[cfg(feature = "qubes")]
pub(crate) use domain::objects_request;

/// Installed typed attachment policy, separate from the plugin callback protocol.
#[cfg(feature = "qubes")]
pub(crate) use domain::ObjectsPolicy;
