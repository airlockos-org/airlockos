//! Run storage subcommands under the coordinator's transaction log and process policy.

use crate::{
    model::{Backend, GenerationId, StorePath},
    process::Runner,
    store::{CollectionReport, GenerationMatch, HostReceipt, HostReceiptExt, runtime_namespace},
};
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

/// Cold host publication can materialize both the host closure and the shared builder base.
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
        // Only these private, fixed-shape observations can run within an activation.
        // Mutations during deployment consume their own checked requests instead.
        if !matches!(
            (subsystem, args.first().copied()),
            ("host", Some("validate"))
                | (
                    "pool",
                    Some("describe-generation" | "guest-account" | "find-generation")
                )
        ) {
            self.runner.require_local()?;
        }
        let args = ["storage", subsystem]
            .into_iter()
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
        self.runner
            .checked_output(&self.service()?, &args, timeout, &[])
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

    /// Locate the image's boot generation map when no deployment has selected one.
    pub(crate) fn image_staged(&self) -> Result<Option<PathBuf>> {
        let path = PathBuf::from("/var/lib/airlock/host-store/boot-staged.json");
        Ok(if path.try_exists()? { Some(path) } else { None })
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
    pub(crate) fn validate_host(
        &self,
        system: &StorePath,
        expected: &HostReceipt,
    ) -> Result<HostReceipt> {
        let actual: HostReceipt = self.json(
            "host",
            &["validate", system.as_str()],
            Duration::from_secs(60),
        )?;
        ensure!(
            &actual.system == system && expected.binding()? == actual.binding()?,
            "prepared host view differs from release"
        );
        Ok(actual)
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
    pub(crate) fn retire_host(&self, request: crate::coordinator::UnsharedHost<'_>) -> Result<()> {
        let system = request.system();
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
