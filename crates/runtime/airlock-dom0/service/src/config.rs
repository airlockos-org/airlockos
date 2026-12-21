//! Configuration transport and administrative compatibility commands through existing Qubes services.

mod references;

mod io;
pub(crate) use io::Invocation;

mod archive;

mod candidate;

mod control;

mod build;

mod host;

mod apply;

mod inputs;

mod bootstrap;

mod assets;

mod status;

pub(crate) mod current;

mod policy_paths;

pub(crate) use policy_paths::managed_policy;

use anyhow::Result;
use clap::{Args, Subcommand};
use std::path::PathBuf;

/// Local configuration entry points; existing RPC policy remains responsible for caller admission.
#[derive(Args)]
pub(crate) struct Request {
    /// Selected configuration protocol operation.
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Refresh static Qubes policy links while preserving the Airlock-owned rule file.
    PolicyPaths {
        /// Immutable bootstrap policy directory selected at installation.
        #[arg(long, default_value = "/etc/qubes/policy.d")]
        static_dir: PathBuf,
        /// Runtime policy directory owned by dom0.
        #[arg(long, default_value = airlock_machine_core::services::policy_directory())]
        runtime_dir: PathBuf,
        /// Single managed policy filename preserved during refresh.
        #[arg(long, default_value = airlock_machine_core::services::policy_filename())]
        managed_file: String,
    },
    /// Observe configuration, durable records and Qubes state without granting control authority.
    Status,
    /// Check that the selected host generation is running after reboot.
    BootVerify,
    /// Install Qubes kernel/template assets through the existing upstream installers.
    BootstrapAssets {
        /// Optional cache-only transfer from the nested VM development tools.
        #[command(subcommand)]
        transfer: Option<assets::Transfer>,
    },
    /// Export the fixed configuration input set to staging and validator.
    ImportInputs,
    /// Initialize staging through the existing vault-current protocol.
    BootstrapCurrent,
    /// Apply the validated configuration through the existing staged administrative protocol.
    Apply(apply::Request),
    /// Apply the resolved host profile and explicitly declared service actions.
    Host {
        /// Resolved host contract selected by the existing apply pipeline.
        #[arg(long)]
        system: PathBuf,
    },
    /// Resolve only candidate-declared template, VM and host source descriptors.
    Resolve(build::Request),
    /// Dispatch one fixed configuration RPC operation under existing Qubes policy.
    Control {
        /// Selected read, validation, apply or administrative rollback operation.
        #[arg(value_enum)]
        operation: control::Action,
    },
    /// Validate a staged candidate through the offline validator and optionally archive it.
    Archive(archive::Request),
    /// Validate all concrete topology references before applying the candidate.
    References {
        /// Full evaluated topology supplied by the existing validator.
        #[arg(long)]
        topology: PathBuf,
        /// Structured observation report consumed by existing apply/archive results.
        #[arg(long)]
        output: PathBuf,
    },
}

/// Dispatch compatibility operations without introducing new transport or VM authority.
pub(crate) fn execute(request: Request) -> Result<()> {
    match request.action {
        Action::PolicyPaths {
            static_dir,
            runtime_dir,
            managed_file,
        } => policy_paths::execute(static_dir, runtime_dir, managed_file),
        Action::Status => {
            println!(
                "{status}",
                status = serde_json::to_value(status::observe()?)?
            );
            Ok(())
        }
        Action::BootVerify => status::boot_verify(),
        Action::BootstrapAssets { transfer: None } => assets::execute(),
        Action::BootstrapAssets {
            transfer: Some(request),
        } => request.execute(),
        Action::ImportInputs => inputs::execute(),
        Action::BootstrapCurrent => bootstrap::execute(),
        Action::Apply(request) => apply::execute(request),
        Action::Host { system } => host::execute(&system),
        Action::Resolve(request) => build::execute(request),
        Action::Control { operation } => control::execute(operation),
        Action::Archive(request) => archive::execute(request),
        Action::References { topology, output } => references::validate(&topology, &output),
    }
}

/// Serialize configuration publishers across independent command log directories.
pub(crate) fn writer(state: &std::path::Path) -> Result<std::fs::File> {
    std::fs::create_dir_all(state)?;
    let guard = std::fs::File::open(state)?;
    guard.try_lock()?;
    Ok(guard)
}

/// Independent shared state whose mutation supersedes earlier apply proofs.
#[derive(Clone, Copy)]
pub(crate) enum Generation {
    Setup,
    System,
}

impl Generation {
    const fn receipt(self) -> &'static str {
        match self {
            Self::Setup => "setup-config.json",
            Self::System => "config-system-apply.json",
        }
    }

    fn path(self, state: &std::path::Path) -> PathBuf {
        state.join(format!("{receipt}.generation", receipt = self.receipt()))
    }

    fn exists(self, state: &std::path::Path) -> Result<bool> {
        Ok(self.path(state).try_exists()?)
    }

    fn hash(
        self,
        state: &std::path::Path,
    ) -> Result<airlock_nix_core::identity::ConfigurationHash> {
        Ok(airlock_nix_core::configuration::file_hash(
            &self.path(state),
        )?)
    }

    /// Invalidate proofs held in every log directory before changing shared state.
    pub(crate) fn advance(self, state: &std::path::Path) -> Result<()> {
        use std::io::Read;
        let mut token = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut token)?;
        crate::store::replace_record(&self.path(state), &token, 0o600)
    }
}

/// Mark the complete group unavailable before any member changes. Only a
/// successful rewrite of the entire group clears an interrupted publication.
fn publish_group(
    state: &std::path::Path,
    group: &str,
    write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let marker = state.join(format!("{group}.pending"));
    crate::store::replace_record(&marker, b"pending", 0o600)?;
    write()?;
    std::fs::remove_file(&marker)?;
    airlock_fs::sync_published_parent(&marker)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_changes_only_supersede_their_own_proofs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let state = directory.path();
        assert!(!Generation::Setup.exists(state)?);
        Generation::Setup.advance(state)?;
        let first = Generation::Setup.hash(state)?;
        Generation::System.advance(state)?;
        assert_eq!(Generation::Setup.hash(state)?, first);
        Generation::Setup.advance(state)?;
        assert_ne!(Generation::Setup.hash(state)?, first);
        Ok(())
    }
}
