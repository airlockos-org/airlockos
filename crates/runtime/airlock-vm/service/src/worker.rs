//! Dispatch source, build and inactive admission operations in a private Qubes worker store.
use airlock_nix_core::{
    identity::{GitRevision, GuestName, LockHash, SourceIdentity},
    runtime::{process, progress},
    store_path::StorePath,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde::de::DeserializeOwned;
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

mod admission;

mod applications;

mod build;

mod source;

#[cfg(feature = "disposable")]
mod disposable;

/// Installed worker paths, supplied by machine configuration rather than remote payloads.
#[derive(Args)]
pub(crate) struct Request {
    /// Default machine checkout, with the existing explicit environment override retained.
    #[arg(long)]
    repo: PathBuf,
    /// Default build/admission evidence directory.
    #[arg(long)]
    state: PathBuf,
    /// Persistent private source-import scratch directory.
    #[arg(long)]
    cache: PathBuf,
    /// Default private Nix root for builds.
    #[arg(long)]
    store: PathBuf,
    /// Worker operation selected by the existing local command or qrexec endpoint.
    #[command(subcommand)]
    action: Action,
    /// Installed pinned-input manifest; tests can supply an isolated file.
    #[arg(
        long,
        default_value = "/run/airlock-builder/pool/.airlock-builder/flake-inputs.json"
    )]
    offline_inputs: PathBuf,
    /// Immutable image-built compiler with checked source inputs; mismatches fall back to Cargo.
    #[arg(
        long,
        default_value = "/etc/airlock/authoring/compiler/airlock-machine-config"
    )]
    compiler: PathBuf,
    /// Immutable image record binding its prepared application source to the original lock.
    #[arg(long, default_value = "/etc/airlock/authoring/applications.json")]
    applications_binding: PathBuf,
}

#[derive(Subcommand)]
enum Action {
    /// Serve a single reviewed build with a dom0-selected registration.
    #[cfg(feature = "disposable")]
    Serve,
    /// Read or import the committed machine checkout.
    Source {
        /// Read-only status or explicit archive import.
        #[command(subcommand)]
        action: Source,
    },
    /// Seed an absent checkout from an immutable, admitted shallow-repository archive.
    Seed {
        /// Immutable package containing the machine seed.
        #[arg(long)]
        archive: PathBuf,
        /// Configured checkout owner.
        #[arg(long)]
        user: String,
        /// Configured checkout group, normally the Qubes users group.
        #[arg(long, default_value = "users")]
        group: String,
    },
    /// Check build prerequisites, build a system, or submit an inactive retained generation.
    Build {
        /// Explicit build/admission operation.
        #[command(subcommand)]
        action: BuildAction,
    },
}

#[derive(Subcommand)]
enum Source {
    /// Report committed identity, seed metadata and dirty paths.
    Status,
    /// Validate an incoming bundle and replace only a clean existing checkout.
    Import {
        /// Expected full source commit supplied by the source transfer contract.
        #[arg(long)]
        revision: GitRevision,
        /// Expected SHA-256 of the checkout's locked flake inputs.
        #[arg(long)]
        lock_hash: LockHash,
    },
}

#[derive(Subcommand)]
enum BuildAction {
    /// Build a personal application profile offline without admitting any artifacts.
    Applications {
        /// Machine family selecting the guest configuration.
        profile: String,
        /// Personal VM whose application profile is requested.
        target: GuestName,
        /// Expected source commit before any candidate evaluation.
        revision: GitRevision,
        /// Expected dependency lock digest for the same checkout.
        lock_hash: LockHash,
    },
    /// Evaluate and assemble the selected machine family without activating it.
    Machine {
        /// Installed release family selected by the checked controller.
        profile: String,
        /// Reviewed commit which must still be checked out before preparing anything.
        revision: GitRevision,
        /// Exact dependency lock bound into the same source grant.
        lock_hash: LockHash,
    },
    /// Admit guest artifacts already imported from a retired disposable.
    AdmitResult {
        /// Approved guest name.
        target: GuestName,
        /// Imported, immutable guest descriptor.
        output: StorePath,
        /// Expected source revision.
        revision: GitRevision,
        /// Expected source lock.
        lock_hash: LockHash,
        /// Dom0 boot coordinates saved with this particular verified result.
        retained: String,
    },
    /// Check clean source, disk capacity and locked input availability.
    Preflight {
        /// Require the image's exact pinned offline inputs.
        #[arg(long)]
        offline: bool,
    },
    /// Build only the selected system without activating it.
    Build {
        /// Require the image's exact pinned offline inputs.
        #[arg(long)]
        offline: bool,
        /// Local flake installable, restricted to the prepared source.
        installable: Option<String>,
    },
    /// Submit the built closure as a retained inactive generation under existing admission policy.
    Admit {
        /// Require the image's exact pinned offline inputs.
        #[arg(long)]
        offline: bool,
        /// Exact target VM for admission; this command cannot activate it.
        target: GuestName,
        /// Local flake installable, restricted to the prepared source.
        installable: Option<String>,
    },
}

/// Execute one bounded worker helper; failed builds never become installable strings.
fn text(command: &mut Command) -> Result<String> {
    let output = process::run_forwarded(command, None, Some(Duration::from_secs(14400)))?;
    if !output.status.success() {
        return Err(crate::HelperExit {
            code: output
                .status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        }
        .into());
    }
    Ok(String::from_utf8(output.stdout)?
        .trim_end_matches('\n')
        .into())
}

/// Read duplicate-key-free structured protocol input under the existing record limit.
fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(airlock_nix_core::state::read_json(path, 16 * 1024 * 1024)?)
}

/// Create private state without broadening permissions on an existing parent directory.
fn private(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn build(request: &Request, action: &BuildAction) -> Result<()> {
    let (offline, installable, target) = match action {
        BuildAction::Applications {
            profile,
            target,
            revision,
            lock_hash,
        } => {
            let source = SourceIdentity {
                revision: revision.clone(),
                lock_hash: lock_hash.clone(),
            };
            let output =
                build::application_profile(request, profile.clone().try_into()?, target, &source)?;
            println!("{output}");
            return Ok(());
        }
        BuildAction::Machine {
            profile,
            revision,
            lock_hash,
        } => {
            let release = build::build_machine(
                request,
                profile,
                &SourceIdentity {
                    revision: revision.clone(),
                    lock_hash: lock_hash.clone(),
                },
                false,
            )?;
            println!("{release}");
            return Ok(());
        }
        BuildAction::AdmitResult {
            target,
            output,
            revision,
            lock_hash,
            retained,
        } => {
            return admission::admit(
                request,
                output,
                target,
                &SourceIdentity {
                    revision: revision.clone(),
                    lock_hash: lock_hash.clone(),
                },
                serde_json::from_str::<Option<_>>(retained)?.as_ref(),
            );
        }
        BuildAction::Preflight { offline } => return build::report(request, *offline),
        BuildAction::Build {
            offline,
            installable,
        } => (*offline, installable.as_deref(), None),
        BuildAction::Admit {
            offline,
            installable,
            target,
        } => (*offline, installable.as_deref(), Some(target)),
    };
    let installable = installable
        .unwrap_or(".#nixosConfigurations.airlock-domain-usr-home.config.system.build.toplevel");
    let suffix = installable.strip_prefix('.').unwrap_or(installable);
    ensure!(
        suffix.starts_with('#'),
        "installable must start with .# or #"
    );
    let suffix = if target.is_some() {
        let configuration = suffix
            .strip_suffix(".config.system.build.toplevel")
            .filter(|value| value.starts_with("#nixosConfigurations."))
            .context("guest admission requires a NixOS configuration toplevel")?;
        format!("{configuration}.config.system.build.airlockGuestArtifacts")
    } else {
        suffix.to_owned()
    };

    let prepared = build::preflight(request, offline, None)?;
    let output = progress::phase("building_system", || prepared.realize(&suffix, offline))?;
    if let Some(target) = target {
        admission::admit(request, &output, target, &prepared.identity, None)?;
    } else {
        println!("{output}");
    }
    Ok(())
}

/// Apply the existing explicit path overrides and dispatch only the requested worker operation.
pub(crate) fn execute(mut request: Request) -> Result<()> {
    for (key, path) in [
        ("AIRLOCK_MACHINE_REPO", &mut request.repo),
        ("AIRLOCK_MACHINE_BUILD_STATE", &mut request.state),
        ("AIRLOCK_CONFIG_NIX_STORE_ROOT", &mut request.store),
    ] {
        if let Some(value) = std::env::var_os(key).filter(|value| !value.is_empty()) {
            *path = value.into();
        }
    }
    match &request.action {
        #[cfg(feature = "disposable")]
        Action::Serve => disposable::run(&request)?,
        Action::Source { action } => source::execute(&request, action)?,
        Action::Seed {
            archive,
            user,
            group,
        } => source::seed(&request, archive, user, group)?,
        Action::Build { action } => build(&request, action)?,
    }
    Ok(())
}
