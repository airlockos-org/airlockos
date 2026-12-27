//! Machine commands submit reviewed source to sys-ctrl or send bounded control
//! requests to dom0. The CLI never builds locally or opens a dom0 shell.

use crate::client;
use airlock_nix_core::{
    identity::{GuestName, JobId},
    runtime::{
        Result,
        protocol::{
            Action,
            control::{
                MAX_PRUNE_EXCEPTIONS, MachineControlAction as Control, record_name,
                valid_trash_identity,
            },
        },
        report,
    },
    store_path::StorePath,
};
use clap::{Args, CommandFactory, Parser, Subcommand};
use serde::Serialize;
use std::{ffi::OsString, path::PathBuf, process::ExitCode, str::FromStr};

#[derive(Parser)]
#[command(
    name = "airlock machine",
    about = "Submit configuration for review and deployment, or inspect machine state"
)]
struct Arguments {
    /// Operation exposed through existing Qubes controller services.
    #[command(subcommand)]
    command: MachineCommand,
}

#[derive(Subcommand)]
enum MachineCommand {
    /// Submit committed source for approval and build without activation.
    Build(Source),
    /// Submit committed source for approval and prepare a machine plan without activation.
    Prepare(Source),
    /// Submit committed source for approval and deployment.
    Apply(Source),
    /// Prepare a change to one guest for review without activation.
    GuestPrepare(Guest),
    /// Review and deploy a change to one guest.
    GuestApply(Guest),
    /// Read the recorded human decision and current worker status.
    ReviewStatus {
        /// Controller job to observe, as returned by source submission.
        #[arg(long)]
        request_id: JobId,
    },
    /// Observe deployed source, current transaction and pending reboot state.
    Status,
    /// List retired VM data that remains recoverable.
    TrashList,
    /// Inspect blockers to removing one recorded release.
    ReleasePrunePlan(Prune),
    /// List recorded releases and retention state.
    ReleaseList,
}

#[derive(Args)]
struct Source {
    /// Clean committed checkout; defaults to $HOME/airlockos-machine.
    #[arg(long)]
    repo: Option<PathBuf>,
}

#[derive(Args)]
struct Guest {
    /// Guest VM whose configuration is under review; dom0 is excluded.
    #[arg(long)]
    target: GuestName,
    /// Source checkout to submit through the normal review route.
    #[command(flatten)]
    source: Source,
}

#[derive(Args)]
struct Prune {
    /// Exact remote release location; never interpreted as a local path to read.
    #[arg(long)]
    release: RecordedRelease,
    /// Retired-data identities permitted to be purged before expiry, at most 100.
    #[arg(long)]
    allow_unexpired_trash: Vec<TrashIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct TrashIdentity(
    /// One opaque record name, excluding path separators and shell syntax.
    String,
);

impl FromStr for TrashIdentity {
    type Err = &'static str;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        if !valid_trash_identity(value) {
            return Err("expected an exact retired-data identity without path separators");
        }

        Ok(Self(value.to_owned()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
struct RecordedRelease(
    /// Exact absolute location understood by dom0; no normalization or local resolution.
    String,
);

impl FromStr for RecordedRelease {
    type Err = &'static str;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let candidate = value.strip_prefix("/var/lib/airlock/machine/candidates/");
        if value == "/var/lib/airlock/machine/baseline"
            || value.parse::<StorePath>().is_ok()
            || candidate.is_some_and(record_name)
        {
            return Ok(Self(value.to_owned()));
        }

        Err("expected an exact Nix store release, machine candidate, or machine baseline path")
    }
}

fn invalid(message: &str) -> ! {
    Arguments::command()
        .error(clap::error::ErrorKind::ValueValidation, message)
        .exit()
}

fn prune_limit(plan: &Prune) {
    if plan.allow_unexpired_trash.len() > MAX_PRUNE_EXCEPTIONS {
        invalid(&format!(
            "at most {MAX_PRUNE_EXCEPTIONS} --allow-unexpired-trash identities are permitted"
        ));
    }
}

fn run(command: MachineCommand) -> Result<u8> {
    let action = match command {
        MachineCommand::Build(source) => {
            return client::source(Action::MachineBuild, None, source.repo);
        }
        MachineCommand::Prepare(source) => {
            return client::source(Action::MachinePrepare, None, source.repo);
        }
        MachineCommand::Apply(source) => {
            return client::source(Action::MachineApply, None, source.repo);
        }
        MachineCommand::GuestPrepare(guest) => {
            return client::source(Action::GuestPrepare, Some(guest.target), guest.source.repo);
        }
        MachineCommand::GuestApply(guest) => {
            return client::source(Action::GuestApply, Some(guest.target), guest.source.repo);
        }
        MachineCommand::ReviewStatus { request_id } => return client::review_status(request_id),
        MachineCommand::Status => Control::Status {},
        MachineCommand::TrashList => Control::TrashList {},
        MachineCommand::ReleasePrunePlan(plan) => {
            prune_limit(&plan);
            Control::ReleasePrunePlan {
                release: plan.release,
                allow_unexpired_trash: plan.allow_unexpired_trash,
            }
        }
        MachineCommand::ReleaseList => Control::ReleaseList {},
    };

    client::observe(action)
}

/// Parse the public machine namespace and dispatch directly to its Rust adapters.
pub(crate) fn main_from(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    report(run(Arguments::parse_from(args).command))
}
