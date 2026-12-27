//! Validate remote release identities locally before requesting a read-only prune plan.

use airlock_nix_core::{
    runtime::protocol::control::{
        MAX_PRUNE_EXCEPTIONS, MachineControlAction, record_name, valid_trash_identity,
    },
    store_path::StorePath,
};
use clap::{Args, CommandFactory, Subcommand};
use serde::Serialize;
use std::str::FromStr;

#[derive(Subcommand)]
pub(super) enum Command {
    /// List recorded releases and their retention state.
    List,
    /// Preview removal of a release and report blockers without deleting anything.
    PrunePlan(Prune),
}

#[derive(Args)]
pub(super) struct Prune {
    /// Exact remote release location; never interpreted as a local path to read.
    #[arg(long)]
    release: RecordedRelease,
    /// Retired-data identities permitted to be purged before expiry, at most 100.
    #[arg(long)]
    allow_unexpired_trash: Vec<TrashIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub(super) struct TrashIdentity(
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
pub(super) struct RecordedRelease(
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

impl Command {
    pub(super) fn observation(self) -> MachineControlAction<RecordedRelease, TrashIdentity> {
        match self {
            Self::List => MachineControlAction::ReleaseList {},
            Self::PrunePlan(plan) => {
                if plan.allow_unexpired_trash.len() > MAX_PRUNE_EXCEPTIONS {
                    crate::Command::command().error(
                        clap::error::ErrorKind::ValueValidation,
                        format!("at most {MAX_PRUNE_EXCEPTIONS} --allow-unexpired-trash identities are permitted"),
                    ).exit()
                }

                MachineControlAction::ReleasePrunePlan {
                    release: plan.release,
                    allow_unexpired_trash: plan.allow_unexpired_trash,
                }
            }
        }
    }
}
