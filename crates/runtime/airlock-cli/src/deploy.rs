//! Bind deployment scope to a controller action before uploading committed source.

use crate::client;
use airlock_nix_core::{
    identity::{GuestName, JobId},
    runtime::{Result, protocol::Action},
};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum Command {
    /// Submit committed source for approval and build without activation.
    Build(Source),
    /// Build and validate a change for review without activating it.
    Prepare(Change),
    /// Submit committed source for approval and activation.
    Apply(Change),
    /// Show the human decision and worker status for one request.
    Status {
        /// Request ID returned by build, prepare or apply.
        #[arg(long)]
        request_id: JobId,
    },
}

#[derive(Args)]
pub(super) struct Source {
    /// Clean committed checkout. Defaults to $HOME/airlockos-machine.
    #[arg(long)]
    repo: Option<PathBuf>,
}

#[derive(Args)]
pub(super) struct Change {
    /// Limit the change to one guest VM. Omit for the whole machine.
    #[arg(long)]
    target: Option<GuestName>,
    /// Checkout to submit through the normal review route.
    #[command(flatten)]
    source: Source,
}

impl Command {
    pub(super) fn run(self) -> Result<u8> {
        match self {
            Self::Build(source) => client::source(Action::MachineBuild, None, source.repo),
            Self::Prepare(change) => change.submit(Action::MachinePrepare, Action::GuestPrepare),
            Self::Apply(change) => change.submit(Action::MachineApply, Action::GuestApply),
            Self::Status { request_id } => client::review_status(request_id),
        }
    }
}

impl Change {
    fn submit(self, machine: Action, guest: Action) -> Result<u8> {
        let action = if self.target.is_some() {
            guest
        } else {
            machine
        };
        client::source(action, self.target, self.source.repo)
    }
}
