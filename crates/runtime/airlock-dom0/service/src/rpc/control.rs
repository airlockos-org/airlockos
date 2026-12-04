//! Maintenance requests select a fixed operation and its exact recorded target.
//! The installed or previously selected coordinator remains responsible for
//! reference checks, confirmation, locking and the resulting machine changes.

use super::*;
use crate::model::StorePath;
use airlock_nix_core::runtime::protocol::control::{
    MachineControlAction as Control, MachineControlRequest,
};

pub(super) use airlock_nix_core::runtime::protocol::control::SCHEMA;

fn record_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 255
            && !matches!(name, "." | "..")
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid trash identity"
    );
    Ok(())
}

/// Maintenance request result from the coordinator or a detached launch.
#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum ControlReply {
    /// Forward a synchronous result from the installed coordinator.
    Forwarded(Value),
    /// Report the systemd unit accepting an asynchronous maintenance request.
    Detached(DetachedControl),
}

#[derive(Serialize)]
pub(super) struct DetachedControl {
    /// Machine-control protocol version.
    schema: &'static str,
    /// Systemd unit carrying the machine action.
    unit: DeploymentUnit,
    /// Maintenance operation accepted by the receiver.
    action: &'static str,
}

impl Receiver {
    fn recorded_release(&self, release: &ReleasePath) -> Result<()> {
        let path = release.as_path();
        ensure!(
            release.as_str().parse::<StorePath>().is_ok()
                || path.parent() == Some(self.state.join("candidates").as_path())
                || path == self.state.join("baseline"),
            "release must be an exact recorded release path"
        );
        ensure!(
            fs::canonicalize(path)?.as_os_str() == path.as_os_str(),
            "release path must not be an alias"
        );
        Ok(())
    }

    pub(super) fn control(&self, input: &mut impl BufRead) -> Result<ControlReply> {
        let MachineControlRequest::V1(request): MachineControlRequest<ReleasePath, String> =
            message(input, 65536)?;
        let mut args = Vec::<String>::new();
        let (action, synchronous) = match request {
            Control::Status {} => ("status", true),
            Control::Verify {} => ("verify", true),
            Control::Resume {} => ("resume", false),
            Control::Rollback {} => ("rollback", false),
            Control::TrashList {} => ("trash-list", true),
            Control::ReleaseList {} => ("release-list", true),
            Control::TrashPurge {
                identity,
                confirm,
                before_expiry,
            } => {
                record_name(&identity)?;
                ensure!(
                    identity == confirm,
                    "confirmation must equal the exact target"
                );
                args.extend([identity, "--confirm".into(), confirm]);
                if before_expiry {
                    args.push("--before-expiry".into());
                }
                ("trash-purge", false)
            }
            Control::ReleasePrunePlan {
                release,
                allow_unexpired_trash,
            } => {
                self.recorded_release(&release)?;
                args.push(release.to_string());
                exceptions(&mut args, allow_unexpired_trash)?;
                ("release-prune-plan", true)
            }
            Control::ReleasePrune {
                release,
                confirm,
                allow_unexpired_trash,
            } => {
                self.recorded_release(&release)?;
                ensure!(
                    release == confirm,
                    "confirmation must equal the exact target"
                );
                args.extend([release.to_string(), "--confirm".into(), confirm.to_string()]);
                exceptions(&mut args, allow_unexpired_trash)?;
                ("release-prune", false)
            }
            Control::ReleaseRetain { release, retain } => {
                self.recorded_release(&release)?;
                args.extend([
                    release.to_string(),
                    "--retain".into(),
                    retain.as_str().into(),
                ]);
                ("release-retain", true)
            }
        };
        args.insert(0, action.into());
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();

        let selected = self.state.join("controller");
        let engine = match fs::symlink_metadata(&selected) {
            Ok(_) => selected,
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.engine.clone(),
            Err(error) => return Err(error.into()),
        };
        if synchronous {
            Ok(ControlReply::Forwarded(self.engine_json(
                &engine,
                &args,
                None::<&()>,
            )?))
        } else {
            Ok(ControlReply::Detached(DetachedControl {
                schema: SCHEMA,
                unit: self.detach(&engine, &args)?,
                action,
            }))
        }
    }
}

fn exceptions(args: &mut Vec<String>, identities: Vec<String>) -> Result<()> {
    ensure!(identities.len() <= 100, "too many early purge identities");
    for identity in identities {
        record_name(&identity)?;
        args.extend(["--allow-unexpired-trash".into(), identity]);
    }
    Ok(())
}
