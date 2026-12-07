//! Dispatch guest observations through the selected coordinator after checking the qrexec route.

use super::*;
use crate::model::StorePath;
use airlock_machine_core::services::qrexec::Observation;
use airlock_nix_core::runtime::protocol::control::MachineControlRequest;

pub(super) use airlock_nix_core::runtime::protocol::control::SCHEMA;

/// Restrict each prune-plan exception to a single trash record name.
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

impl Receiver {
    /// Resolve only canonical store releases, candidate directories and the protected baseline.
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

    /// The installed helper supplies caller and service argument independently of the request body.
    pub(super) fn control(
        &self,
        caller: &str,
        argument: &str,
        input: &mut impl BufRead,
    ) -> Result<Value> {
        let MachineControlRequest::V1(request): MachineControlRequest<ReleasePath, String> =
            message(input, 65536)?;
        let observation = request
            .guest_control()
            .authorize(caller, argument)
            .context("guest machine control permits observations only")?;
        let args = match observation {
            Observation::Status => vec!["status".into()],
            Observation::TrashList => vec!["trash-list".into()],
            Observation::ReleaseList => vec!["release-list".into()],
            Observation::PrunePlan(release, identities) => {
                self.recorded_release(&release)?;
                let mut args = vec!["release-prune-plan".into(), release.to_string()];
                exceptions(&mut args, identities)?;
                args
            }
        };
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();

        let selected = self.state.join("controller");
        let engine = match fs::symlink_metadata(&selected) {
            Ok(_) => selected,
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.engine.clone(),
            Err(error) => return Err(error.into()),
        };
        self.engine_json(&engine, &args, None::<&()>)
    }
}

/// Encode bounded, individually validated exception identities for the coordinator.
fn exceptions(args: &mut Vec<String>, identities: Vec<String>) -> Result<()> {
    ensure!(identities.len() <= 100, "too many early purge identities");
    for identity in identities {
        record_name(&identity)?;
        args.extend(["--allow-unexpired-trash".into(), identity]);
    }
    Ok(())
}
