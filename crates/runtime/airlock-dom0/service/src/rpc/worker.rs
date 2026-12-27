//! Grant only a lifetime, never a command, image path or policy supplied by sys-ctrl.
use super::{Receiver, ReviewTarget, emit, message, transfer};
use airlock_nix_core::runtime::protocol::worker::{Destination, Granted, Lease};
use anyhow::{Result, ensure};

pub(super) fn serve(receiver: &Receiver, input: &mut transfer::Input) -> Result<()> {
    let request: Lease = message(input, 4096)?;
    request.header.candidate()?;
    let check = || -> Result<()> {
        let record = receiver.check_approval(
            &request.approval,
            &request.header.revision,
            &request.header.lock_hash,
        )?;
        let target = match record.binding.target {
            ReviewTarget::Machine { .. } => None,
            ReviewTarget::Guest { target } => Some(target),
        };
        ensure!(
            target == request.header.target,
            "worker approval target changed"
        );
        Ok(())
    };
    check()?;
    airlock_dom0_workers::run(|name, uuid| {
        check()?;
        let destination = Destination {
            name: name.into(),
            instance: uuid.clone(),
        };
        let retained = request
            .header
            .target
            .as_ref()
            .map(airlock_dom0_storage::worker::retained_root)
            .transpose()?
            .flatten();
        emit(&Granted {
            destination: destination.clone(),
            retained,
        })?;
        transfer::worker_release(input);
        let release: Destination = message(input, 256)?;
        ensure!(release == destination, "wrong worker release");
        Ok(())
    })
}
