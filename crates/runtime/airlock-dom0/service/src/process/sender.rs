//! A single validated evdev forwarding transport. The caller owns the child group.
use crate::input::Node;
use airlock_dom0_process::helper;
use airlock_machine_core::services::qrexec::Call;
use airlock_nix_core::identity::GuestName;
use std::{
    io,
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Stdio},
};

/// Construct the direct qrexec command addressed to a running input VM by dom0.
pub(super) fn input_rpc(call: Call) -> String {
    let service = call.service();
    let argument = call.argument();
    if argument.is_empty() {
        format!("DEFAULT:QUBESRPC {service} dom0")
    } else {
        format!("DEFAULT:QUBESRPC {service}+{argument} dom0")
    }
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

pub(crate) struct InputTransport {
    // Fixed absolute Qubes transport selected by system configuration.
    qrexec: PathBuf,
    // UTF-8 sender path quoted inside the local qrexec command.
    sender: PathBuf,
}

impl InputTransport {
    pub(crate) fn new(qrexec: PathBuf, sender: PathBuf) -> io::Result<Self> {
        if !qrexec.is_absolute() || !sender.is_absolute() || sender.to_str().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "input transport must be absolute and sender must be an absolute UTF-8 path",
            ));
        }

        Ok(Self { qrexec, sender })
    }

    pub(crate) fn spawn(&self, target: &GuestName, node: &Node) -> io::Result<Child> {
        let command = format!(
            "{sender} {device}",
            sender = quote(self.sender.to_str().expect("validated sender")),
            device = quote(node.path().to_str().expect("validated node"))
        );
        helper(self.qrexec.as_os_str(), &[], &[])
            .args([
                "-d",
                target.as_str(),
                "-l",
                &command,
                &input_rpc(Call::InputDevice),
            ])
            .stdin(Stdio::null())
            .process_group(0)
            .spawn()
    }
}
