//! Minimal QMP client for lifecycle operations on an explicitly named QEMU process.

use super::*;
use serde::de::{DeserializeOwned, IgnoredAny};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
};

/// One negotiated QMP connection; event messages may arrive between command replies.
pub(super) struct Monitor {
    /// Bounded line reader over the owned QEMU monitor socket.
    input: BufReader<UnixStream>,
}

/// QMP's envelope distinguishes errors, command replies and asynchronous observations.
#[derive(Deserialize)]
#[serde(untagged)]
enum Message<T> {
    Error {
        // QEMU supplies error-specific fields for display.
        error: Value,
    },
    Reply {
        // Command-specific payload, including explicit null when returned by QEMU.
        #[serde(rename = "return")]
        result: T,
    },
    Event {
        // Event name, with no bearing on the command in flight.
        #[serde(rename = "event")]
        _event: String,
    },
    Greeting {
        // Initial monitor capabilities, left to QEMU's negotiation command.
        #[serde(rename = "QMP")]
        _greeting: IgnoredAny,
    },
}

#[derive(Deserialize)]
struct MonitorName {
    // QEMU identity compared with the expected instance before sending lifecycle commands.
    name: String,
}

impl Monitor {
    /// Negotiate QMP and verify ownership by name before allowing any operation.
    pub(super) fn connect(path: &Path, name: &str) -> Result<Option<Self>> {
        let socket = match UnixStream::connect(path) {
            Ok(socket) => socket,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut monitor = Self {
            input: BufReader::new(socket),
        };
        ensure!(
            matches!(monitor.message::<IgnoredAny>()?, Message::Greeting { .. }),
            "invalid QMP greeting"
        );
        monitor.command::<IgnoredAny>("qmp_capabilities")?;
        let reported: MonitorName = monitor.command("query-name")?;
        ensure!(
            reported.name == name,
            "QEMU monitor belongs to another instance"
        );
        Ok(Some(monitor))
    }

    /// Execute one argument-free lifecycle command, ignoring asynchronous event notifications.
    pub(super) fn command<T: DeserializeOwned>(&mut self, operation: &str) -> Result<T> {
        serde_json::to_writer(self.input.get_mut(), &json!({"execute":operation}))?;
        self.input.get_mut().write_all(b"\n")?;
        loop {
            match self.message()? {
                Message::Error { error } => anyhow::bail!("QMP {operation}: {error}"),
                Message::Reply { result } => return Ok(result),
                Message::Event { .. } => (),
                Message::Greeting { .. } => {
                    anyhow::bail!("unexpected QMP greeting after negotiation")
                }
            }
        }
    }

    /// Bound monitor messages so an unexpected peer cannot grow the workstation's memory indefinitely.
    fn message<T: DeserializeOwned>(&mut self) -> Result<Message<T>> {
        use std::io::Read;
        let mut message = String::new();
        let count = self.input.by_ref().take(65537).read_line(&mut message)?;
        ensure!(
            count > 0 && count <= 65536,
            "missing or oversized QMP reply"
        );
        Ok(airlock_nix_core::state::parse_json(
            message.as_bytes(),
            Path::new("<QMP>"),
        )?)
    }
}
