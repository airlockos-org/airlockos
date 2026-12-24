//! Minimal QMP client for lifecycle operations on an explicitly named QEMU process.

use super::*;
use serde::de::{DeserializeOwned, IgnoredAny};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
};

/// One negotiated QMP connection; event messages may arrive between command replies.
pub(super) struct Monitor {
    /// Bounded line reader over the owned QEMU monitor socket.
    input: BufReader<UnixStream>,
}

/// Lifecycle commands omit arguments. Disk hotplug uses preconfigured lab drives.
#[derive(Serialize)]
struct CommandRequest<'a> {
    /// Exact QMP command name to execute.
    execute: &'a str,
    // Only explicit device operations supply a payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<serde_json::Value>,
}

/// Error classification and explanation returned by the QEMU monitor.
#[derive(Deserialize)]
struct CommandError {
    /// Upstream QMP error class.
    class: String,
    /// Human-readable diagnostic from the monitor.
    #[serde(rename = "desc")]
    description: String,
}

/// QMP message with exactly one of the protocol's four discriminating fields.
enum Message<T> {
    Error(CommandError),
    Reply(T),
    Event,
    Greeting,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct Envelope<T> {
    /// QEMU-provided error fields, including error-specific diagnostics.
    #[serde(default, deserialize_with = "present")]
    error: Option<CommandError>,
    /// Command-specific payload, including an explicit null result.
    #[serde(default, rename = "return", deserialize_with = "present")]
    result: Option<T>,
    /// Name of an asynchronous QEMU event.
    #[serde(default, deserialize_with = "present")]
    event: Option<String>,
    /// Monitor negotiation data owned by QEMU.
    #[serde(default, rename = "QMP", deserialize_with = "present")]
    greeting: Option<BTreeMap<String, IgnoredAny>>,
}

/// Retain the presence of the discriminator even when the reply payload is null.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(decoder).map(Some)
}

impl<T> Envelope<T> {
    fn classify(self) -> Result<Message<T>> {
        match (self.error, self.result, self.event, self.greeting) {
            (Some(error), None, None, None) => Ok(Message::Error(error)),
            (None, Some(result), None, None) => Ok(Message::Reply(result)),
            (None, None, Some(_), None) => Ok(Message::Event),
            (None, None, None, Some(_)) => Ok(Message::Greeting),
            _ => anyhow::bail!("invalid QMP envelope: expected exactly one message kind"),
        }
    }
}

/// Observed execution state and additional run-state details reported by QEMU.
#[derive(Deserialize, Serialize)]
pub(super) struct RunStatus {
    /// Current execution state as spelled by QEMU.
    status: String,
    /// Whether the guest can execute instructions.
    pub(super) running: bool,
    /// Whether the monitor enabled single-step mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    singlestep: Option<bool>,
    /// QEMU status fields outside the current run-state contract.
    #[serde(flatten)]
    extensions: BTreeMap<String, Value>,
}

impl RunStatus {
    /// Represent an instance whose QMP socket is absent.
    pub(super) fn stopped() -> Self {
        Self {
            status: "stopped".into(),
            running: false,
            singlestep: None,
            extensions: BTreeMap::new(),
        }
    }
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
            matches!(monitor.message::<IgnoredAny>()?, Message::Greeting),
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
        self.request(operation, None)
    }

    /// Connect a read-only drive already configured on the disposable QEMU command line.
    pub(super) fn attach_drive(&mut self, id: &str) -> Result<()> {
        self.request::<IgnoredAny>(
            "device_add",
            Some(serde_json::json!({
                "driver": "virtio-blk-pci", "drive": id, "serial": id, "id": id
            })),
        )?;
        Ok(())
    }

    /// Request unplug. Completion must be verified independently inside the guest.
    pub(super) fn detach_drive(&mut self, id: &str) -> Result<()> {
        self.request::<IgnoredAny>("device_del", Some(serde_json::json!({"id": id})))?;
        Ok(())
    }

    fn request<T: DeserializeOwned>(
        &mut self,
        operation: &str,
        arguments: Option<serde_json::Value>,
    ) -> Result<T> {
        serde_json::to_writer(
            self.input.get_mut(),
            &CommandRequest {
                execute: operation,
                arguments,
            },
        )?;
        self.input.get_mut().write_all(b"\n")?;
        let start = Instant::now();
        loop {
            ensure!(
                start.elapsed() < Duration::from_secs(10),
                "QMP reply timed out"
            );
            match self.message()? {
                Message::Error(error) => anyhow::bail!(
                    "QMP {operation}: {class}: {description}",
                    class = error.class,
                    description = error.description
                ),
                Message::Reply(result) => return Ok(result),
                Message::Event => (),
                Message::Greeting => {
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
        let envelope: Envelope<T> =
            airlock_nix_core::state::parse_json(message.as_bytes(), Path::new("<QMP>"))?;
        envelope.classify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercise the real QMP greeting, name and run state with no guest image or network.
    #[test]
    #[ignore = "requires a local qemu-system-x86_64 with software emulation"]
    fn diskless_monitor_checks_identity_and_shutdown() -> Result<()> {
        let dir = tempfile::tempdir_in("/tmp")?;
        let socket = dir.path().join("qmp.sock");
        let name = "airlock-test-monitor";
        let child = process::ProcessGroup::spawn(
            Command::new("qemu-system-x86_64")
                .args([
                    "-no-user-config",
                    "-nodefaults",
                    "-machine",
                    "none,accel=tcg",
                    "-display",
                    "none",
                    "-nic",
                    "none",
                    "-name",
                    name,
                    "-qmp",
                    &format!("unix:{},server=on,wait=off", socket.display()),
                ])
                .stdin(Stdio::null()),
        )?;
        let start = Instant::now();
        while !socket.try_exists()? {
            ensure!(
                !child.exited()? && start.elapsed() < Duration::from_secs(10),
                "QMP did not start"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        let wrong = Monitor::connect(&socket, "unrelated")
            .err()
            .context("accepted wrong guest name")?;
        ensure!(
            wrong.to_string().contains("another instance"),
            "unexpected QMP error: {wrong}"
        );
        let mut monitor = Monitor::connect(&socket, name)?.context("missing QEMU monitor")?;
        let status: RunStatus = monitor.command("query-status")?;
        assert!(status.running);
        monitor.command::<IgnoredAny>("quit")?;
        while !child.exited()? {
            ensure!(
                start.elapsed() < Duration::from_secs(15),
                "QEMU did not stop"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        ensure!(child.finish()?.success(), "QEMU exited unsuccessfully");
        Ok(())
    }

    /// Socket replies retain QEMU fields while asynchronous events stay separate.
    #[test]
    fn qmp_command_skips_events_and_preserves_run_state_extensions() -> Result<()> {
        let (socket, mut peer) = UnixStream::pair()?;
        let timeout = Duration::from_secs(1);
        socket.set_read_timeout(Some(timeout))?;
        peer.set_read_timeout(Some(timeout))?;
        peer.write_all(
            br#"{"event":"STOP","data":{"reason":"paused"}}
{"return":{"status":"paused","running":false,"singlestep":true}}
"#,
        )?;
        let mut monitor = Monitor {
            input: BufReader::new(socket),
        };
        let status: RunStatus = monitor.command("query-status")?;
        assert_eq!(
            serde_json::to_value(status)?,
            serde_json::json!({"status":"paused","running":false,"singlestep":true})
        );
        assert_eq!(
            serde_json::to_value(RunStatus::stopped())?,
            serde_json::json!({"status":"stopped","running":false})
        );
        let mut request = String::new();
        BufReader::new(&peer).read_line(&mut request)?;
        assert_eq!(request, "{\"execute\":\"query-status\"}\n");
        Ok(())
    }

    /// A mixed event/reply cannot satisfy a command, even if the reply is null.
    #[test]
    fn qmp_envelope_discriminates_null_replies_and_rejects_ambiguous_messages() -> Result<()> {
        let null: Envelope<Value> = serde_json::from_str(r#"{"return":null}"#)?;
        assert!(matches!(null.classify()?, Message::Reply(Value::Null)));

        let mixed: Envelope<Value> = serde_json::from_str(r#"{"return":null,"event":"STOP"}"#)?;
        assert!(mixed.classify().is_err());
        Ok(())
    }
}
