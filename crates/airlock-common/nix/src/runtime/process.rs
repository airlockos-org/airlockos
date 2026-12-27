//! Child ownership and bounded capture. Locks stay with the orchestrator, never
//! an exec'd child. Dropping a pipe owner terminates and reaps its child.
mod group;

pub use group::ProcessGroup;

use super::{Error, Result, require};
pub use crate::error::RpcFailure;
use crate::{
    error::{ProcessDiagnostics, RemoteDiagnostics},
    wire::{JsonShape, json_shape},
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
};
use std::{
    io::{self, Read, Write},
    os::fd::AsFd,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

/// Maximum number of bytes captured from either helper output stream.
pub const LIMIT: usize = 32 * 1024 * 1024;

/// Child handle whose guard terminates and reaps unfinished work when dropped.
pub struct OwnedChild(
    /// Child handle killed and reaped if its owning guard is dropped early.
    pub Child,
);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Captured helper outcome with independently bounded output streams.
pub struct Output {
    /// Child exit status after output has been collected.
    pub status: ExitStatus,
    /// Captured standard output bytes, subject to the runner limit.
    pub stdout: Vec<u8>,
    /// Captured diagnostic bytes, subject to the runner limit.
    pub stderr: Vec<u8>,
}

impl Output {
    /// Return stdout on successful exit, or preserve a bounded diagnostic and exit status.
    pub fn checked(self, operation: &str) -> Result<Vec<u8>> {
        if !self.status.success() {
            let evidence = ProcessDiagnostics {
                response: None,
                exit_code: self.status.code(),
                stdout: String::from_utf8_lossy(&self.stdout)
                    .chars()
                    .take(4096)
                    .collect(),
                stderr: String::from_utf8_lossy(&self.stderr)
                    .chars()
                    .take(4096)
                    .collect(),
            };
            return Err(Error::Remote {
                operation: operation.to_owned(),
                message: evidence.stderr.clone(),
                details: Box::new(RemoteDiagnostics::Process(evidence)),
            });
        }

        Ok(self.stdout)
    }
}

// A helper can exit while a descendant still holds its pipes. Even without an
// operation timeout, draining after leader exit must not wait indefinitely.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

fn nonblocking(pipe: &impl AsFd) -> io::Result<()> {
    fcntl_setfl(pipe, fcntl_getfl(pipe)? | OFlags::NONBLOCK)?;
    Ok(())
}

/// Only trusted helpers may report progress on the caller's behalf.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// Bound every byte without interpreting diagnostics or progress frames.
    Opaque,
    /// Interpret progress and retain other diagnostics.
    Progress,
    /// Also mirror all diagnostic bytes to the caller.
    Forward,
}

struct Capture<T> {
    /// Reader retained until EOF; inherited descriptors cannot block this reader.
    pipe: Option<T>,
    /// Captured stream data, bounded independently of the other output stream.
    bytes: Vec<u8>,
    /// Incomplete structured stderr events, isolated to this child stream.
    frames: super::progress::Frames,
}

impl<T: Read + AsFd> Capture<T> {
    fn new(pipe: T) -> io::Result<Self> {
        nonblocking(&pipe)?;
        Ok(Self {
            pipe: Some(pipe),
            bytes: Vec::new(),
            frames: super::progress::Frames::default(),
        })
    }

    fn read_ready(&mut self, mode: Stream) -> Result<bool> {
        let Some(pipe) = &mut self.pipe else {
            return Ok(false);
        };

        let mut buffer = [0; 65536];
        match pipe.read(&mut buffer) {
            Ok(0) => {
                let pending = self.frames.finish();
                if pending.len() > LIMIT - self.bytes.len() {
                    return Err(Error::CaptureLimit);
                }
                self.bytes.extend_from_slice(&pending);
                self.pipe = None;
                Ok(true)
            }
            Ok(size) => {
                let captured = if mode != Stream::Opaque {
                    super::progress::diagnostic(&buffer[..size]);
                    self.frames.push(&buffer[..size], mode == Stream::Forward)
                } else {
                    buffer[..size].to_vec()
                };
                if captured.len() > LIMIT - self.bytes.len() {
                    return Err(Error::CaptureLimit);
                }
                if mode == Stream::Forward {
                    let _ = io::stderr().write_all(&buffer[..size]);
                }
                self.bytes.extend_from_slice(&captured);
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(true),
            Err(error) => Err(error.into()),
        }
    }
}

/// Run a child with independently bounded stdout/stderr and an optional timeout.
///
/// Input and output progress concurrently through nonblocking pipes. The timeout
/// covers pipe I/O as well as child execution; after the child exits, inherited
/// pipes have at most five seconds to close. Early failure kills and reaps the
/// direct child. This runner does not manage descendant processes or their locks.
pub fn run(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> Result<Output> {
    run_capture(command, input, timeout, Stream::Progress)
}

/// Capture both streams as untrusted bytes, even when stderr contains valid
/// progress events. Suitable for a peer outside the caller's trust boundary.
pub fn run_opaque(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<Output> {
    run_capture(command, input, Some(timeout), Stream::Opaque)
}

/// Run a helper with the normal bounded capture while forwarding live stderr diagnostics.
pub fn run_forwarded(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> Result<Output> {
    run_capture(command, input, timeout, Stream::Forward)
}

fn run_capture(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Option<Duration>,
    diagnostics: Stream,
) -> Result<Output> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }

    let start = Instant::now();
    let mut child = OwnedChild(command.spawn().map_err(|source| Error::Command {
        program: command.get_program().to_string_lossy().into_owned(),
        source,
    })?);
    let mut stdout = Capture::new(child.0.stdout.take().expect("piped stdout"))?;
    let mut stderr = Capture::new(child.0.stderr.take().expect("piped stderr"))?;
    let mut stdin = child.0.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }

    let input = input.unwrap_or_default();
    let mut sent = 0;
    let mut write_error = None;
    let mut status = None;
    let mut exited_at = None;
    loop {
        super::progress::heartbeat();
        require(
            !timeout.is_some_and(|limit| start.elapsed() >= limit),
            "child command timed out; no success was recorded",
        )?;
        require(
            !exited_at.is_some_and(|time: Instant| time.elapsed() >= DRAIN_TIMEOUT),
            "child exited but inherited pipes did not close",
        )?;

        if status.is_none() {
            status = child.0.try_wait()?;
            if status.is_some() {
                exited_at = Some(Instant::now());
            }
        }

        let mut progressed = stdout.read_ready(Stream::Opaque)?;
        progressed |= stderr.read_ready(diagnostics)?;
        if sent == input.len() {
            stdin = None;
        }
        if let Some(pipe) = &mut stdin {
            let end = sent.saturating_add(65536).min(input.len());
            match pipe.write(&input[sent..end]) {
                Ok(0) => {
                    write_error = Some(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "child stdin closed",
                    ));
                    stdin = None;
                }
                Ok(size) => {
                    sent += size;
                    progressed = true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    progressed = true;
                }
                Err(error) => {
                    write_error = Some(error);
                    stdin = None;
                }
            }
        }

        if let Some(status) = status
            && stdout.pipe.is_none()
            && stderr.pipe.is_none()
            && stdin.is_none()
        {
            if status.success()
                && let Some(error) = write_error
            {
                return Err(error.into());
            }

            return Ok(Output {
                status,
                stdout: stdout.bytes,
                stderr: stderr.bytes,
            });
        }
        if progressed {
            continue;
        }

        // Poll only descriptors still owned by this loop. A timeout or read
        // failure drops them directly, without joining blocked reader threads.
        let mut fds = Vec::with_capacity(3);
        if let Some(pipe) = &stdout.pipe {
            fds.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(pipe) = &stderr.pipe {
            fds.push(PollFd::new(pipe, PollFlags::IN));
        }
        if let Some(pipe) = &stdin {
            fds.push(PollFd::new(pipe, PollFlags::OUT));
        }
        let pause = Timespec {
            tv_sec: 0,
            tv_nsec: 25_000_000,
        };
        match poll(&mut fds, Some(&pause)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(io::Error::from(error).into()),
        }
    }
}

/// Run a helper, forward stderr, and require successful exit before returning stdout.
pub fn output(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    run_forwarded(Command::new(program).args(args), None, None)?.checked(program)
}

/// Return trimmed UTF-8 output from a successful helper invocation.
pub fn text(program: &str, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(program, args)?)
        .map_err(|_| Error::Message("command returned non-UTF-8 text".into()))?
        .trim()
        .to_owned())
}

/// Decode a successful object response directly into its wire type. A top-level
/// error is reported even when the same object also contains valid success fields.
pub fn decode_rpc_reply<T: serde::de::DeserializeOwned>(
    operation: &str,
    bytes: &[u8],
) -> Result<T> {
    let shape = rpc_shape(bytes)?;
    checked_reply(operation, bytes, shape)
}

fn rpc_shape(bytes: &[u8]) -> Result<JsonShape> {
    Ok(json_shape(bytes).map_err(|source| crate::Error::Json {
        path: "<protocol>".into(),
        source,
    })?)
}

fn checked_reply<T: serde::de::DeserializeOwned>(
    operation: &str,
    bytes: &[u8],
    shape: JsonShape,
) -> Result<T> {
    match shape {
        JsonShape::Other => Err(Error::Message("RPC response must be an object".into())),
        JsonShape::Object => Ok(serde_json::from_slice(bytes)?),
        JsonShape::ErrorObject => {
            let failure: RpcFailure = serde_json::from_slice(bytes)?;
            Err(Error::Remote {
                operation: operation.to_owned(),
                message: failure.error.to_string(),
                details: Box::new(RemoteDiagnostics::Rpc(failure)),
            })
        }
    }
}

/// Send a JSON request and return the caller's success type after checking the remote outcome.
pub fn rpc_decoded<T: serde::de::DeserializeOwned>(
    service: &str,
    request: &impl serde::Serialize,
    timeout: Option<Duration>,
) -> Result<T> {
    let mut bytes = serde_json::to_vec(request)?;
    bytes.push(b'\n');

    let result = run(
        Command::new("qrexec-client-vm").args(["dom0", service]),
        Some(bytes),
        timeout,
    )?;
    decode_rpc_output(service, result)
}

fn decode_rpc_output<T: serde::de::DeserializeOwned>(operation: &str, output: Output) -> Result<T> {
    let shape = rpc_shape(&output.stdout);
    if output.status.success()
        && let Ok(shape @ (JsonShape::Other | JsonShape::Object)) = shape
    {
        return checked_reply(operation, &output.stdout, shape);
    }

    let failure = match &shape {
        Ok(JsonShape::ErrorObject) => Some(serde_json::from_slice::<RpcFailure>(&output.stdout)?),
        _ => None,
    };
    let stderr: String = String::from_utf8_lossy(&output.stderr)
        .chars()
        .take(4096)
        .collect();
    let message = if let Some(failure) = &failure {
        failure.error.to_string()
    } else if let Err(error) = &shape {
        format!("{stderr}; invalid response: {error}")
    } else {
        stderr.clone()
    };
    let response = match (failure, shape) {
        (Some(failure), _) => Some(serde_json::to_value(failure)?),
        (None, Ok(_)) => Some(serde_json::from_slice(&output.stdout)?),
        (None, Err(_)) => None,
    };

    Err(Error::Remote {
        operation: operation.to_owned(),
        message,
        details: Box::new(RemoteDiagnostics::Process(ProcessDiagnostics {
            exit_code: output.status.code(),
            response: Some(response),
            stdout: String::from_utf8_lossy(&output.stdout)
                .chars()
                .take(4096)
                .collect(),
            stderr,
        })),
    })
}

#[cfg(test)]
mod rpc_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    /// A worker cannot impersonate an emitting controller with a valid progress line.
    #[test]
    fn opaque_capture_preserves_even_well_formed_progress() -> Result<()> {
        let frame = br#"@airlock-progress {"schema":"airlock.progress.v1","id":"1","source":"sys-ctrl","stage":"building_system","state":"completed","timestamp":1,"elapsed_seconds":1,"metrics":{},"error":null}
"#;
        let (read, mut write) = std::os::unix::net::UnixStream::pair()?;
        write.write_all(frame)?;
        // Concurrent process tests can inherit a duplicate until exec. Signal EOF on all copies.
        write.shutdown(std::net::Shutdown::Write)?;
        drop(write);
        let mut capture = Capture::new(read)?;
        while capture.pipe.is_some() {
            assert!(capture.read_ready(Stream::Opaque)?);
        }
        assert_eq!(capture.bytes, frame);
        Ok(())
    }

    #[derive(serde::Deserialize)]
    struct Acknowledgement {
        /// Whether the test operation was acknowledged.
        accepted: bool,
    }

    /// Decode known success fields while rejecting ambiguous JSON and remote error markers.
    #[test]
    fn rpc_success_and_error_are_disjoint() -> Result<()> {
        assert!(decode_rpc_reply::<Acknowledgement>("test", br#"{"accepted":true}"#)?.accepted);
        for invalid in [
            &br#"[]"#[..],
            br#"{"accepted":true,"ignored":{"duplicate":0,"duplicate":1}}"#,
            br#"{"accepted":true} null"#,
        ] {
            assert!(decode_rpc_reply::<Acknowledgement>("test", invalid).is_err());
        }
        let reply = br#"{"accepted":true,"error":null,"attachment":{"code":4}}"#;
        let Err(Error::Remote {
            message, details, ..
        }) = decode_rpc_reply::<Acknowledgement>("test", reply)
        else {
            panic!("error marker must take precedence over success");
        };
        assert_eq!(message, "null");
        let details = serde_json::to_value(details)?;
        assert_eq!(details["attachment"]["code"], 4);

        /// Simulate a finished subprocess with the provided exit code and JSON reply.
        fn output(code: i32, stdout: &[u8]) -> Output {
            Output {
                status: ExitStatus::from_raw(code << 8),
                stdout: stdout.to_vec(),
                stderr: b"probe failed".to_vec(),
            }
        }
        let Err(Error::Remote {
            message, details, ..
        }) = decode_rpc_output::<Acknowledgement>("test", output(0, reply))
        else {
            panic!("a remote error must fail even on process success");
        };
        assert_eq!(message, "null");
        let details = serde_json::to_value(details)?;
        assert_eq!(details["response"]["attachment"]["code"], 4);
        let Err(Error::Remote {
            message, details, ..
        }) = decode_rpc_output::<Acknowledgement>("test", output(2, br#"{"accepted":true}"#))
        else {
            panic!("a nonzero exit must fail even with a success document");
        };
        assert_eq!(message, "probe failed");
        let details = serde_json::to_value(details)?;
        assert_eq!(details["exit_code"], 2);
        assert_eq!(details["response"]["accepted"], true);
        Ok(())
    }
}
