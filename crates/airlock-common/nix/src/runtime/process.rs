//! Child ownership and bounded capture. Locks stay with the orchestrator, never
//! an exec'd child. Dropping a pipe owner terminates and reaps its child.
use super::{Error, Result, require};
use crate::wire::{JsonShape, json_shape};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
};
use serde::Serialize;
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
            #[derive(Serialize)]
            struct ExitEvidence {
                /// Process exit code, absent after a signal.
                exit_code: Option<i32>,
                /// At most 4096 decoded characters from standard output.
                stdout: String,
                /// At most 4096 decoded characters from standard error.
                stderr: String,
            }

            let evidence = ExitEvidence {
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
            let details = serde_json::to_value(&evidence)?;
            return Err(Error::Remote {
                operation: operation.to_owned(),
                message: evidence.stderr,
                details: Box::new(details),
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

    fn read_ready(&mut self, stderr: bool, forward_stderr: bool) -> Result<bool> {
        let Some(pipe) = &mut self.pipe else {
            return Ok(false);
        };

        let mut buffer = [0; 65536];
        match pipe.read(&mut buffer) {
            Ok(0) => {
                let pending = self.frames.finish();
                require(
                    pending.len() <= LIMIT - self.bytes.len(),
                    "child output exceeded the capture limit",
                )?;
                self.bytes.extend_from_slice(&pending);
                self.pipe = None;
                Ok(true)
            }
            Ok(size) => {
                let captured = if stderr {
                    super::progress::diagnostic(&buffer[..size]);
                    self.frames.push(&buffer[..size], forward_stderr)
                } else {
                    buffer[..size].to_vec()
                };
                require(
                    captured.len() <= LIMIT - self.bytes.len(),
                    "child output exceeded the capture limit",
                )?;
                if forward_stderr {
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
    run_capture(command, input, timeout, false)
}

/// Run a helper with the normal bounded capture while forwarding live stderr diagnostics.
pub fn run_forwarded(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Option<Duration>,
) -> Result<Output> {
    run_capture(command, input, timeout, true)
}

fn run_capture(
    command: &mut Command,
    input: Option<Vec<u8>>,
    timeout: Option<Duration>,
    forward_stderr: bool,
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

        let mut progressed = stdout.read_ready(false, false)?;
        progressed |= stderr.read_ready(true, forward_stderr)?;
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
    run_capture(Command::new(program).args(args), None, None, true)?.checked(program)
}

/// Return trimmed UTF-8 output from a successful helper invocation.
pub fn text(program: &str, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(program, args)?)
        .map_err(|_| Error::Message("command returned non-UTF-8 text".into()))?
        .trim()
        .to_owned())
}

/// Shared error envelope emitted by dom0 and read by controller transports.
#[derive(serde::Deserialize, serde::Serialize)]
pub struct RpcFailure<T = serde_json::Value, M = serde_json::Map<String, serde_json::Value>> {
    /// Remote error detail. An explicitly null field still marks a failure.
    pub error: T,
    /// Fixed route metadata or the uninterpreted fields accompanying a failure.
    #[serde(flatten)]
    pub metadata: M,
}

impl RpcFailure {
    /// Recognize the error envelope only on an object response.
    pub fn from_reply(value: &serde_json::Value) -> Option<Self> {
        if !value.is_object() {
            return None;
        }
        <Self as serde::Deserialize>::deserialize(value).ok()
    }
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
    let JsonShape::Object { has_error } = shape else {
        return Err(Error::Message("RPC response must be an object".into()));
    };
    if has_error {
        let failure: RpcFailure = serde_json::from_slice(bytes)?;
        return Err(Error::Remote {
            operation: operation.to_owned(),
            message: failure.error.to_string(),
            details: Box::new(serde_json::to_value(failure)?),
        });
    }

    Ok(serde_json::from_slice(bytes)?)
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
        && let Ok(shape @ (JsonShape::Other | JsonShape::Object { has_error: false })) = shape
    {
        return checked_reply(operation, &output.stdout, shape);
    }

    let failure = match &shape {
        Ok(JsonShape::Object { has_error: true }) => {
            Some(serde_json::from_slice::<RpcFailure>(&output.stdout)?)
        }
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

    #[derive(serde::Serialize)]
    struct Diagnostics {
        /// Process exit code, absent if the process was terminated by a signal.
        exit_code: Option<i32>,
        /// Complete JSON evidence when the failed process returned a valid document.
        response: Option<serde_json::Value>,
        /// Bounded standard output excerpt.
        stdout: String,
        /// Bounded standard error excerpt.
        stderr: String,
    }

    Err(Error::Remote {
        operation: operation.to_owned(),
        message,
        details: Box::new(serde_json::to_value(Diagnostics {
            exit_code: output.status.code(),
            response,
            stdout: String::from_utf8_lossy(&output.stdout)
                .chars()
                .take(4096)
                .collect(),
            stderr,
        })?),
    })
}

#[cfg(test)]
mod rpc_tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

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
        assert_eq!(details["response"]["attachment"]["code"], 4);
        let Err(Error::Remote {
            message, details, ..
        }) = decode_rpc_output::<Acknowledgement>("test", output(2, br#"{"accepted":true}"#))
        else {
            panic!("a nonzero exit must fail even with a success document");
        };
        assert_eq!(message, "probe failed");
        assert_eq!(details["exit_code"], 2);
        assert_eq!(details["response"]["accepted"], true);
        Ok(())
    }
}
