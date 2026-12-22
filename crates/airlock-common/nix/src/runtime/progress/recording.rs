//! Request-local observation history and projection. Only the local request owner
//! selects files. Neither remote clocks nor stage outcomes drive control decisions.
use super::{Event, PROGRESS_INTERVAL, StageState};
use crate::{runtime::now, wire::string_enum};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};

const LOG_LIMIT: usize = 64 * 1024 * 1024;
const STATUS_LIMIT: u64 = 8 * 1024 * 1024;
const HISTORY_LIMIT: usize = 256;
const DISPLAY_LIMIT: usize = 32;

thread_local! {
    static RECORDER: RefCell<Option<Recorder>> = const { RefCell::new(None) };
}

pub(super) fn observe(event: &Event) {
    RECORDER.with_borrow_mut(|recorder| {
        if let Some(recorder) = recorder {
            // Observation failures cannot authorize, fail, or repeat a deployment.
            if let Err(error) = recorder.record(event) {
                eprintln!("progress recording failed: {error}");
            }
        }
    });
}

/// Stage observation augmented with the controller's receipt and ordering information.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecordedEvent {
    /// Observation supplied by the stage emitter.
    #[serde(flatten)]
    event: Event,
    /// Wall-clock time at which the recorder saw this event.
    received_at: f64,
    /// Duration since the recording began, measured on the recorder's clock.
    request_elapsed_seconds: f64,
    /// Position of this observation in the recorder's sequence.
    sequence: u64,
    /// Sequence position of the first observation of this stage.
    started_sequence: u64,
}

string_enum! {
    enum SnapshotSchema ("progress snapshot schema") {
        /// Bounded view of the request's recorded stages.
        V1 => "airlock.progress-status.v1",
    }
}

/// Latest bounded request progress shared by the recorder, dom0 and sys-ctrl.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProgressSnapshot<Observation = RecordedEvent> {
    /// Format of the saved observation.
    schema: SnapshotSchema,
    /// Stage selected for display, including a terminal request when it finishes.
    current: Observation,
    /// Active stages, newest start first and bounded for display.
    active: Vec<Observation>,
    /// Latest observation for every retained stage.
    operations: Vec<Observation>,
    /// Number of observations received by the recorder.
    sequence: u64,
    /// Time at which the recorder last observed actual progress.
    pub last_progress_at: f64,
    /// Time when the current snapshot was published.
    last_observation_at: f64,
    /// Request duration measured on the recorder's monotonic clock.
    request_elapsed_seconds: f64,
    /// Local log paths added when status is read for display.
    #[serde(skip_serializing_if = "Option::is_none")]
    logs: Option<ProgressLogs>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProgressLogs {
    /// Local host or VM holding the recorded logs.
    source: String,
    /// Structured append-only stage log.
    events: std::path::PathBuf,
    /// Helper stderr transcript.
    stderr: std::path::PathBuf,
}

/// A private request event log and its atomically replaced, bounded status projection.
struct Recorder {
    // Directory chosen locally by the request owner, never by incoming events.
    directory: std::path::PathBuf,
    // Append-only detailed event history.
    log: File,
    // Latest event for each stage invocation, retaining completed attempts.
    operations: BTreeMap<String, RecordedEvent>,
    // Total received events, including repeats of a stage's progress.
    sequence: u64,
    // Request start on the controller's own clock.
    started: Instant,
    // Charged event bytes. Saturates when a complete line would exceed the log limit.
    bytes: usize,
    // Status projection publication is throttled independently from event retention.
    snapshot_at: Option<Instant>,
    // Full helper diagnostics, bounded independently from structured events.
    diagnostics: File,
    // Bytes of helper diagnostics retained for this request.
    diagnostic_bytes: usize,
    // Last measured work update; heartbeats do not pretend that work advanced.
    last_progress: f64,
}

impl Recorder {
    fn record(&mut self, event: &Event) -> io::Result<()> {
        self.sequence += 1;
        let received_at = now();
        if event.state != StageState::Heartbeat {
            self.last_progress = received_at;
        }
        let value = RecordedEvent {
            event: event.clone(),
            received_at,
            request_elapsed_seconds: self.started.elapsed().as_secs_f64(),
            sequence: self.sequence,
            started_sequence: self
                .operations
                .get(&event.id)
                .map_or(self.sequence, |old| old.started_sequence),
        };

        self.append(&value)?;
        self.retain(value);
        if self.should_publish(event) {
            self.publish(event)?;
            self.snapshot_at = Some(Instant::now());
        }
        Ok(())
    }

    /// Retain a contiguous prefix of whole event lines. Snapshots continue after the log fills.
    fn append(&mut self, value: &RecordedEvent) -> io::Result<()> {
        if self.bytes == LOG_LIMIT {
            return Ok(());
        }
        let mut line = serde_json::to_vec(value)?;
        line.push(b'\n');
        if line.len() > LOG_LIMIT - self.bytes {
            self.bytes = LOG_LIMIT;
            return Ok(());
        }
        self.log.write_all(&line)?;
        self.bytes += line.len();
        Ok(())
    }

    /// Prefer evicting a finished operation to losing a stage still in progress.
    fn retain(&mut self, value: RecordedEvent) {
        let id = &value.event.id;
        if self.operations.len() >= HISTORY_LIMIT && !self.operations.contains_key(id) {
            let oldest = self
                .operations
                .iter()
                .min_by_key(|(_, event)| (!event.event.state.is_terminal(), event.sequence))
                .map(|(id, _)| id.clone());
            if let Some(id) = oldest {
                self.operations.remove(&id);
            }
        }
        self.operations.insert(id.clone(), value);
    }

    /// Failures and completion of the final active stage always refresh the display.
    fn should_publish(&self, event: &Event) -> bool {
        event.state == StageState::Failed
            || ends_request(event)
            || self
                .snapshot_at
                .is_none_or(|last| last.elapsed() >= PROGRESS_INTERVAL)
            || (event.state.is_terminal()
                && self
                    .operations
                    .values()
                    .all(|item| item.event.state.is_terminal()))
    }

    fn publish(&self, event: &Event) -> io::Result<()> {
        let mut active = Vec::new();
        if !ends_request(event) {
            active.extend(
                self.operations
                    .values()
                    .filter(|item| !item.event.state.is_terminal()),
            );
            active.sort_by_key(|item| std::cmp::Reverse(item.started_sequence));
            active.truncate(DISPLAY_LIMIT);
        }
        let current = active
            .first()
            .copied()
            .or_else(|| self.operations.get(&event.id))
            .ok_or_else(|| io::Error::other("missing latest progress observation"))?;
        let snapshot = ProgressSnapshot {
            schema: SnapshotSchema::V1,
            current,
            active,
            operations: self.operations.values().collect(),
            sequence: self.sequence,
            last_progress_at: self.last_progress,
            last_observation_at: now(),
            request_elapsed_seconds: self.started.elapsed().as_secs_f64(),
            logs: None,
        };
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        serde_json::to_writer(&mut file, &snapshot)?;
        file.persist(self.directory.join("status.json"))
            .map_err(|error| error.error)?;
        Ok(())
    }
}

fn ends_request(event: &Event) -> bool {
    matches!(event.stage.as_str(), "request" | "activation") && event.state.is_terminal()
}

/// Own a recorder on the thread that installed it. Drop nested recorders in reverse order.
/// Live status and logs are diagnostics and confer no deployment authority.
pub struct Recording {
    // Restore an enclosing recorder after nested work or unwinding.
    previous: Option<Recorder>,
    // A thread-local guard must restore the recorder on the thread that installed it.
    local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Drop for Recording {
    fn drop(&mut self) {
        let previous = self.previous.take();
        RECORDER.with_borrow_mut(|recorder| {
            *recorder = previous;
        });
    }
}

/// Start a fresh private log in a locally selected request directory.
pub fn record_to(directory: &Path) -> io::Result<Recording> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let create = |name: &str| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(name))
    };
    let recorder = Recorder {
        directory: directory.into(),
        log: create("events.jsonl")?,
        operations: BTreeMap::new(),
        sequence: 0,
        started: Instant::now(),
        bytes: 0,
        diagnostics: create("tools.stderr.log")?,
        diagnostic_bytes: 0,
        snapshot_at: None,
        last_progress: now(),
    };
    let previous = RECORDER.replace(Some(recorder));
    Ok(Recording {
        previous,
        local: std::marker::PhantomData,
    })
}

/// Read the latest snapshot without mutating the request or interpreting diagnostics as decisions.
pub fn status(directory: &Path) -> io::Result<Option<ProgressSnapshot>> {
    let mut value: ProgressSnapshot =
        match crate::state::read_json(&directory.join("status.json"), STATUS_LIMIT) {
            Ok(value) => value,
            Err(crate::Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(crate::Error::Io { source, .. }) => return Err(source),
            Err(error) => return Err(io::Error::other(error)),
        };
    value.logs = Some(ProgressLogs {
        source: fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_default()
            .trim()
            .into(),
        events: directory.join("events.jsonl"),
        stderr: directory.join("tools.stderr.log"),
    });
    Ok(Some(value))
}

/// Retain helper stderr in the current private request log, independently of progress sampling.
pub(crate) fn diagnostic(bytes: &[u8]) {
    RECORDER.with_borrow_mut(|recorder| {
        if let Some(recorder) = recorder {
            let count = bytes
                .len()
                .min(LOG_LIMIT.saturating_sub(recorder.diagnostic_bytes));
            if recorder.diagnostics.write_all(&bytes[..count]).is_ok() {
                recorder.diagnostic_bytes += count;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::progress::Span;

    #[test]
    fn status_distinguishes_absence_from_redirected_or_truncated_observations() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path();
        assert!(status(directory)?.is_none());
        let _recording = record_to(directory)?;
        Span::start("request").complete();
        let status_path = directory.join("status.json");
        let saved = directory.join("saved.json");
        fs::rename(&status_path, &saved)?;
        std::os::unix::fs::symlink(&saved, &status_path)?;
        assert!(status(directory).is_err());
        fs::rename(&saved, &status_path)?;
        let mut bytes = fs::read(&status_path)?;
        bytes.resize(STATUS_LIMIT as usize, b' ');
        bytes.push(b'!');
        fs::write(status_path, bytes)?;
        assert!(status(directory).is_err());
        Ok(())
    }

    #[test]
    fn full_event_log_keeps_complete_lines_and_does_not_stop_status_or_helper_logs()
    -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let _recording = record_to(temporary.path())?;
        let span = Span::start("request");
        let log = temporary.path().join("events.jsonl");
        let before = fs::read(&log)?;
        RECORDER.with_borrow_mut(|slot| slot.as_mut().unwrap().bytes = LOG_LIMIT - 1);
        diagnostic(b"retained stderr");
        span.complete();

        assert_eq!(fs::read(log)?, before);
        assert_eq!(
            fs::read(temporary.path().join("tools.stderr.log"))?,
            b"retained stderr"
        );
        let snapshot = status(temporary.path())?.unwrap();
        assert_eq!(snapshot.current.event.state, StageState::Completed);
        assert!(snapshot.active.is_empty());
        Ok(())
    }
}
