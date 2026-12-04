//! Request diagnostics travel on stderr; stdout remains the command's result protocol.
//! Remote events describe observations only and never supply paths or control decisions.

use crate::wire::string_enum;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use serde_json::{Value, json};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const PREFIX: &str = "@airlock-progress ";
// Leave room for framing below Linux PIPE_BUF; shared stderr writers must not interleave JSON.
const MAX_EVENT: usize = 4000;
static NEXT: AtomicU64 = AtomicU64::new(1);

string_enum! {
    /// Wire version carried by structured diagnostics on stderr.
    pub enum EventSchema ("progress event schema") {
        /// Scoped stage timing and observations.
        V1 => "airlock.progress.v1",
    }
}

string_enum! {
    /// Lifecycle of an observed stage, independent of deployment authority.
    pub enum StageState ("progress stage state") {
        /// An operation started.
        Started => "started",
        /// New measured work was observed.
        Progress => "progress",
        /// An ongoing stage remains alive without new measured work.
        Heartbeat => "heartbeat",
        /// The stage completed successfully.
        Completed => "completed",
        /// The stage failed or was interrupted.
        Failed => "failed",
    }
}

impl StageState {
    /// Return whether the stage has no more work after this observation.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

thread_local! {
    static RECORDER: RefCell<Option<Recorder>> = const { RefCell::new(None) };
    static ACTIVE: RefCell<BTreeMap<String, (Event, Instant)>> = const { RefCell::new(BTreeMap::new()) };
    static ACTIVITY_AT: RefCell<Option<Instant>> = const { RefCell::new(None) };
    static PULSE: RefCell<Option<Instant>> = const { RefCell::new(None) };
}

/// Why an evaluation can use a narrower source projection, or requires the complete snapshot.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EvaluationScope {
    /// Ordinary Nix modules can observe arbitrary captured files, including their absence.
    FullSnapshot,
    /// Native compilation reads an explicit crate projection and never imports user VM modules.
    Hermit {
        /// Supported native capability profile; the existing Hermit catalogue owns its files.
        application: String,
    },
}

/// Evaluation decision reported when a component realization starts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ComponentProgress {
    /// Component selected for evaluation.
    pub component: String,
    /// Whether the saved derivation could be reused.
    pub reused_evaluation: bool,
    /// Source boundary used for the evaluation.
    pub scope: EvaluationScope,
    /// Explanation for repeating or reusing evaluation.
    pub reuse_reason: String,
    /// Explanation for selecting this source boundary.
    pub capture_reason: String,
}

/// Well-known progress counters shared by emitters and status readers.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Metrics {
    /// Bytes written or received so far, when the producer knows.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub bytes_completed: Option<Option<u64>>,
    /// Expected bytes in the operation, including an explicitly unknown total.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub bytes_total: Option<Option<u64>>,
    /// Number of objects processed so far.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objects_completed: Option<u64>,
    /// Number of objects covered by this stage.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objects_total: Option<u64>,
    /// Number of objects requested from the sender.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objects_to_transfer: Option<u64>,
    /// Number of objects already available to the receiver.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objects_reused: Option<u64>,
    /// Number of physical segments read to build the view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments_read: Option<u64>,
    /// Number of retained indexes read to build the view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub indexes_reused: Option<u64>,
    /// Store path or name of the current object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Latest reported diagnostic activity.
    #[serde(
        default,
        deserialize_with = "crate::wire::present",
        skip_serializing_if = "Option::is_none"
    )]
    activity: Option<Option<String>>,
    /// True when a transport omitted the rest of the metrics to stay within its frame limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    details_truncated: Option<bool>,
    /// Component evaluation feedback when the stage evaluates a retained source.
    #[serde(flatten)]
    pub evaluation: Option<ComponentProgress>,
}

impl Metrics {
    fn merge(&mut self, update: Self) {
        self.bytes_completed = update.bytes_completed.or(self.bytes_completed);
        self.bytes_total = update.bytes_total.or(self.bytes_total);
        self.objects_completed = update.objects_completed.or(self.objects_completed);
        self.objects_total = update.objects_total.or(self.objects_total);
        self.objects_to_transfer = update.objects_to_transfer.or(self.objects_to_transfer);
        self.objects_reused = update.objects_reused.or(self.objects_reused);
        self.segments_read = update.segments_read.or(self.segments_read);
        self.indexes_reused = update.indexes_reused.or(self.indexes_reused);
        if update.object.is_some() {
            self.object = update.object;
        }
        if update.activity.is_some() {
            self.activity = update.activity;
        }
        self.details_truncated = update.details_truncated.or(self.details_truncated);
        if update.evaluation.is_some() {
            self.evaluation = update.evaluation;
        }
    }
}

/// One locally timed stage event. Wall timestamps are informational across VMs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Version identifying this diagnostic protocol.
    pub schema: EventSchema,
    /// Span identity qualified by emitter, process, start time and local sequence.
    pub id: String,
    /// VM or computer which measured the duration.
    pub source: String,
    /// Concrete operation, such as packing or receiving artifacts.
    pub stage: String,
    /// Stage lifecycle: started, progress, heartbeat, completed or failed.
    pub state: StageState,
    /// Emitter's wall-clock Unix seconds, never subtracted across machines.
    pub timestamp: f64,
    /// Duration measured with the emitter's monotonic clock.
    pub elapsed_seconds: f64,
    /// Measured counters or a bounded current activity description.
    pub metrics: Metrics,
    /// Error associated with a failed stage.
    pub error: Option<String>,
}

/// A running stage; dropping an unfinished span records interruption rather than success.
pub struct Span {
    // Last emitted stage observation, including its most recent counters.
    event: Event,
    // Monotonic stage start, independent of wall-clock corrections.
    started: Instant,
    // Last counter publication, limiting disk and transport overhead.
    updated: Instant,
    // Whether a terminal event has already been emitted.
    finished: bool,
}

impl Span {
    /// Announce a stage immediately so blocked helpers remain visible to observers.
    pub fn start(stage: &str) -> Self {
        let source = fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_owned();
        let event = Event {
            schema: EventSchema::V1,
            id: format!(
                "{source}:{pid}:{time}:{sequence}",
                pid = std::process::id(),
                time = super::now(),
                sequence = NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            source,
            stage: stage.into(),
            state: StageState::Started,
            timestamp: super::now(),
            elapsed_seconds: 0.0,
            metrics: Metrics::default(),
            error: None,
        };
        emit(&event);
        Self {
            event,
            started: Instant::now(),
            updated: Instant::now(),
            finished: false,
        }
    }

    /// Publish structured observations, at most four times per second unless a stage finishes.
    pub fn update(&mut self, metrics: Metrics) {
        self.event.metrics.merge(metrics);
        self.publish_update();
    }

    fn publish_update(&mut self) {
        if self.updated.elapsed() >= Duration::from_millis(250) {
            self.publish(StageState::Progress, None);
        }
    }

    /// Record bytes processed and the expected payload size for a transfer stage.
    pub fn update_bytes(&mut self, completed: u64, total: u64) {
        self.event.metrics.bytes_completed = Some(Some(completed));
        self.event.metrics.bytes_total = Some(Some(total));
        self.publish_update();
    }

    /// Identify the object currently moving through the artifact transport.
    pub fn object(&mut self, object: &str) {
        self.event.metrics.object = Some(object.into());
        self.publish_update();
    }

    /// Return the elapsed duration on this emitter's monotonic clock.
    pub fn elapsed_seconds(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Close a successful stage and retain its final counters.
    pub fn complete(mut self) {
        self.publish(StageState::Completed, None);
        self.finished = true;
    }

    fn publish(&mut self, state: StageState, error: Option<String>) {
        self.event.state = state;
        self.event.timestamp = super::now();
        self.event.elapsed_seconds = self.started.elapsed().as_secs_f64();
        self.event.error = error;
        emit(&self.event);
        self.updated = Instant::now();
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(
                StageState::Failed,
                Some("stage interrupted before completion".into()),
            );
        }
    }
}

/// Measure an operation's success or failure without changing its return value.
pub fn phase<T, E: std::fmt::Display>(
    stage: &str,
    operation: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let mut span = Span::start(stage);
    let result = operation();
    span.publish(
        if result.is_ok() {
            StageState::Completed
        } else {
            StageState::Failed
        },
        result
            .as_ref()
            .err()
            .map(|error| error.to_string().chars().take(4096).collect()),
    );
    span.finished = true;
    result
}

fn emit(event: &Event) {
    ACTIVE.with_borrow_mut(|active| {
        if event.state.is_terminal() {
            active.remove(&event.id);
        } else if event.state != StageState::Heartbeat {
            let started = active
                .get(&event.id)
                .map(|(_, start)| *start)
                .unwrap_or_else(Instant::now);
            active.insert(event.id.clone(), (event.clone(), started));
        }
    });
    observe(event);
    if let Some(frame) = wire(event) {
        let _ = io::stderr().lock().write_all(frame.as_bytes());
    }
}

/// Encode one atomic pipe write, retaining full local diagnostics but bounding remote detail text.
fn wire(event: &Event) -> Option<String> {
    let mut event = event.clone();
    event.error = event.error.map(|error| error.chars().take(512).collect());
    if let Some(Some(activity)) = &mut event.metrics.activity {
        *activity = activity.chars().take(256).collect();
    }
    let mut bytes = serde_json::to_string(&event).ok()?;
    if bytes.len() > MAX_EVENT {
        event.metrics = Metrics {
            details_truncated: Some(true),
            ..Metrics::default()
        };
        bytes = serde_json::to_string(&event).ok()?;
    }
    (bytes.len() <= MAX_EVENT).then(|| format!("{PREFIX}{bytes}\n"))
}

/// Accept a bounded remote diagnostic frame. It carries no authorization or filesystem coordinates.
pub fn receive(line: &[u8]) -> bool {
    let Some(bytes) = line.strip_prefix(PREFIX.as_bytes()) else {
        return false;
    };
    if bytes.len() > MAX_EVENT {
        return false;
    }
    let Ok(event) = serde_json::from_slice::<Event>(bytes) else {
        return false;
    };
    if event.id.len() > 256
        || event.source.len() > 128
        || event.stage.len() > 128
        || !event.elapsed_seconds.is_finite()
        || event.elapsed_seconds < 0.0
        || !event.timestamp.is_finite()
    {
        return false;
    }
    observe(&event);
    true
}

fn observe(event: &Event) {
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
    // Bytes already written, bounding storage for one request.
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
        if self.operations.len() >= 256 && !self.operations.contains_key(&event.id) {
            let oldest = self
                .operations
                .iter()
                .min_by_key(|(_, event)| (!event.event.state.is_terminal(), event.sequence))
                .map(|(id, _)| id.clone());
            if let Some(id) = oldest {
                self.operations.remove(&id);
            }
        }
        self.sequence += 1;
        if event.state != StageState::Heartbeat {
            self.last_progress = super::now();
        }
        let value = RecordedEvent {
            event: event.clone(),
            received_at: super::now(),
            request_elapsed_seconds: self.started.elapsed().as_secs_f64(),
            sequence: self.sequence,
            started_sequence: self
                .operations
                .get(&event.id)
                .map_or(self.sequence, |old| old.started_sequence),
        };
        let bytes = serde_json::to_vec(&value)?;
        if self.bytes < 64 * 1024 * 1024 {
            self.log.write_all(&bytes)?;
            self.log.write_all(b"\n")?;
            self.bytes += bytes.len() + 1;
        }
        self.operations.insert(event.id.clone(), value.clone());
        let terminal =
            matches!(event.stage.as_str(), "request" | "activation") && event.state.is_terminal();
        let mut active = self
            .operations
            .values()
            .filter(|event| !terminal && !event.event.state.is_terminal())
            .collect::<Vec<_>>();
        active.sort_by_key(|event| std::cmp::Reverse(event.started_sequence));
        active.truncate(32);
        if !terminal
            && event.state != StageState::Failed
            && !active.is_empty()
            && self
                .snapshot_at
                .is_some_and(|last| last.elapsed() < Duration::from_millis(250))
        {
            return Ok(());
        }
        self.snapshot_at = Some(Instant::now());
        let snapshot = ProgressSnapshot {
            schema: SnapshotSchema::V1,
            current: active.first().copied().unwrap_or(&value),
            active,
            operations: self.operations.values().collect(),
            sequence: self.sequence,
            last_progress_at: self.last_progress,
            last_observation_at: super::now(),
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

/// Own a request recorder until the calling operation finishes.
pub struct Recording {
    // Restore an enclosing recorder after nested work or unwinding.
    previous: Option<Recorder>,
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
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("events.jsonl"))?;
    let diagnostics = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("tools.stderr.log"))?;
    let recorder = Recorder {
        directory: directory.into(),
        log,
        operations: BTreeMap::new(),
        sequence: 0,
        started: Instant::now(),
        bytes: 0,
        diagnostics,
        diagnostic_bytes: 0,
        snapshot_at: None,
        last_progress: super::now(),
    };
    let previous = RECORDER.replace(Some(recorder));
    Ok(Recording { previous })
}

/// Read the latest snapshot without mutating the request or interpreting diagnostics as decisions.
pub fn status(directory: &Path) -> io::Result<Option<ProgressSnapshot>> {
    match File::open(directory.join("status.json")) {
        Ok(file) => {
            let mut value: ProgressSnapshot =
                serde_json::from_reader(file.take(8 * 1024 * 1024)).map_err(io::Error::other)?;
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
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Consume bounded stderr lines while preserving diagnostics and forwarding progress frames.
/// Each capture owns its buffer so simultaneous helpers cannot splice their events together.
#[derive(Default)]
pub struct Frames {
    // Incomplete stderr line; oversized lines are passed through as ordinary diagnostics.
    pending: Vec<u8>,
    // Oversized lines are plain diagnostics and cannot become truncated valid events.
    passthrough: bool,
}

impl Frames {
    /// Record complete progress frames and return ordinary diagnostics. Set
    /// `forward` when the caller already forwards the original stderr bytes;
    /// otherwise recognized frames are forwarded here, without duplication.
    pub fn push(&mut self, bytes: &[u8], forward: bool) -> Vec<u8> {
        let mut diagnostics = Vec::new();
        for byte in bytes {
            if self.passthrough {
                diagnostics.push(*byte);
                if *byte == b'\n' {
                    self.passthrough = false;
                }
            } else if *byte == b'\n' {
                let progress = receive(&self.pending);
                if !progress {
                    activity(&self.pending);
                    diagnostics.extend_from_slice(&self.pending);
                    diagnostics.push(b'\n');
                } else if !forward {
                    let _ = io::stderr()
                        .lock()
                        .write_all(&[self.pending.as_slice(), b"\n"].concat());
                }
                self.pending.clear();
            } else {
                self.pending.push(*byte);
                if self.pending.len() > MAX_EVENT + PREFIX.len() {
                    diagnostics.append(&mut self.pending);
                    self.passthrough = true;
                }
            }
        }
        diagnostics
    }

    /// Return the final incomplete line as diagnostics, never as a progress frame.
    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

/// Count bytes accepted by a writer without buffering or inventing a completion percentage.
pub struct CountingWriter<'a, W> {
    // Original writer, including its normal error and backpressure behavior.
    writer: W,
    // Stage whose measured byte counters are updated.
    span: &'a mut Span,
    // Number of bytes successfully written.
    completed: u64,
    // Exact negotiated byte total for this payload.
    total: u64,
}

impl<'a, W: Write> CountingWriter<'a, W> {
    /// Start counting one known-size payload on an existing stage.
    pub fn new(writer: W, span: &'a mut Span, total: u64) -> Self {
        Self {
            writer,
            span,
            completed: 0,
            total,
        }
    }
}

impl<W: Write> Write for CountingWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.writer.write(bytes)?;
        self.completed += count as u64;
        self.span.update_bytes(self.completed, self.total);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// Refresh local elapsed durations while helpers block, without claiming byte or build progress.
pub fn heartbeat() {
    let due = PULSE.with_borrow_mut(|last| {
        if last.is_some_and(|last| last.elapsed() < Duration::from_secs(1)) {
            return false;
        }
        *last = Some(Instant::now());
        true
    });
    if !due {
        return;
    }
    let events = ACTIVE.with_borrow(|active| {
        active
            .values()
            .map(|(event, started)| {
                let mut event = event.clone();
                event.state = StageState::Heartbeat;
                event.timestamp = super::now();
                event.elapsed_seconds = started.elapsed().as_secs_f64();
                event
            })
            .collect::<Vec<_>>()
    });
    for event in events {
        emit(&event);
    }
}

/// Attach bounded helper diagnostics to the innermost local stage, with rate limiting.
fn activity(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let due = ACTIVITY_AT.with_borrow_mut(|last| {
        if last.is_some_and(|last| last.elapsed() < Duration::from_millis(250)) {
            return false;
        }
        *last = Some(Instant::now());
        true
    });
    if !due {
        return;
    }
    let event = ACTIVE.with_borrow(|active| {
        active
            .values()
            .max_by_key(|(_, start)| *start)
            .map(|(event, start)| {
                let mut event = event.clone();
                event.state = StageState::Progress;
                event.timestamp = super::now();
                event.elapsed_seconds = start.elapsed().as_secs_f64();
                event.metrics.activity = Some(Some(
                    String::from_utf8_lossy(bytes).chars().take(1024).collect(),
                ));
                event
            })
    });
    if let Some(event) = event {
        emit(&event);
    }
}

/// Retain helper stderr in the current private request log, independently of progress sampling.
pub(crate) fn diagnostic(bytes: &[u8]) {
    RECORDER.with_borrow_mut(|recorder| {
        if let Some(recorder) = recorder {
            let count = bytes
                .len()
                .min((64 * 1024 * 1024usize).saturating_sub(recorder.diagnostic_bytes));
            if recorder.diagnostics.write_all(&bytes[..count]).is_ok() {
                recorder.diagnostic_bytes += count;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Frames survive arbitrary pipe boundaries; remote clocks never determine durations or approval.
    #[test]
    fn frames_publish_progress_and_failure_without_changing_authority() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let _recording = record_to(temporary.path())?;
        let result = phase("request", || -> Result<(), io::Error> {
            let span = Span::start("building_system");
            let mut remote = span.event.clone();
            remote.id = "dom0:receive:1".into();
            remote.source = "dom0".into();
            remote.stage = "receiving_payload".into();
            remote.timestamp = super::super::now() + 86400.0;
            remote.elapsed_seconds = 2.5;
            remote.metrics =
                serde_json::from_value(json!({"bytes_completed":10,"bytes_total":20}))?;
            let frame = format!("{PREFIX}{}\n", serde_json::to_string(&remote)?);
            let mut frames = Frames::default();
            for chunk in frame.as_bytes().chunks(7) {
                frames.push(chunk, true);
            }
            let events = fs::read_to_string(temporary.path().join("events.jsonl"))?;
            let observed: Value = serde_json::from_str(events.lines().last().unwrap())?;
            assert_eq!(observed["stage"], "receiving_payload");
            assert_eq!(observed["elapsed_seconds"], 2.5);
            assert_eq!(observed["metrics"]["bytes_completed"], 10);
            assert!(observed.get("decision").is_none());
            remote.state = StageState::Failed;
            remote.error = Some("receiver rejected checksum".into());
            assert!(receive(
                format!("{PREFIX}{}", serde_json::to_string(&remote)?).as_bytes()
            ));
            span.complete();
            Err(io::Error::other("transfer failed"))
        });
        assert!(result.is_err());
        let observed = serde_json::to_value(status(temporary.path())?.unwrap())?;
        assert_eq!(observed["current"]["state"], "failed");
        assert_eq!(observed["current"]["error"], "transfer failed");
        assert!(observed["active"].as_array().unwrap().is_empty());
        assert!(!receive(b"@airlock-progress {}"));
        let mut large = Span::start("bounded_diagnostics");
        large.event.error = Some("界".repeat(4000));
        large.event.metrics.activity = Some(Some("界".repeat(4000)));
        let encoded = wire(&large.event).unwrap();
        assert!(encoded.len() <= 4096);
        assert!(receive(encoded.trim_end().as_bytes()));
        large.complete();
        for path in ["events.jsonl", "status.json", "tools.stderr.log"] {
            assert_eq!(
                fs::metadata(temporary.path().join(path))?
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        Ok(())
    }

    /// A blocked real child still emits heartbeats, and its stderr remains available after failure.
    #[test]
    fn blocked_helpers_keep_elapsed_status_and_stderr() -> io::Result<()> {
        let temporary = tempfile::tempdir()?;
        let _recording = record_to(temporary.path())?;
        let mut span = Span::start("building_system");
        let result = super::super::process::run(
            std::process::Command::new(std::env::current_exe()?).args([
                "--ignored",
                "--exact",
                "runtime::progress::tests::progress_child",
                "--nocapture",
            ]),
            None,
            Some(Duration::from_secs(10)),
        )
        .map_err(io::Error::other)?;
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stderr).contains(PREFIX));
        let observed = serde_json::to_value(status(temporary.path())?.unwrap())?;
        assert!(observed["current"]["elapsed_seconds"].as_f64().unwrap() >= 1.0);
        assert!(
            observed["last_observation_at"].as_f64().unwrap()
                >= observed["last_progress_at"].as_f64().unwrap()
        );
        assert!(
            fs::read_to_string(temporary.path().join("tools.stderr.log"))?
                .contains("fixture compiler error")
        );
        span.update_bytes(0, 1);
        drop(span);
        assert_eq!(
            status(temporary.path())?.unwrap().current.event.state,
            StageState::Failed
        );
        Ok(())
    }

    /// Subprocess fixture used by the bounded transport test above.
    #[test]
    #[ignore = "child fixture invoked by blocked_helpers_keep_elapsed_status_and_stderr"]
    fn progress_child() {
        let _span = Span::start("child_build");
        eprintln!("fixture compiler error");
        std::thread::sleep(Duration::from_millis(1200));
        panic!("expected child failure");
    }
}
