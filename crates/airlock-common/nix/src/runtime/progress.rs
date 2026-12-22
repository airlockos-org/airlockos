//! Request diagnostics travel on stderr; stdout remains the command's result protocol.
//! Remote events describe observations only and never supply paths or control decisions.

use crate::wire::string_enum;
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    io::{self, Write},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

mod framing;

mod recording;

pub(crate) use recording::diagnostic;
use recording::observe;
pub use recording::{ProgressSnapshot, RecordedEvent, Recording, record_to, status};

use framing::wire;
pub use framing::{Frames, receive};

const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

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
}

impl Span {
    /// Announce a stage immediately so blocked helpers remain visible to observers.
    pub fn start(stage: &str) -> Self {
        let started = Instant::now();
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
        emit(&event, started);
        Self {
            event,
            started,
            updated: started,
        }
    }

    /// Publish structured observations, at most four times per second unless a stage finishes.
    pub fn update(&mut self, metrics: Metrics) {
        self.event.metrics.merge(metrics);
        self.publish_update();
    }

    fn publish_update(&mut self) {
        if self.updated.elapsed() >= PROGRESS_INTERVAL {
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
    }

    fn publish(&mut self, state: StageState, error: Option<String>) {
        self.event.state = state;
        self.event.timestamp = super::now();
        self.event.elapsed_seconds = self.started.elapsed().as_secs_f64();
        self.event.error = error;
        emit(&self.event, self.started);
        self.updated = Instant::now();
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        if !self.event.state.is_terminal() {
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
    result
}

/// Keep the last published local counters for heartbeat and helper observations.
/// Remote frames go directly to the recorder and never register local stages.
fn emit(event: &Event, started: Instant) {
    ACTIVE.with_borrow_mut(|active| {
        if event.state.is_terminal() {
            active.remove(&event.id);
        } else {
            active.insert(event.id.clone(), (event.clone(), started));
        }
    });
    send(event);
}

fn send(event: &Event) {
    observe(event);
    if let Some(frame) = wire(event) {
        let _ = io::stderr().lock().write_all(frame.as_bytes());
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

/// Reserve one sampling interval on the emitter's monotonic clock.
fn due(last: &mut Option<Instant>, interval: Duration) -> bool {
    if last.is_some_and(|time| time.elapsed() < interval) {
        return false;
    }
    *last = Some(Instant::now());
    true
}

/// Refresh local elapsed durations while helpers block, without claiming byte or build progress.
pub fn heartbeat() {
    if !PULSE.with_borrow_mut(|last| due(last, Duration::from_secs(1))) {
        return;
    }

    ACTIVE.with_borrow(|active| {
        for (event, started) in active.values() {
            let mut pulse = event.clone();
            pulse.state = StageState::Heartbeat;
            pulse.timestamp = super::now();
            pulse.elapsed_seconds = started.elapsed().as_secs_f64();
            send(&pulse);
        }
    });
}

/// Attach bounded helper diagnostics to the innermost local stage, with rate limiting.
fn activity(bytes: &[u8]) {
    if bytes.is_empty() || !ACTIVITY_AT.with_borrow_mut(|last| due(last, PROGRESS_INTERVAL)) {
        return;
    }

    ACTIVE.with_borrow_mut(|active| {
        if let Some((event, started)) = active.values_mut().max_by_key(|(_, start)| *start) {
            event.state = StageState::Progress;
            event.timestamp = super::now();
            event.elapsed_seconds = started.elapsed().as_secs_f64();
            event.metrics.activity = Some(Some(
                String::from_utf8_lossy(bytes).chars().take(1024).collect(),
            ));
            send(event);
        }
    });
}

#[cfg(test)]
mod tests;
