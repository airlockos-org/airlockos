//! Bounded stderr frames. Only complete validated lines are observations.
//! Everything else is preserved as ordinary helper output.
use super::{Event, Metrics, activity, observe};
use std::io::{self, Write};

pub(super) const PREFIX: &str = "@airlock-progress ";

// Leave room for framing below Linux PIPE_BUF; shared stderr writers must not interleave JSON.
const MAX_EVENT: usize = 4000;

/// Encode one atomic pipe write, retaining full local diagnostics but bounding remote detail text.
pub(super) fn wire(event: &Event) -> Option<String> {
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
        for piece in bytes.split_inclusive(|byte| *byte == b'\n') {
            let complete = piece.ends_with(b"\n");
            let content = piece.strip_suffix(b"\n").unwrap_or(piece);
            if self.passthrough || content.len() > MAX_EVENT + PREFIX.len() - self.pending.len() {
                diagnostics.append(&mut self.pending);
                diagnostics.extend_from_slice(piece);
                self.passthrough = !complete;
                continue;
            }

            self.pending.extend_from_slice(content);
            if !complete {
                continue;
            }

            if !receive(&self.pending) {
                activity(&self.pending);
                diagnostics.extend_from_slice(&self.pending);
                diagnostics.push(b'\n');
            } else if !forward {
                self.pending.push(b'\n');
                let _ = io::stderr().lock().write_all(&self.pending);
            }
            self.pending.clear();
        }
        diagnostics
    }

    /// Return the final incomplete line as diagnostics, never as a progress frame.
    pub fn finish(&mut self) -> Vec<u8> {
        self.passthrough = false;
        std::mem::take(&mut self.pending)
    }
}
