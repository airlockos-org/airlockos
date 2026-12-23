//! Deployment diagnostics are required before returning a command result.
//! A failed launch or failed supervision has no observed exit status.
use super::*;
use serde::Serialize;

#[derive(Serialize)]
struct CommandLog<'a> {
    /// Executable supplied to the runner, displayed as text.
    program: Cow<'a, str>,
    /// Arguments passed without shell interpretation.
    args: Vec<Cow<'a, str>>,
    /// Exit code when the helper exited normally.
    status: Option<i32>,
    /// Whether output or runtime limits interrupted the helper.
    limited: bool,
    /// Captured standard output with lossy decoding for display.
    stdout: Cow<'a, str>,
    /// Captured standard error with lossy decoding for display.
    stderr: Cow<'a, str>,
    /// Spawn or supervision failure, distinct from an observed process exit.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Elapsed wall time including descendant cleanup.
    elapsed_seconds: f64,
}

impl Deployment {
    pub(super) fn save_evidence(&self, prefix: &str, record: &impl Serialize) -> Result<()> {
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        crate::state::save(&self.commands().join(format!("{prefix}-{id}.json")), record)
    }

    pub(super) fn record(
        &self,
        program: &OsStr,
        args: &[OsString],
        outcome: &Result<Captured>,
        elapsed: Duration,
    ) -> Result<()> {
        let child = outcome.as_ref().ok();
        let record = CommandLog {
            program: program.to_string_lossy(),
            args: args.iter().map(|arg| arg.to_string_lossy()).collect(),
            status: child.and_then(|c| c.status.code()),
            limited: child.is_some_and(|c| c.limited),
            stdout: child
                .map(|c| String::from_utf8_lossy(&c.stdout))
                .unwrap_or_default(),
            stderr: child
                .map(|c| String::from_utf8_lossy(&c.stderr))
                .unwrap_or_default(),
            error: outcome.as_ref().err().map(|error| format!("{error:#}")),
            elapsed_seconds: elapsed.as_secs_f64(),
        };
        self.save_evidence("command", &record)
    }
}
