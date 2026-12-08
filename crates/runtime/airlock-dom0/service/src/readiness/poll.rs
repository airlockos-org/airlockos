//! Dom0 guest readiness waits use one monotonic budget for commands, retries and acceptance.

use airlock_deployment_core::boot::acceptance::timely_observation;
use anyhow::{Result, ensure};
use std::{
    thread,
    time::{Duration, Instant},
};

/// Outcome of one boot or deployment readiness check.
pub(crate) enum Probe<T> {
    /// Evidence collected by this attempt. The wait checks its completion time.
    Ready(
        /// Value to release to the waiter on timely completion.
        T,
    ),
    /// Minimum delay before repeating this particular check.
    RetryAfter(
        /// Selected by the probe according to the guest and its observed state.
        Duration,
    ),
}

/// One readiness window, beginning immediately before the first attempt.
pub(crate) struct Deadline {
    /// Monotonic origin shared by all probes in this wait.
    start: Instant,
    /// Total time allowed from the origin.
    budget: Duration,
}

impl Deadline {
    fn remaining(&self) -> Duration {
        self.budget.saturating_sub(self.start.elapsed())
    }

    /// Limit each external command immediately before dispatch.
    pub(crate) fn command_timeout(&self, cap: Duration) -> Result<Duration> {
        let remaining = self.remaining();
        ensure!(!remaining.is_zero(), "guest readiness deadline expired");
        Ok(remaining.min(cap))
    }
}

/// Return None on expiry. The caller can publish evidence only after it is returned here.
pub(crate) fn wait<T>(
    budget: Duration,
    mut probe: impl FnMut(&Deadline) -> Result<Probe<T>>,
) -> Result<Option<T>> {
    let deadline = Deadline {
        start: Instant::now(),
        budget,
    };
    while !deadline.remaining().is_zero() {
        let observation = probe(&deadline);
        let Some(outcome) = timely_observation(
            observation,
            deadline.start.elapsed().as_nanos(),
            budget.as_nanos(),
        ) else {
            break;
        };
        match outcome? {
            Probe::Ready(evidence) => return Ok(Some(evidence)),
            Probe::RetryAfter(delay) => thread::sleep(delay.min(deadline.remaining())),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_success_cannot_release_a_waiter() -> Result<()> {
        let result = wait(Duration::from_millis(20), |deadline| {
            thread::sleep(deadline.remaining());
            Ok(Probe::Ready(()))
        })?;
        assert_eq!(result, None);
        Ok(())
    }
}
