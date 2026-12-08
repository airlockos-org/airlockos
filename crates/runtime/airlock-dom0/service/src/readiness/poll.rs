//! Dom0 guest readiness waits use one monotonic budget for commands, retries and acceptance.

use airlock_deployment_core::boot::acceptance::timely_observation;
use anyhow::{Result, ensure};
use std::{
    task::Poll,
    thread,
    time::{Duration, Instant},
};

/// Pause after an unsuccessful guest readiness check in boot or deployment.
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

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
    mut probe: impl FnMut(&Deadline) -> Result<Poll<T>>,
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
            Poll::Ready(evidence) => return Ok(Some(evidence)),
            Poll::Pending => thread::sleep(RETRY_INTERVAL.min(deadline.remaining())),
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
            Ok(Poll::Ready(()))
        })?;
        assert_eq!(result, None);
        Ok(())
    }
}
