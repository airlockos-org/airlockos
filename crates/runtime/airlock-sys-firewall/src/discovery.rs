//! Timing boundary for the single XenStore client directory request.

/// Match Hermit's directory cap without relaxing value reads or watch polling.
const DIRECTORY_TIMEOUT_NS: u64 = 2_000_000_000;

/// Return the directory length and the time at which it was observed. Xen can
/// deschedule us after the final ring copy. Check the clock again before acting
/// on either a client list or a confirmed absence. Never replay a failed read.
pub(super) fn read<E>(
    clock: impl Fn() -> u64,
    request: impl FnOnce(u64) -> Result<usize, E>,
    timeout: E,
) -> Result<(usize, u64), E> {
    let start = clock();
    let deadline = start.saturating_add(DIRECTORY_TIMEOUT_NS);
    let length = request(deadline)?;
    let observed = clock();
    if !(start..deadline).contains(&observed) {
        return Err(timeout);
    }
    Ok((length, observed))
}

#[cfg(test)]
mod tests {
    use super::read;
    use std::cell::Cell;

    #[test]
    fn delayed_reply_uses_the_completion_clock_and_expires_at_the_deadline() {
        let now = Cell::new(17);
        let lookup = |elapsed: u64, result| {
            now.set(17);
            read(
                || now.get(),
                |deadline| {
                    assert_eq!(deadline, 2_000_000_017);
                    now.set(17 + elapsed);
                    result
                },
                "timeout",
            )
        };
        assert_eq!(lookup(1_503_091_654, Ok(4)), Ok((4, 1_503_091_671)));
        assert_eq!(lookup(1_999_999_999, Ok(0)), Ok((0, 2_000_000_016)));
        assert_eq!(lookup(2_000_000_000, Ok(0)), Err("timeout"));
        assert_eq!(lookup(2_200_000_000, Ok(4)), Err("timeout"));
        assert_eq!(lookup(1, Err("transport")), Err("transport"));
    }
}
