In first-party Airlock Rust, distinguish requested, attempted and completed
effects. Record or report completion only when sufficient evidence
establishes the intended outcome. Avoid redundant checks when an existing
API guarantee or authoritative response already establishes that outcome.

An error, timeout, interruption or lost reply may leave the outcome
uncertain. Preserve that uncertainty wherever subsequent decisions depend
on it, including across restart and recovery.

Before repeating an uncertain operation, reconcile its outcome or establish
that repetition is safe.

## Example

A private-volume copy succeeds, but the coordinator loses the reply.
Repeating the copy during recovery could overwrite subsequent user data.
Preserve the uncertain outcome until the coordinator can establish whether
repetition is safe.

## Review

Identify the intended effect, the available evidence and the decision that
depends on it. Show a concrete sequence of events that permits premature
completion, incorrect failure reporting or unsafe repetition. Account for
any reconciliation or idempotency guarantee that makes a retry safe.