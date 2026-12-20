In first-party Airlock Rust, when related state must change together,
define what must agree and when the update becomes committed. Readers
must observe a consistent version or recognize an incomplete update
before relying on it.

Coordinate writers to prevent stale or concurrent updates from losing
committed changes. For persistent state, retain enough durable information
to recover safely after interruption, even if recovery itself is interrupted.
Use existing transaction, journal or generation guarantees where sufficient.

## Example

Dom0 publishes a deployment record and its matching configuration receipt.
If publication stops between the two writes, status must not present the
new deployment and the old receipt as one completed update. It can read
both from a single committed generation or detect the mismatch and report
that the update is incomplete.

## Review

Identify the invariant, the writers and the reader or recovery decision
that depends on it. Show a concrete interruption or ordering of operations
that allows a mixed version to be accepted or a committed update to be
lost. Account for existing coordination and recovery guarantees. Separate
writes alone do not establish a violation.