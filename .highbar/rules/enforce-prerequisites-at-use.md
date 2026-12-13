In first-party Airlock Rust, enforce every required authorization,
readiness or ownership check at the operation that depends on it. A caller
must be unable to skip the check, substitute a different target or reuse
evidence after it expires.

Perform the check inside the operation or require an opaque value that
only the checking code can construct. Derive the action and target from
that value or verify that they match. If validity depends on a lock,
generation or live instance, retain the guard or recheck validity at the
point of use.

## Example

Before starting a dependent VM, the scheduler must establish that its
provider is ready. A name from the running VM list proves only that the VM
is running. Accept readiness evidence for the selected provider and
generation, or perform the required probes before dispatch.

## Review

Identify the required check and the operation it protects. Show a concrete
call path, permitted API call or sequence of events that lets the operation
proceed with missing, mismatched or stale evidence. A raw identifier inside
an implementation that already enforces the check is fine.