In first-party Airlock Rust and Cargo manifests, group decisions and state
that must change together. Give each responsibility a clear owner. Keep
independent concerns separate so that changing one does not force changes
to the others.

Make coordination between components explicit. Callers should be able to
use an operation without knowing its internal representation or the order
of its private steps. Use the smallest boundary that makes the change
local, whether a function, type, module or crate. Preserve independent
validation, privilege boundaries and recovery guarantees.

## Example

Local and transferred storage admissions validate different inputs. Each
can prepare its own generation, then ask the storage layer to commit it.
The storage layer owns the order of manifest and journal writes. A change
to the commit protocol should not require editing the transfer handler,
and a new transport format should not affect crash recovery.

## Review

Trace a concrete change through the code. Show where unrelated work is
entangled or where a caller must know another component's internal rules.
Identify which decisions belong together and how the proposed boundary
would let a maintainer change or verify them independently. File size,
function length and the number of modules involved are insufficient
evidence on their own.