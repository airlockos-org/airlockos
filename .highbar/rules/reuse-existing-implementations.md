In first-party Airlock Rust and Cargo manifests, reuse suitable functionality
from the standard library, then Airlock, then dependencies already in use.
For a custom replacement, explain the concrete gap and implement only what
is missing. Increasing formal verification coverage alone does not justify
a rewrite.

Define each shared policy or validation decision once and enforce it at
every required trust boundary. If sharing would compromise isolation or
violate a platform constraint, explain why separate implementations are
necessary. Keep independent decisions separate even when they look alike.

Add an external dependency only when it is mainstream, trustworthy and
materially reduces overall complexity. Check adoption across independent
projects, maintenance and security history, licensing and transitive cost.
Prefer a small local solution over a niche dependency.

## Example

If two recovery paths validate the same generation history, share the
validation logic and pass in the observation time. Each path can still
decide which generations to examine and when to read the clock.

## Review

Identify the duplicated decision or existing implementation and show
how reuse would reduce maintenance or verification work while preserving
security, platform and resource constraints. Similar syntax alone is
insufficient. For a new dependency, assess its suitability and the work
it replaces.