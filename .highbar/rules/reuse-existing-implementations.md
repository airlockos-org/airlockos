In first-party Airlock Rust and Cargo manifests, choose the simplest
implementation that meets the required behavior, security, platform and
resource constraints. Remove unnecessary steps, state and indirection.
Keep abstractions only when they make the code easier to understand,
change or verify.

Keep each shared policy or validation decision in one place. Preserve
distinct trust boundaries and enforce checks wherever they are required.
Prefer suitable functionality from the standard library, then Airlock,
then dependencies already in use. For custom replacements or duplicated
decisions, explain the concrete gap and implement only what is missing.
Increasing formal verification coverage alone does not justify a rewrite.

Add an external dependency only when it is mainstream, trustworthy and
materially reduces overall complexity. Check adoption across independent
projects, maintenance and security history, licensing and transitive cost.
Prefer a small local solution over a niche dependency.

## Example

If two recovery paths validate the same generation history, share the
validation logic and pass in the observation time. Each path can still
decide which generations to examine and when to read the clock.

## Review

Identify what can be removed, simplified or reused. Show how the change
reduces the work of maintaining or verifying the code while preserving
required guarantees. Similar syntax or fewer lines alone are insufficient.