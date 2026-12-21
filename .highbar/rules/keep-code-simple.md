In first-party Airlock Rust and Cargo manifests, choose the simplest
implementation that meets the required behavior, security, platform and
resource constraints. Remove unnecessary steps, state and indirection.
Keep abstractions only when they make the code easier to understand,
change or verify.

## Example

If a deployment record already stores its phase, derive whether it is
complete from that phase. A separate completion flag that always follows
the phase makes every transition responsible for keeping two fields in
sync. Retain separate evidence when the phase alone cannot prove success.

## Review

Identify a specific source of complexity and describe a simpler alternative.
Show which steps, states or assumptions a maintainer could stop tracking
and how the alternative preserves the required guarantees. Fewer lines
alone are insufficient.