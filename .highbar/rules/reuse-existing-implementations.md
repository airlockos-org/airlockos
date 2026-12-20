In first-party Airlock Rust and Cargo manifests, choose the simplest
implementation that meets the required behavior, security, platform and
resource constraints. Prefer suitable facilities in this order, starting
with the Rust standard library, then existing Airlock code, then dependencies
already used by the project.

Keep shared policy and validation decisions in one place. Extract an
abstraction only when it reduces the work needed to understand, change
or verify the behavior. Preserve distinct trust boundaries and independent
checks at the point of use.

Add a new external dependency only when it is mainstream and materially
reduces overall complexity. Document evidence of broad adoption across
established, independent projects, active maintenance or demonstrated
long-term stability, and a credible record of handling security issues.
Check license compatibility and the added transitive dependencies for
the features and targets Airlock uses. Download counts alone are insufficient.
Do not add a dependency just to save a few lines.

When suitable reuse is unavailable, prefer a small, focused implementation
over a niche dependency. For a custom replacement or duplicated decision,
record the alternatives considered and the concrete gap that configuration
or a thin adapter cannot address. Implement only the missing behavior.
Increasing formal verification coverage alone does not justify a rewrite.

## Example

If two recovery paths validate the same generation history, share the
validation logic and pass in the observation time. Each path can still
decide which generations to examine and when to read the clock.

## Review

For duplicated or unnecessary code, identify the common contract and show
a simpler alternative that preserves required guarantees. Similar syntax
alone is insufficient. For a new dependency, identify what it replaces and
which adoption, maintenance, security or dependency-cost requirement lacks
support. Apply the admission criteria when introducing a dependency.