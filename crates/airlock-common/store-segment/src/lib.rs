//! Shared physical layout for planning, writing and admitting guest store segments.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use anyhow::{Context, Result};

/// Start each physical tar fragment at a page boundary in its backing segment.
pub const ALIGNMENT: u64 = 4096;

/// Return the next fragment's start, rejecting an offset that would wrap around.
pub fn fragment_offset(end: u64) -> Result<u64> {
    end.checked_next_multiple_of(ALIGNMENT)
        .context("segment offset overflow")
}
