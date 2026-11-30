//! Wall-clock helpers.
//!
//! Isolated so that the millisecond clock is one import rather than five
//! copies of `SystemTime::now()`, and so that a test can reason about it.

use std::time::{SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch, saturating rather than panicking on a
/// clock set before 1970.
pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}
