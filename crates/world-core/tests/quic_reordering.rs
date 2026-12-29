// Run the vendored loss-history tests even though Cargo skips tests of dependencies.
use std::time::{Duration, Instant};
const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

#[path = "../vendor/quinn-proto/src/connection/reordering.rs"]
mod reordering;
