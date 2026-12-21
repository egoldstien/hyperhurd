//! The monotonic clock the engines are told the time by.

use std::time::Instant;

/// Milliseconds since the clock was created, from [`Instant`]: monotonic, never wall-clock time (the origin is
/// arbitrary, so it is for timers and for the age of a ticket within one process).
///
/// Create one clock before the engine, give the engine `clock.now_ms()` at construction (the DTLS client takes a
/// start time), and hand the same clock to the driver, so that both count from one origin.
#[derive(Clone, Copy, Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl MonotonicClock {
    /// A clock whose origin is now.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Milliseconds since the origin, saturating at `u64::MAX`.
    #[must_use]
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}
