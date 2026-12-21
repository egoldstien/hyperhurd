//! Types shared by the capture-file readers and the decoders.

use std::time::Duration;

const NANOS_PER_SEC: u32 = 1_000_000_000;

/// A capture timestamp: seconds and nanoseconds since the epoch the source format defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Whole seconds.
    pub secs: u64,
    /// Nanoseconds within the second, always below one billion.
    pub nanos: u32,
}

impl Timestamp {
    /// Builds a timestamp, or `None` when `nanos` is not below one second.
    #[must_use]
    pub const fn new(secs: u64, nanos: u32) -> Option<Self> {
        if nanos < 1_000_000_000 {
            Some(Self { secs, nanos })
        } else {
            None
        }
    }

    /// Nanoseconds since the epoch, or `None` when they do not fit 64 bits or `nanos` is a second or more.
    #[must_use]
    pub fn checked_nanos(self) -> Option<u64> {
        if self.nanos >= NANOS_PER_SEC {
            return None;
        }
        self.secs
            .checked_mul(u64::from(NANOS_PER_SEC))?
            .checked_add(u64::from(self.nanos))
    }

    /// Microseconds since the epoch, with anything finer cut off (rounded towards the epoch), or `None` when they
    /// do not fit 64 bits or `nanos` is a second or more.
    #[must_use]
    pub fn checked_micros(self) -> Option<u64> {
        if self.nanos >= NANOS_PER_SEC {
            return None;
        }
        self.secs
            .checked_mul(1_000_000)?
            .checked_add(u64::from(self.nanos / 1_000))
    }

    /// The time from `earlier` to `self`, or `None` when `self` is before `earlier` or either has a `nanos` of a
    /// second or more. Captures are not always in time order.
    #[must_use]
    pub fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        if self.nanos >= NANOS_PER_SEC || earlier.nanos >= NANOS_PER_SEC || self < earlier {
            return None;
        }
        let borrow = self.nanos < earlier.nanos;
        let secs = self.secs - earlier.secs - u64::from(borrow);
        let nanos = if borrow {
            self.nanos + NANOS_PER_SEC - earlier.nanos
        } else {
            self.nanos - earlier.nanos
        };
        Some(Duration::new(secs, nanos))
    }
}

/// A link-layer header type number as registered for capture files. Unknown numbers are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkType(pub u32);
